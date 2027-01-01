import 'dotenv/config';
import { readFile } from 'node:fs/promises';
import { Client } from 'pg';

const url = new URL(process.env.DATABASE_URL);
if (!['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname) || url.search) {
  throw new Error(
    'db:init expects a local DATABASE_URL without query parameters',
  );
}
const client = new Client({ connectionString: url.href });
await client.connect();
try {
  const migrations = [
    ['auth_provider', ['email', 'google']],
    ['auth_method', ['google']],
    ['otp_purpose', ['password_reset']],
  ];
  for (const [type, values] of migrations) {
    const enumType = await client.query(
      'SELECT 1 FROM pg_type WHERE typname = $1',
      [type],
    );
    if (!enumType.rowCount) continue;
    for (const value of values) {
      // Enum values must be committed before they are used.
      await client.query(
        `ALTER TYPE ${type} ADD VALUE IF NOT EXISTS '${value}'`,
      );
    }
  }
  await client.query(
    await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8'),
  );
  await client.query(
    await readFile(new URL('../db/archive-seed.sql', import.meta.url), 'utf8'),
  );
} finally {
  await client.end();
}
