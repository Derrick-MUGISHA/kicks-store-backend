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
  await client.query(
    await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8'),
  );
} finally {
  await client.end();
}
