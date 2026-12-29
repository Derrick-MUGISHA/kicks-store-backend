import { generateKeyPairSync } from 'node:crypto';
import { appendFileSync, readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';

const path = new URL('../.env', import.meta.url);
const config = parseEnv(readFileSync(path, 'utf8'));
if (!config.JWT_SIGNING_KEY && !process.env.JWT_SIGNING_KEY) {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const key = privateKey.export({ type: 'pkcs8', format: 'der' });
  appendFileSync(path, '\nJWT_SIGNING_KEY=' + key.toString('base64') + '\n');
}
