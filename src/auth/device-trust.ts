import { createHmac, randomBytes } from 'node:crypto';
import type { PoolClient } from 'pg';
import type { SessionMetadata } from './auth.types.js';

export const DEVICE_TTL_SECONDS = 30 * 24 * 60 * 60;

export function newDeviceToken(): string {
  return randomBytes(32).toString('base64url');
}

export function deviceProof(
  userId: string,
  context: SessionMetadata,
): string | null {
  const token = context.deviceToken;
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const key = process.env.JWT_SECRET;
  if (!key) throw new Error('JWT_SECRET is required');
  return createHmac('sha256', key)
    .update(
      JSON.stringify([
        'device-v1',
        userId,
        token,
        context.ipAddress,
        context.timezone,
        context.operatingSystem,
        context.browser,
      ]),
    )
    .digest('hex');
}

export async function isTrusted(
  client: PoolClient,
  userId: string,
  context: SessionMetadata,
) {
  const proof = deviceProof(userId, context);
  if (!proof || !context.ipAddress) return false;
  const result = await client.query(
    'SELECT 1 FROM auth_trusted_devices WHERE user_id=$1 AND proof_hash=$2 AND expires_at > clock_timestamp()',
    [userId, proof],
  );
  return result.rowCount === 1;
}

export async function rememberDevice(
  client: PoolClient,
  userId: string,
  context: SessionMetadata,
) {
  const proof = deviceProof(userId, context);
  if (!proof || !context.ipAddress) return;
  await client.query(
    'DELETE FROM auth_trusted_devices WHERE user_id=$1 AND expires_at <= now()',
    [userId],
  );
  await client.query(
    `INSERT INTO auth_trusted_devices(user_id,proof_hash,expires_at)
     VALUES($1,$2,now()+$3::int*interval '1 second')
     ON CONFLICT(user_id,proof_hash) DO UPDATE SET expires_at=excluded.expires_at`,
    [userId, proof, DEVICE_TTL_SECONDS],
  );
}
