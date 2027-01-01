import { Injectable } from '@nestjs/common';
import { createHmac, randomInt, timingSafeEqual } from 'node:crypto';
import type { PoolClient } from 'pg';
import { DatabaseService } from '../database.service.js';
import { OTP_LENGTH, OTP_TTL_SECONDS } from './auth.constants.js';
import type { OtpPurpose } from './auth.types.js';

export type { OtpPurpose };

export interface IssuedOtp {
  challengeId: string;
  code: string;
  expiresAt: Date;
}

@Injectable()
export class OtpService {
  constructor(private readonly database: DatabaseService) {}

  async issue(
    client: PoolClient,
    input: {
      userId: string;
      email: string;
      purpose: OtpPurpose;
      deviceProof?: string;
    },
  ): Promise<IssuedOtp> {
    const code = this.generateCode();
    const codeHash = this.hash(code);

    await client.query(
      `UPDATE otp_challenges
       SET invalidated_at = now()
       WHERE user_id = $1
         AND purpose = $2::otp_purpose
         AND consumed_at IS NULL
         AND invalidated_at IS NULL`,
      [input.userId, input.purpose],
    );

    const result = await client.query<{ id: string; expires_at: Date }>(
      `INSERT INTO otp_challenges (user_id, purpose, email, code_hash, expires_at, device_proof)
       VALUES ($1, $2::otp_purpose, $3, $4, now() + $5::integer * interval '1 second',$6)
       RETURNING id, expires_at`,
      [
        input.userId,
        input.purpose,
        input.email,
        codeHash,
        OTP_TTL_SECONDS,
        input.deviceProof ?? null,
      ],
    );
    const challenge = result.rows[0];
    if (!challenge) throw new Error('Failed to create OTP challenge');

    return {
      challengeId: challenge.id,
      code,
      expiresAt: challenge.expires_at,
    };
  }

  generateCode(): string {
    return randomInt(0, 10 ** OTP_LENGTH)
      .toString()
      .padStart(OTP_LENGTH, '0');
  }

  hash(code: string): string {
    return createHmac('sha256', this.getSecret()).update(code).digest('hex');
  }

  matches(code: string, expectedHash: string): boolean {
    const actual = Buffer.from(this.hash(code), 'hex');
    const expected = Buffer.from(expectedHash, 'hex');

    return (
      actual.length === expected.length && timingSafeEqual(actual, expected)
    );
  }

  async invalidateChallenge(challengeId: string): Promise<void> {
    await this.database.pool.query(
      `UPDATE otp_challenges
       SET invalidated_at = now()
       WHERE id = $1 AND consumed_at IS NULL AND invalidated_at IS NULL`,
      [challengeId],
    );
  }

  private getSecret(): string {
    const secret = process.env.OTP_HASH_SECRET;
    if (!secret || secret.length < 32) {
      throw new Error('OTP_HASH_SECRET must be at least 32 characters');
    }
    return secret;
  }
}
