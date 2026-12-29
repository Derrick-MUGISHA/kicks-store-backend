import { isTrusted } from './device-trust.js';
import { randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import {
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { DatabaseService } from '../database.service.js';
import {
  USER_PROFILE_COLUMNS,
  toUserProfile,
  type UserProfileRow,
} from './auth.mappers.js';
import type {
  AuthMethod,
  AuthProvider,
  AuthResponse,
  SessionMetadata,
  UserProfile,
} from './auth.types.js';
import { rollbackQuietly } from './auth.utils.js';
import { TokenService } from './token.service.js';

interface RotateSessionRow {
  session_id: string;
  auth_method: AuthMethod;
  revoked_at: Date | null;
  expired: boolean;
  user_id: string;
  email: string;
  email_verified_at: Date | null;
  timezone: string;
  profile_operating_system: string;
  profile_browser: string;
  registration_method: AuthMethod;
  registration_provider: AuthProvider;
  user_created_at: Date;
}

interface SessionListRow {
  id: string;
  auth_method: AuthMethod;
  device_name: string | null;
  ip_address: string | null;
  operating_system: string;
  browser: string;
  created_at: Date;
  last_seen_at: Date;
  expires_at: Date;
}

export interface SessionInfo {
  id: string;
  authMethod: AuthMethod;
  deviceName: string | null;
  ipAddress: string | null;
  operatingSystem: string;
  browser: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
}

@Injectable()
export class SessionService {
  constructor(
    private readonly database: DatabaseService,
    private readonly tokens: TokenService,
  ) {}

  async createSession(
    client: PoolClient,
    user: UserProfile,
    authMethod: AuthMethod,
    metadata: SessionMetadata,
  ): Promise<AuthResponse> {
    const id = randomUUID();
    const pair = await this.tokens.issuePair(user, id, metadata.profileKey);
    const refreshToken = pair.refreshToken;
    const refreshTokenHash = this.tokens.hashRefreshToken(refreshToken);
    const refreshExpiresIn = this.tokens.getRefreshTokenTtlSeconds();

    await client.query(
      `INSERT INTO auth_sessions (
         id,user_id,
         refresh_token_hash,
         auth_method,
         device_name,
         ip_address,
         operating_system,
         browser,
         expires_at
       )
       VALUES (
         $9, $1, $2, $3::auth_method, $4, $5::inet, $6, $7,
         now() + $8::integer * interval '1 second'
       )
       `,
      [
        user.id,
        refreshTokenHash,
        authMethod,
        metadata.deviceName,
        metadata.ipAddress,
        metadata.operatingSystem,
        metadata.browser,
        refreshExpiresIn,
        id,
      ],
    );
    return pair;
  }

  async rotateRefreshToken(
    refreshToken: string,
    metadata: SessionMetadata,
  ): Promise<AuthResponse> {
    const refreshTokenHash = this.tokens.hashRefreshToken(refreshToken);
    const claims = await this.tokens.verifyRefreshToken(refreshToken);
    const client = await this.database.pool.connect();
    let rolledBack = false;

    try {
      await client.query('BEGIN');
      // Serialize rotation with password changes before locking a session.
      await client.query(
        `SELECT id FROM users WHERE id = (
           SELECT user_id FROM auth_sessions WHERE refresh_token_hash = $1
         ) FOR UPDATE`,
        [refreshTokenHash],
      );

      const result = await client.query<RotateSessionRow>(
        `SELECT
           s.id AS session_id,
           s.auth_method,
           s.revoked_at,
           s.expires_at <= clock_timestamp() AS expired,
           u.id AS user_id,
           u.email,
           u.email_verified_at,
           u.timezone,
           u.operating_system AS profile_operating_system,
           u.browser AS profile_browser,
           u.registration_method,
           u.registration_provider,
           u.created_at AS user_created_at
         FROM auth_sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.refresh_token_hash = $1
         FOR UPDATE OF s`,
        [refreshTokenHash],
      );
      const session = result.rows[0];

      if (
        !session ||
        claims.sid !== session.session_id ||
        claims.sub !== session.user_id
      ) {
        await rollbackQuietly(client);
        rolledBack = true;
        throw new UnauthorizedException('Invalid or expired refresh token.');
      }

      if (session.revoked_at || session.expired) {
        if (session.revoked_at) {
          // A revoked token was replayed: revoke every active session.
          await client.query(
            `UPDATE auth_sessions
             SET revoked_at = clock_timestamp()
             WHERE user_id = $1 AND revoked_at IS NULL`,
            [session.user_id],
          );
        }
        await client.query('COMMIT');
        rolledBack = true;
        throw new UnauthorizedException('Invalid or expired refresh token.');
      }

      if (
        ['password', 'otp'].includes(session.auth_method) &&
        !(await isTrusted(client, session.user_id, metadata))
      ) {
        throw new UnauthorizedException(
          'Device or location changed. Sign in again.',
        );
      }
      await client.query(
        `UPDATE auth_sessions SET revoked_at = clock_timestamp() WHERE id = $1`,
        [session.session_id],
      );

      const user = this.mapRotatedUser(session);
      const pair = await this.createSession(
        client,
        user,
        session.auth_method,
        metadata,
      );
      await client.query('COMMIT');
      rolledBack = true;
      return pair;
    } catch (error) {
      if (!rolledBack) {
        await rollbackQuietly(client);
      }
      throw error;
    } finally {
      client.release();
    }
  }

  async findActiveUser(
    userId: string,
    sessionId: string,
  ): Promise<{ id: string; email: string } | null> {
    const result = await this.database.pool.query<{
      id: string;
      email: string;
    }>(
      `SELECT u.id, u.email
       FROM auth_sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.id = $1
         AND s.user_id = $2
         AND s.revoked_at IS NULL
         AND s.expires_at > now()`,
      [sessionId, userId],
    );
    return result.rows[0] ?? null;
  }

  async listSessions(userId: string): Promise<SessionInfo[]> {
    const result = await this.database.pool.query<SessionListRow>(
      `SELECT
         id,
         auth_method,
         device_name,
         ip_address::text AS ip_address,
         operating_system,
         browser,
         created_at,
         last_seen_at,
         expires_at
       FROM auth_sessions
       WHERE user_id = $1
         AND revoked_at IS NULL
         AND expires_at > now()
       ORDER BY last_seen_at DESC`,
      [userId],
    );

    return result.rows.map((row) => ({
      id: row.id,
      authMethod: row.auth_method,
      deviceName: row.device_name,
      ipAddress: row.ip_address,
      operatingSystem: row.operating_system,
      browser: row.browser,
      createdAt: row.created_at.toISOString(),
      lastSeenAt: row.last_seen_at.toISOString(),
      expiresAt: row.expires_at.toISOString(),
    }));
  }

  async getProfile(userId: string): Promise<UserProfile> {
    const result = await this.database.pool.query<UserProfileRow>(
      `SELECT ${USER_PROFILE_COLUMNS}
       FROM users
       WHERE id = $1`,
      [userId],
    );
    const user = result.rows[0];
    if (!user) {
      throw new NotFoundException('User not found.');
    }
    return toUserProfile(user);
  }

  async revokeSession(userId: string, sessionId: string): Promise<boolean> {
    const result = await this.database.pool.query(
      `UPDATE auth_sessions
       SET revoked_at = clock_timestamp()
       WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`,
      [sessionId, userId],
    );
    return (result.rowCount ?? 0) > 0;
  }

  async revokeAllSessions(userId: string): Promise<number> {
    const client = await this.database.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT id FROM users WHERE id = $1 FOR UPDATE', [
        userId,
      ]);
      await client.query('DELETE FROM auth_trusted_devices WHERE user_id=$1', [
        userId,
      ]);
      const result = await client.query(
        `UPDATE auth_sessions SET revoked_at = clock_timestamp()
         WHERE user_id = $1 AND revoked_at IS NULL`,
        [userId],
      );
      await client.query('COMMIT');
      return result.rowCount ?? 0;
    } catch (error) {
      await rollbackQuietly(client);
      throw error;
    } finally {
      client.release();
    }
  }

  async revokeSessionOrFail(userId: string, sessionId: string): Promise<void> {
    const revoked = await this.revokeSession(userId, sessionId);
    if (!revoked) {
      throw new NotFoundException('Active session not found.');
    }
  }

  private mapRotatedUser(row: RotateSessionRow): UserProfile {
    return toUserProfile({
      id: row.user_id,
      email: row.email,
      email_verified_at: row.email_verified_at,
      timezone: row.timezone,
      operating_system: row.profile_operating_system,
      browser: row.profile_browser,
      registration_method: row.registration_method,
      registration_provider: row.registration_provider,
      created_at: row.user_created_at,
    });
  }
}
