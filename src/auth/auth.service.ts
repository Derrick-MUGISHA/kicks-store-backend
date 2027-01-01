import { deviceProof, isTrusted, rememberDevice } from './device-trust.js';
import {
  HttpException,
  HttpStatus,
  ServiceUnavailableException,
} from '@nestjs/common';
import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  GoneException,
  Injectable,
  Logger,
  UnauthorizedException,
} from '@nestjs/common';
import type { PoolClient } from 'pg';
import { DatabaseService } from '../database.service.js';
import {
  EMAIL_VERIFICATION_WINDOW_SECONDS,
  OTP_MAX_ATTEMPTS,
  OTP_RESEND_COOLDOWN_SECONDS,
} from './auth.constants.js';
import {
  USER_PROFILE_COLUMNS,
  toUserProfile,
  type UserProfileRow,
} from './auth.mappers.js';
import type {
  AuthMethod,
  AuthProvider,
  AuthResponse,
  LoginChallenge,
  OtpPurpose,
  RequestContext,
} from './auth.types.js';
import {
  isUniqueViolation,
  normalizeEmail,
  rollbackQuietly,
} from './auth.utils.js';
import { MailService } from './mail.service.js';
import { OtpService, type IssuedOtp } from './otp.service.js';
import { PasswordService } from './password.service.js';
import {
  normalizeTimezone,
  parseUserAgent,
  toSessionMetadata,
} from './request-metadata.js';
import { SessionService } from './session.service.js';

interface RegistrationDetails {
  name?: string;
  phone?: string;
  privacyAccepted?: boolean;
}
export interface RegistrationMetadata extends RegistrationDetails {
  timezone?: string;
  userAgent?: string;
}

interface RegistrationProfile extends RegistrationDetails {
  timezone: string;
  operatingSystem: string;
  browser: string;
  authMethod: AuthMethod;
  authProvider: AuthProvider;
}

interface UserRow {
  id: string;
  email_verified_at: Date | null;
  verification_expired: boolean;
}

interface LoginUserRow extends UserProfileRow {
  password_hash: string | null;
  verification_expired: boolean;
}

interface ChallengeRow {
  id: string;
  code_hash: string;
  device_proof: string | null;
  attempts: number;
  expired: boolean;
}

type ReplacementOtpResult =
  | { status: 'sent'; otp: IssuedOtp }
  | { status: 'too_soon' | 'expired' | 'ignored' };

const USER_FOR_UPDATE = `
  SELECT id, email_verified_at,
         created_at <= now() - $2::integer * interval '1 second' AS verification_expired
  FROM users
  WHERE email = $1
  FOR UPDATE
`;

const VERIFICATION_EXPIRED_MESSAGE =
  'Email verification window has expired. Please register again.';

// Verified against for unknown/OAuth-only accounts so login timing stays uniform.
const DUMMY_PASSWORD_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$25194UUsP6AgQSIYlZ9m4w$jLmA-fGllhZwKeI9P8DZY1_7kdT1Oq-fb27fz0jyDd0';

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);

  constructor(
    private readonly database: DatabaseService,
    private readonly passwords: PasswordService,
    private readonly otp: OtpService,
    private readonly mail: MailService,
    private readonly sessions: SessionService,
  ) {}

  async register(
    emailInput: string,
    password: string | undefined,
    metadata: RegistrationMetadata,
  ): Promise<{ message: string }> {
    const email = normalizeEmail(emailInput);
    let timezone: string;
    try {
      timezone = normalizeTimezone(metadata.timezone);
    } catch {
      throw new BadRequestException('Invalid timezone.');
    }
    const { operatingSystem, browser } = parseUserAgent(metadata.userAgent);
    const passwordHash = password ? await this.passwords.hash(password) : null;
    const accepted = {
      message:
        'If registration is available, check your email for a verification code.',
    };
    try {
      const otp = await this.createRegistration(email, passwordHash, {
        ...metadata,
        timezone,
        operatingSystem,
        browser,
        authMethod: password ? 'password' : 'otp',
        authProvider: 'email',
      });
      this.dispatchOtp(email, otp, 'email_verification');
    } catch (error) {
      if (!(error instanceof ConflictException)) throw error;
    }
    return accepted;
  }

  // Do not expose SMTP latency on endpoints with anonymous, uniform responses.
  private readonly deliveries = new Set<Promise<boolean>>();
  private dispatchOtp(email: string, otp: IssuedOtp, purpose: OtpPurpose) {
    const delivery = this.deliverOtp(email, otp, purpose);
    this.deliveries.add(delivery);
    void delivery.finally(() => this.deliveries.delete(delivery));
  }

  async beforeApplicationShutdown() {
    await Promise.allSettled(this.deliveries);
  }

  private async deliverOtp(
    email: string,
    otp: IssuedOtp,
    purpose: OtpPurpose,
  ): Promise<boolean> {
    try {
      await this.mail.sendOtp(email, otp.code, purpose);
      return true;
    } catch {
      await this.invalidateIssuedOtp(otp.challengeId);
      this.logger.warn(
        'OTP delivery failed. A new code can be requested after cooldown.',
      );
      return false;
    }
  }

  async login(
    emailInput: string,
    password: string,
    context: RequestContext,
  ): Promise<AuthResponse | LoginChallenge> {
    const email = normalizeEmail(emailInput);
    const result = await this.database.pool.query<LoginUserRow>(
      `SELECT ${USER_PROFILE_COLUMNS},
              password_hash,
              created_at <= now() - $2::integer * interval '1 second' AS verification_expired
       FROM users
       WHERE email = $1`,
      [email, EMAIL_VERIFICATION_WINDOW_SECONDS],
    );
    const user = result.rows[0];
    const passwordHash = user?.password_hash ?? null;
    const passwordValid = await this.passwords.verify(
      password,
      passwordHash ?? DUMMY_PASSWORD_HASH,
    );

    if (!user || !passwordHash || !passwordValid) {
      throw new UnauthorizedException('Invalid email or password.');
    }

    if (!user.email_verified_at) {
      if (user.verification_expired) {
        await this.deleteUnverifiedUser(user.id);
        throw new GoneException(VERIFICATION_EXPIRED_MESSAGE);
      }
      throw new ForbiddenException(
        'Please verify your email address before signing in.',
      );
    }

    // Hash verification is expensive. Recheck the credential under lock
    // before issuing tokens so a concurrent reset cannot restore access.
    const client = await this.database.pool.connect();
    let released = false;
    try {
      await client.query('BEGIN');
      const current = await client.query(
        `SELECT id FROM users WHERE id = $1 AND password_hash = $2
         AND email_verified_at IS NOT NULL FOR UPDATE`,
        [user.id, passwordHash],
      );
      if (!current.rowCount)
        throw new UnauthorizedException('Invalid email or password.');
      if (!(await isTrusted(client, user.id, context))) {
        const proof = deviceProof(user.id, context);
        if (!proof) throw new BadRequestException('Device cookie required.');
        const recent = await client.query(
          `SELECT device_proof, consumed_at, invalidated_at FROM otp_challenges
           WHERE user_id=$1 AND purpose='login' AND created_at>now()-$2::int*interval '1 second'
           ORDER BY created_at DESC LIMIT 1`,
          [user.id, OTP_RESEND_COOLDOWN_SECONDS],
        );
        const last = recent.rows[0];
        let issued: IssuedOtp | undefined;
        if (last && !last.consumed_at) {
          if (last.device_proof !== proof || last.invalidated_at)
            throw new HttpException(
              'Wait before requesting a new code.',
              HttpStatus.TOO_MANY_REQUESTS,
            );
        } else {
          issued = await this.otp.issue(client, {
            userId: user.id,
            email,
            purpose: 'login',
            deviceProof: proof,
          });
        }
        await client.query('COMMIT');
        client.release();
        released = true;
        if (issued && !(await this.deliverOtp(email, issued, 'login')))
          throw new ServiceUnavailableException(
            'Login email could not be sent.',
          );
        return {
          otpRequired: true,
          message: 'Enter the login code sent to your email.',
        };
      }
      const session = await this.sessions.createSession(
        client,
        toUserProfile(user),
        'password',
        toSessionMetadata(context),
      );
      await client.query('COMMIT');
      return session;
    } catch (error) {
      if (!released) await rollbackQuietly(client);
      throw error;
    } finally {
      if (!released) client.release();
    }
  }

  async verifyEmailOtp(
    emailInput: string,
    code: string,
    context: RequestContext,
  ): Promise<{ message: string }> {
    const email = normalizeEmail(emailInput);
    const client = await this.database.pool.connect();
    let verified = false;

    try {
      await client.query('BEGIN');

      const userResult = await client.query<
        UserProfileRow & { verification_expired: boolean }
      >(
        `SELECT ${USER_PROFILE_COLUMNS},
                created_at <= now() - $2::integer * interval '1 second' AS verification_expired
         FROM users
         WHERE email = $1
         FOR UPDATE`,
        [email, EMAIL_VERIFICATION_WINDOW_SECONDS],
      );
      const user = userResult.rows[0];

      if (user && !user.email_verified_at) {
        if (user.verification_expired) {
          await client.query('DELETE FROM users WHERE id = $1', [user.id]);
        } else {
          const challenge = await this.verifyActiveChallenge(
            client,
            user.id,
            'email_verification',
            code,
          );
          if (challenge) {
            await this.consumeChallenge(client, challenge.id);
            await client.query(
              'UPDATE users SET email_verified_at = now() WHERE id = $1',
              [user.id],
            );
            await rememberDevice(client, user.id, context);
            verified = true;
          }
        }
      }

      await client.query('COMMIT');
    } catch (error) {
      await rollbackQuietly(client);
      throw error;
    } finally {
      client.release();
    }

    if (!verified) {
      throw new BadRequestException('Invalid or expired verification code.');
    }

    return { message: 'Email verified successfully.' };
  }

  async resendVerificationOtp(
    emailInput: string,
  ): Promise<{ message: string }> {
    const email = normalizeEmail(emailInput);
    const result = await this.createReplacementOtp(email);

    if (result.status === 'sent')
      this.dispatchOtp(email, result.otp, 'email_verification');
    return {
      message:
        'If verification is pending and eligible, check your email for a code.',
    };
  }

  async requestLoginOtp(emailInput: string): Promise<{ message: string }> {
    const email = normalizeEmail(emailInput);
    const issued = await this.issueOtpForVerifiedAccount(email, 'login');
    if (issued) this.dispatchOtp(email, issued, 'login');
    return {
      message:
        'If an account exists for this email, a login code has been sent.',
    };
  }

  async loginWithOtp(
    emailInput: string,
    code: string,
    context: RequestContext,
  ): Promise<AuthResponse> {
    const email = normalizeEmail(emailInput);
    const client = await this.database.pool.connect();
    let session: AuthResponse | undefined;

    try {
      await client.query('BEGIN');

      const userResult = await client.query<
        UserProfileRow & { verification_expired: boolean }
      >(
        `SELECT ${USER_PROFILE_COLUMNS},
                created_at <= now() - $2::integer * interval '1 second' AS verification_expired
         FROM users
         WHERE email = $1
         FOR UPDATE`,
        [email, EMAIL_VERIFICATION_WINDOW_SECONDS],
      );
      const user = userResult.rows[0];

      if (user?.email_verified_at) {
        const challenge = await this.verifyActiveChallenge(
          client,
          user.id,
          'login',
          code,
          deviceProof(user.id, context),
        );
        if (challenge) {
          await this.consumeChallenge(client, challenge.id);
          await rememberDevice(client, user.id, context);
          session = await this.sessions.createSession(
            client,
            toUserProfile(user),
            'otp',
            toSessionMetadata(context),
          );
        }
      } else if (user && !user.email_verified_at && user.verification_expired) {
        await client.query('DELETE FROM users WHERE id = $1', [user.id]);
      }

      await client.query('COMMIT');
    } catch (error) {
      await rollbackQuietly(client);
      throw error;
    } finally {
      client.release();
    }

    if (!session) {
      throw new BadRequestException('Invalid or expired login code.');
    }

    return session;
  }

  async requestPasswordReset(emailInput: string): Promise<{ message: string }> {
    const email = normalizeEmail(emailInput);
    const issued = await this.issueOtpForVerifiedAccount(
      email,
      'password_reset',
    );
    if (issued) this.dispatchOtp(email, issued, 'password_reset');
    return {
      message:
        'If an account exists for this email, a password reset code has been sent.',
    };
  }

  async resetPassword(
    emailInput: string,
    code: string,
    newPassword: string,
  ): Promise<{ message: string }> {
    const email = normalizeEmail(emailInput);
    const client = await this.database.pool.connect();
    let reset = false;

    try {
      await client.query('BEGIN');

      const userResult = await client.query<{
        id: string;
        email_verified_at: Date | null;
      }>(
        `SELECT id, email_verified_at
         FROM users
         WHERE email = $1
         FOR UPDATE`,
        [email],
      );
      const user = userResult.rows[0];

      if (user?.email_verified_at) {
        const challenge = await this.verifyActiveChallenge(
          client,
          user.id,
          'password_reset',
          code,
        );
        if (challenge) {
          const newPasswordHash = await this.passwords.hash(newPassword);
          await this.consumeChallenge(client, challenge.id);
          await client.query(
            `UPDATE users
             SET password_hash = $2
             WHERE id = $1`,
            [user.id, newPasswordHash],
          );
          await this.revokeCredentials(client, user.id);
          reset = true;
        }
      }

      await client.query('COMMIT');
    } catch (error) {
      await rollbackQuietly(client);
      throw error;
    } finally {
      client.release();
    }

    if (!reset) {
      throw new BadRequestException('Invalid or expired password reset code.');
    }

    return {
      message:
        'Password reset successfully. Please sign in with your new password.',
    };
  }

  async changePassword(
    userId: string,
    currentPassword: string,
    newPassword: string,
  ): Promise<{ message: string }> {
    const client = await this.database.pool.connect();

    try {
      await client.query('BEGIN');

      const result = await client.query<{ password_hash: string | null }>(
        `SELECT password_hash
         FROM users
         WHERE id = $1
         FOR UPDATE`,
        [userId],
      );
      const passwordHash = result.rows[0]?.password_hash;
      if (
        !passwordHash ||
        !(await this.passwords.verify(currentPassword, passwordHash))
      ) {
        throw new BadRequestException('Current password is incorrect.');
      }

      const newPasswordHash = await this.passwords.hash(newPassword);
      await client.query(
        `UPDATE users
         SET password_hash = $2
         WHERE id = $1`,
        [userId, newPasswordHash],
      );
      await this.revokeCredentials(client, userId);

      await client.query('COMMIT');
    } catch (error) {
      await rollbackQuietly(client);
      throw error;
    } finally {
      client.release();
    }

    return { message: 'Password updated. Please sign in again.' };
  }

  private async revokeCredentials(
    client: PoolClient,
    userId: string,
  ): Promise<void> {
    await client.query('DELETE FROM auth_trusted_devices WHERE user_id=$1', [
      userId,
    ]);
    await client.query(
      `UPDATE otp_challenges SET invalidated_at = clock_timestamp()
       WHERE user_id = $1 AND consumed_at IS NULL AND invalidated_at IS NULL`,
      [userId],
    );
    await client.query(
      `UPDATE auth_sessions SET revoked_at = clock_timestamp()
       WHERE user_id = $1 AND revoked_at IS NULL`,
      [userId],
    );
  }

  private async createRegistration(
    email: string,
    passwordHash: string | null,
    profile: RegistrationProfile,
  ): Promise<IssuedOtp> {
    const client = await this.database.pool.connect();

    try {
      await client.query('BEGIN');

      const existingResult = await client.query<UserRow>(USER_FOR_UPDATE, [
        email,
        EMAIL_VERIFICATION_WINDOW_SECONDS,
      ]);
      const existing = existingResult.rows[0];
      if (existing) {
        if (existing.email_verified_at || !existing.verification_expired) {
          throw new ConflictException(
            'An account with this email already exists.',
          );
        }
        await client.query('DELETE FROM users WHERE id = $1', [existing.id]);
      }

      let userId: string;
      try {
        const userResult = await client.query<{ id: string }>(
          `INSERT INTO users (
             email,
             password_hash,
             timezone,
             operating_system,
             browser,
             registration_method,
             registration_provider, display_name, phone, privacy_accepted_at
           )
           VALUES ($1, $2, $3, $4, $5, $6::auth_method, $7::auth_provider, $8, $9, CASE WHEN $10 THEN now() END)
           RETURNING id`,
          [
            email,
            passwordHash,
            profile.timezone,
            profile.operatingSystem,
            profile.browser,
            profile.authMethod,
            profile.authProvider,
            profile.name,
            profile.phone || null,
            profile.privacyAccepted ?? false,
          ],
        );
        const user = userResult.rows[0];
        if (!user) throw new Error('Failed to create user');
        userId = user.id;
      } catch (error) {
        if (isUniqueViolation(error, 'users_email_key')) {
          throw new ConflictException(
            'An account with this email already exists.',
          );
        }
        throw error;
      }

      const otp = await this.otp.issue(client, {
        userId,
        email,
        purpose: 'email_verification',
      });

      await client.query('COMMIT');
      return otp;
    } catch (error) {
      await rollbackQuietly(client);
      throw error;
    } finally {
      client.release();
    }
  }

  private async createReplacementOtp(
    email: string,
  ): Promise<ReplacementOtpResult> {
    const client = await this.database.pool.connect();

    try {
      await client.query('BEGIN');

      const userResult = await client.query<UserRow>(USER_FOR_UPDATE, [
        email,
        EMAIL_VERIFICATION_WINDOW_SECONDS,
      ]);
      const user = userResult.rows[0];
      if (!user || user.email_verified_at) {
        await client.query('COMMIT');
        return { status: 'ignored' };
      }
      if (user.verification_expired) {
        await client.query('DELETE FROM users WHERE id = $1', [user.id]);
        await client.query('COMMIT');
        return { status: 'expired' };
      }

      const cooldownResult = await client.query<{ too_soon: boolean }>(
        `SELECT EXISTS (
           SELECT 1
           FROM otp_challenges
           WHERE user_id = $1
             AND purpose = 'email_verification'
             AND created_at > now() - $2::integer * interval '1 second'
         ) AS too_soon`,
        [user.id, OTP_RESEND_COOLDOWN_SECONDS],
      );

      if (cooldownResult.rows[0]?.too_soon) {
        await client.query('COMMIT');
        return { status: 'too_soon' };
      }

      const otp = await this.otp.issue(client, {
        userId: user.id,
        email,
        purpose: 'email_verification',
      });

      await client.query('COMMIT');
      return { status: 'sent', otp };
    } catch (error) {
      await rollbackQuietly(client);
      throw error;
    } finally {
      client.release();
    }
  }

  private async issueOtpForVerifiedAccount(
    email: string,
    purpose: OtpPurpose,
  ): Promise<IssuedOtp | null> {
    const client = await this.database.pool.connect();

    try {
      await client.query('BEGIN');

      const userResult = await client.query<{
        id: string;
        email_verified_at: Date | null;
        has_password: boolean;
        verification_expired: boolean;
      }>(
        `SELECT id,
                email_verified_at, password_hash IS NOT NULL AS has_password,
                created_at <= now() - $2::integer * interval '1 second' AS verification_expired
         FROM users
         WHERE email = $1
         FOR UPDATE`,
        [email, EMAIL_VERIFICATION_WINDOW_SECONDS],
      );
      const user = userResult.rows[0];
      let otp: IssuedOtp | null = null;

      if (user && !user.email_verified_at) {
        if (user.verification_expired) {
          await client.query('DELETE FROM users WHERE id = $1', [user.id]);
        }
      } else if (
        user?.email_verified_at &&
        (purpose !== 'login' || !user.has_password)
      ) {
        const cooldownResult = await client.query<{ too_soon: boolean }>(
          `SELECT EXISTS (
             SELECT 1
             FROM otp_challenges
             WHERE user_id = $1
               AND purpose = $2::otp_purpose
               AND created_at > now() - $3::integer * interval '1 second'
           ) AS too_soon`,
          [user.id, purpose, OTP_RESEND_COOLDOWN_SECONDS],
        );
        if (!cooldownResult.rows[0]?.too_soon) {
          otp = await this.otp.issue(client, {
            userId: user.id,
            email,
            purpose,
          });
        }
      }

      await client.query('COMMIT');
      return otp;
    } catch (error) {
      await rollbackQuietly(client);
      throw error;
    } finally {
      client.release();
    }
  }

  private async verifyActiveChallenge(
    client: PoolClient,
    userId: string,
    purpose: OtpPurpose,
    code: string,
    proof?: string | null,
  ): Promise<{ id: string } | null> {
    const challengeResult = await client.query<ChallengeRow>(
      `SELECT id, code_hash, device_proof, attempts, expires_at <= clock_timestamp() AS expired
       FROM otp_challenges
       WHERE user_id = $1
         AND purpose = $2::otp_purpose
         AND consumed_at IS NULL
         AND invalidated_at IS NULL
       ORDER BY created_at DESC
       LIMIT 1
       FOR UPDATE`,
      [userId, purpose],
    );
    const challenge = challengeResult.rows[0];
    if (
      !challenge ||
      challenge.expired ||
      (challenge.device_proof && challenge.device_proof !== proof)
    )
      return null;

    if (!this.otp.matches(code, challenge.code_hash)) {
      await client.query(
        `UPDATE otp_challenges
         SET attempts = attempts + 1,
             invalidated_at = CASE
               WHEN $2::boolean THEN now()
               ELSE invalidated_at
             END
         WHERE id = $1`,
        [challenge.id, challenge.attempts + 1 >= OTP_MAX_ATTEMPTS],
      );
      return null;
    }

    return { id: challenge.id };
  }

  private async consumeChallenge(
    client: PoolClient,
    challengeId: string,
  ): Promise<void> {
    await client.query(
      `UPDATE otp_challenges
       SET consumed_at = clock_timestamp()
       WHERE id = $1`,
      [challengeId],
    );
  }

  private async deleteUnverifiedUser(userId: string): Promise<void> {
    try {
      await this.database.pool.query(
        `DELETE FROM users
         WHERE id = $1 AND email_verified_at IS NULL`,
        [userId],
      );
    } catch (error) {
      this.logCleanupFailure('Failed to remove unverified user', error);
    }
  }

  private async invalidateIssuedOtp(challengeId: string): Promise<void> {
    try {
      await this.otp.invalidateChallenge(challengeId);
    } catch (error) {
      this.logCleanupFailure('Failed to invalidate OTP challenge', error);
    }
  }

  private logCleanupFailure(message: string, error: unknown): void {
    this.logger.error(
      message,
      error instanceof Error ? error.stack : String(error),
    );
  }
}
