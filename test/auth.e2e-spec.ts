import { newDeviceToken } from '../src/auth/device-trust.js';
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import type { ExecutionContext } from '@nestjs/common';
import { Pool } from 'pg';
import { vi } from 'vitest';
import { AuthRateGuard } from '../src/auth/auth-rate.guard.js';
import { AuthService } from '../src/auth/auth.service.js';
import { OAuthService } from '../src/auth/oauth.service.js';
import { OtpService } from '../src/auth/otp.service.js';
import { PasswordService } from '../src/auth/password.service.js';
import { SessionService } from '../src/auth/session.service.js';
import { TokenService } from '../src/auth/token.service.js';
import type { MailService } from '../src/auth/mail.service.js';
import type { DatabaseService } from '../src/database.service.js';

const secret = () => randomBytes(32).toString('hex');
const url = process.env.AUTH_TEST_DATABASE_URL;
describe.skipIf(!url)('Authentication with isolated PostgreSQL tables', () => {
  const schema = 'auth_test_' + secret().slice(0, 24);
  const pool = new Pool({
    connectionString: url,
    options: '-c search_path=' + schema,
  });
  const db = { pool } as DatabaseService;
  const tokens = new TokenService();
  const sessions = new SessionService(db, tokens);
  const passwords = new PasswordService();
  const codes = new Map<string, string>();
  const mail = {
    async sendOtp(_email: string, code: string, purpose: string) {
      codes.set(purpose, code);
    },
  } as MailService;
  const auth = new AuthService(
    db,
    passwords,
    new OtpService(db),
    mail,
    sessions,
  );
  const context = {
    browser: 'test',
    operatingSystem: 'test',
    deviceName: null,
    ipAddress: '192.0.2.1',
    deviceToken: newDeviceToken(),
    timezone: 'UTC',
    userAgent: undefined,
  };
  let created = false;
  beforeAll(async () => {
    const target = new URL(url!);
    if (
      !['127.0.0.1', 'localhost', '[::1]'].includes(target.hostname) ||
      target.search
    )
      throw Error('Expected a local test database');
    vi.stubEnv('JWT_SECRET', secret());
    vi.stubEnv('OTP_HASH_SECRET', secret());
    await pool.query('CREATE SCHEMA ' + schema);
    created = true;
    expect(
      (await pool.query('SELECT current_schema() AS name')).rows[0].name,
    ).toBe(schema);
    await pool.query(await readFile('db/schema.sql', 'utf8'));
  });
  afterAll(async () => {
    if (created) await pool.query('DROP SCHEMA ' + schema + ' CASCADE');
    await pool.end();
    vi.unstubAllEnvs();
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('keeps registration responses uniform and invalidates outstanding codes on password changes', async () => {
    const email = 'change@example.invalid',
      password = secret();
    const first = await auth.register(email, password, context);
    expect(await auth.register(email, undefined, context)).toEqual(first);
    const confirmation = await auth.verifyEmailOtp(
      email,
      codes.get('email_verification')!,
      context,
    );
    expect(confirmation).toEqual({ message: 'Email verified successfully.' });
    const user = (
      await pool.query('SELECT id FROM users WHERE email=$1', [email])
    ).rows[0];
    expect(await sessions.listSessions(user.id)).toHaveLength(0);
    await auth.login(email, password, {
      ...context,
      deviceToken: newDeviceToken(),
    });
    await auth.requestPasswordReset(email);
    await auth.changePassword(user.id, password, secret());
    expect(await sessions.listSessions(user.id)).toHaveLength(0);
    expect(
      (
        await pool.query(
          'SELECT id FROM otp_challenges WHERE user_id=$1 AND consumed_at IS NULL AND invalidated_at IS NULL',
          [user.id],
        )
      ).rowCount,
    ).toBe(0);
  });

  it('prevents a stale password check from creating a session after a reset', async () => {
    const email = 'reset@example.invalid',
      password = secret();
    await auth.register(email, password, context);
    const confirmation = await auth.verifyEmailOtp(
      email,
      codes.get('email_verification')!,
      context,
    );
    expect(confirmation).toEqual({ message: 'Email verified successfully.' });
    const user = (
      await pool.query('SELECT id FROM users WHERE email=$1', [email])
    ).rows[0];
    expect(await sessions.listSessions(user.id)).toHaveLength(0);
    await auth.login(email, password, {
      ...context,
      deviceToken: newDeviceToken(),
    });
    await auth.requestPasswordReset(email);
    const verify = passwords.verify.bind(passwords);
    vi.spyOn(passwords, 'verify').mockImplementationOnce(async (...args) => {
      const valid = await verify(...args);
      await auth.resetPassword(email, codes.get('password_reset')!, secret());
      return valid;
    });
    await expect(auth.login(email, password, context)).rejects.toMatchObject({
      status: 401,
    });
    await expect(
      auth.loginWithOtp(email, codes.get('login')!, context),
    ).rejects.toMatchObject({ status: 400 });
    expect(await sessions.listSessions(user.id)).toHaveLength(0);
  });

  it('requires a browser-bound code when the device or location changes', async () => {
    const email = 'trust@example.invalid',
      password = secret();
    await auth.register(email, password, context);
    await auth.verifyEmailOtp(email, codes.get('email_verification')!, context);
    const first = await auth.login(email, password, context);
    if (!('accessToken' in first)) throw new Error('Expected trusted login');
    expect(Object.keys(first).sort()).toEqual(['accessToken', 'refreshToken']);
    const rotated = await sessions.rotateRefreshToken(
      first.refreshToken,
      context,
    );
    expect(rotated.refreshToken).not.toBe(first.refreshToken);
    const other = { ...context, deviceToken: newDeviceToken() };
    await expect(
      sessions.rotateRefreshToken(rotated.refreshToken, other),
    ).rejects.toMatchObject({ status: 401 });
    for (const changed of [
      other,
      { ...other, ipAddress: '192.0.2.2' },
      { ...context, timezone: 'Africa/Kigali' },
    ]) {
      expect(await auth.login(email, password, changed)).toMatchObject({
        otpRequired: true,
      });
      const code = codes.get('login')!;
      await expect(
        auth.loginWithOtp(email, code, context),
      ).rejects.toMatchObject({ status: 400 });
      expect(await auth.loginWithOtp(email, code, changed)).toHaveProperty(
        'accessToken',
      );
      expect(await auth.login(email, password, changed)).toHaveProperty(
        'refreshToken',
      );
    }
  }, 15000);

  it('waits for SMTP before completing registration', async () => {
    let finish!: () => void;
    let started!: () => void;
    const ready = new Promise<void>((resolve) => {
      started = resolve;
    });
    vi.spyOn(mail, 'sendOtp').mockImplementationOnce(
      () =>
        new Promise<void>((resolve) => {
          finish = resolve;
          started();
        }),
    );
    let completed = false;
    const task = auth
      .register('mail@example.invalid', undefined, context)
      .then(() => {
        completed = true;
      });
    await ready;
    await new Promise((resolve) => setImmediate(resolve));
    expect(completed).toBe(false);
    finish();
    await task;
  });

  it('rejects unverified Microsoft data and never links accounts by email', async () => {
    const email = 'provider@example.invalid';
    await auth.register(email, undefined, context);
    const oauth = new OAuthService(db, tokens, sessions);
    vi.stubEnv('MICROSOFT_CLIENT_ID', 'test');
    vi.stubEnv('MICROSOFT_CLIENT_SECRET', secret());
    const profile = { email, sub: 'test-subject' };
    const callback = async (data: object) => {
      vi.stubGlobal(
        'fetch',
        vi
          .fn()
          .mockResolvedValueOnce(Response.json({ access_token: 'test' }))
          .mockResolvedValueOnce(Response.json(data)),
      );
      const { state } = oauth.buildAuthorizationUrl('microsoft', 'UTC');
      return oauth.handleCallback('microsoft', 'code', state, context);
    };
    await expect(callback(profile)).rejects.toMatchObject({ status: 400 });
    await expect(
      callback({ ...profile, email_verified: true }),
    ).rejects.toMatchObject({ status: 409 });
    const verified = {
      ...profile,
      email: 'new@example.invalid',
      email_verified: true,
    };
    const first = await callback(verified);
    const second = await callback(verified);
    expect((await tokens.verifyAccessToken(second.accessToken)).sub).toBe(
      (await tokens.verifyAccessToken(first.accessToken)).sub,
    );
  });

  it('shares normalized email limits and returns a retry interval', async () => {
    const guard = new AuthRateGuard(db);
    const setHeader = vi.fn();
    const request = {
      ip: '127.0.0.1',
      method: 'POST',
      body: { email: 'Account@example.invalid' },
    };
    const ctx = {
      getHandler: () => ({ name: 'login' }),
      switchToHttp: () => ({
        getRequest: () => request,
        getResponse: () => ({ setHeader }),
      }),
    } as unknown as ExecutionContext;
    for (let i = 0; i < 10; i++) await guard.canActivate(ctx);
    request.body.email = ' account@example.invalid ';
    await expect(new AuthRateGuard(db).canActivate(ctx)).rejects.toMatchObject({
      status: 429,
    });
    expect(setHeader).toHaveBeenCalledWith('Retry-After', expect.any(String));
  });
});
