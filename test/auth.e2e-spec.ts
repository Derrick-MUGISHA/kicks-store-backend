import { Test } from '@nestjs/testing';
import { ValidationPipe } from '@nestjs/common';
import request from 'supertest';
import { AuthModule } from '../src/auth/auth.module.js';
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
import { MailService } from '../src/auth/mail.service.js';
import { DatabaseService } from '../src/database.service.js';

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
    await pool.query(await readFile('db/archive-seed.sql', 'utf8'));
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

  it('awaits the SMTP attempt before acknowledging registration', async () => {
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
  async function createHttpApp() {
    const module = await Test.createTestingModule({ imports: [AuthModule] })
      .overrideProvider(DatabaseService)
      .useValue(db)
      .overrideProvider(MailService)
      .useValue(mail)
      .compile();
    const app = module.createNestApplication();
    app.useGlobalPipes(
      new ValidationPipe({
        whitelist: true,
        forbidNonWhitelisted: true,
        transform: true,
      }),
    );
    await app.init();
    return app;
  }

  it('keeps all seeded histories private and supports repeatable initialization', async () => {
    const app = await createHttpApp();
    try {
      const rows = await pool.query('SELECT id,histories FROM archive_shoes');
      const { body } = await request(app.getHttpServer())
        .get('/auth/browser/products')
        .expect(200);
      const payload = JSON.stringify(body);
      expect(rows.rowCount).toBe(20);
      for (const row of rows.rows) {
        for (const [lang, text] of Object.entries(
          row.histories as Record<string, string>,
        )) {
          expect(payload).not.toContain(text);
          const preview = body.products.find(
            (s: { id: string }) => s.id === row.id,
          ).copy[lang].history;
          expect(text.startsWith(preview.slice(0, -1))).toBe(true);
          const fraction = preview.split(' ').length / text.split(' ').length;
          expect(fraction).toBeGreaterThanOrEqual(0.4);
          expect(fraction).toBeLessThanOrEqual(0.6);
        }
      }
      await pool.query(await readFile('db/archive-seed.sql', 'utf8'));
      expect((await pool.query('SELECT id FROM archive_shoes')).rowCount).toBe(
        20,
      );
    } finally {
      await app.close();
    }
  });
  it('manages password, devices, passwordless login and recovery through real controllers', async () => {
    const app = await createHttpApp();
    try {
      const agent = request
        .agent(app.getHttpServer())
        .set('X-Kicks-Client', 'web');

      const email = 'account-http@example.invalid',
        password = secret();
      const address = { email };
      await agent.get('/auth/jwks').expect(200);
      await agent.post('/auth/register').send(address).expect(202);
      await agent.post('/auth/otp/resend').send(address).expect(202);
      await agent
        .post('/auth/otp/verify')
        .send({ email, code: codes.get('email_verification') })
        .expect(200);
      await agent.post('/auth/login/otp/request').send(address).expect(202);
      const code = codes.get('login');
      const first = await agent
        .post('/auth/login/otp/verify')
        .send({ email, code })
        .expect(200);
      await agent
        .post('/auth/login/otp/verify')
        .send({ email, code })
        .expect(400);
      const rotated = await agent
        .post('/auth/refresh')
        .send({ refreshToken: first.body.refreshToken })
        .expect(200);
      const header = 'Bearer ' + rotated.body.accessToken;
      await agent.get('/auth/me').set('Authorization', header).expect(200);
      const active = await agent
        .get('/auth/sessions')
        .set('Authorization', header)
        .expect(200);
      await agent
        .delete('/auth/sessions/' + active.body[0].id)
        .set('Authorization', header)
        .expect(204);
      await agent.get('/auth/me').set('Authorization', header).expect(401);
      await agent.post('/auth/password/forgot').send(address).expect(202);
      await agent
        .post('/auth/password/reset')
        .send({
          email,
          code: codes.get('password_reset'),
          newPassword: password,
        })
        .expect(200);
      const creds = { email, password };
      await agent.post('/auth/browser/login').send(creds).expect(202);
      await agent
        .post('/auth/browser/verify')
        .send({ email, code: codes.get('login') })
        .expect(200);
      const login = async () =>
        'Bearer ' +
        (await agent.post('/auth/login').send(creds).expect(200)).body
          .accessToken;
      const other = await login();
      const devices = await agent.get('/auth/browser/sessions').expect(200);
      expect(devices.body).toHaveLength(2);
      const remote = devices.body.find((d: { current: boolean }) => !d.current);
      await agent.delete('/auth/browser/sessions/' + remote.id).expect(204);
      await agent.delete('/auth/browser/sessions/' + remote.id).expect(404);
      await agent.get('/auth/me').set('Authorization', other).expect(401);
      await agent
        .post('/auth/logout')
        .set('Authorization', await login())
        .expect(204);
      const next = secret();
      await agent
        .post('/auth/browser/password/change')
        .send({ currentPassword: 'wrong-pass', newPassword: next })
        .expect(400);
      await agent
        .post('/auth/browser/password/change')
        .send({ currentPassword: password, newPassword: next })
        .expect(204);
      await agent.get('/auth/browser/sessions').expect(401);
      await agent
        .post('/auth/login')
        .send({ email, password: next })
        .expect(202);
      const verify = async () =>
        'Bearer ' +
        (
          await agent
            .post('/auth/login/otp/verify')
            .send({ email, code: codes.get('login') })
            .expect(200)
        ).body.accessToken;
      await agent
        .post('/auth/password/change')
        .set('Authorization', await verify())
        .send({ currentPassword: next, newPassword: password })
        .expect(200);
      await agent.post('/auth/login').send(creds).expect(202);
      await agent
        .post('/auth/logout/all')
        .set('Authorization', await verify())
        .expect(204);
      for (const provider of ['google', 'github', 'microsoft']) {
        vi.stubEnv(provider.toUpperCase() + '_CLIENT_ID', 'test');
        vi.stubEnv(provider.toUpperCase() + '_CLIENT_SECRET', secret());
        await agent.get('/auth/' + provider).expect(302);
        await agent
          .get('/auth/' + provider + '/callback?code=example&state=wrong')
          .expect(400);
      }
    } finally {
      await app.close();
    }
  }, 15000);
  it('serves only published previews and counts visits once per event', async () => {
    const app = await createHttpApp();
    try {
      const agent = request
        .agent(app.getHttpServer())
        .set('X-Kicks-Client', 'web');

      const base = '/auth/browser/products';
      const list = await agent.get(base).expect(200);
      expect(list.body.total).toBe(20);
      expect(list.body.products).toHaveLength(20);
      expect(JSON.stringify(list.body)).not.toContain('Wings mark');
      expect(
        (await agent.get(base + '?brand=Nike&limit=1&offset=1').expect(200))
          .body.products,
      ).toHaveLength(1);
      expect(
        (await agent.get(base + '?q=peter%20moore&category=court').expect(200))
          .body.total,
      ).toBe(1);
      await agent.get(base + '?limit=101').expect(400);
      await agent.get(base + '?unknown=x').expect(400);
      const path = base + '/jordan-1';
      const product = await agent.get(path).expect(200);
      expect(product.body.copy.en.history).toMatch(/…$/);
      await agent.get(base + '/missing').expect(404);
      const event = { eventId: crypto.randomUUID(), language: 'en' };
      await agent
        .post(path + '/views')
        .send({ language: 'en' })
        .expect(400);
      await agent
        .post(path + '/views')
        .send({ ...event, language: 'invalid' })
        .expect(400);
      await agent
        .post(base + '/missing/views')
        .send(event)
        .expect(404);
      const results = await Promise.all(
        [1, 2].map(() =>
          agent
            .post(path + '/views')
            .send(event)
            .expect(200),
        ),
      );
      expect(results.filter((r) => r.body.recorded)).toHaveLength(1);
      expect(results[0].body.product).toEqual(product.body);
      await agent.get('/auth/browser/saved').expect(401);
      await agent.put('/auth/browser/saved/jordan-1').expect(401);
      await agent.get('/auth/browser/editor/stats').expect(401);
    } finally {
      await app.close();
    }
  });
  it('enforces the browser reading boundary through registration, restore, rotation and logout', async () => {
    const app = await createHttpApp();
    try {
      const agent = request
        .agent(app.getHttpServer())
        .set('X-Kicks-Client', 'web');
      const path = '/auth/browser/history/jordan-1/en';
      const credentials = {
        email: 'reader@example.invalid',
        password: secret(),
      };
      const registration = {
        ...credentials,
        name: 'Reader',
        phone: '123',
        privacyAccepted: true,
      };
      await agent.get(path).expect(401);
      await agent
        .post('/auth/register')
        .send({ ...registration, role: 'admin' })
        .expect(400);
      await agent
        .post('/auth/register')
        .send({ ...registration, privacyAccepted: false })
        .expect(400);
      await agent.post('/auth/register').send(registration).expect(202);
      await agent.post('/auth/browser/login').send(credentials).expect(403);
      const verify = {
        email: credentials.email,
        code: codes.get('email_verification'),
      };
      await agent.post('/auth/otp/verify').send(verify).expect(200);
      await agent.post('/auth/otp/verify').send(verify).expect(400);
      await agent
        .post('/auth/browser/login')
        .send({ ...credentials, password: secret() })
        .expect(401);
      const login = await agent
        .post('/auth/browser/login')
        .send(credentials)
        .expect(200);
      expect(login.body).toEqual({
        user: { name: 'Reader', role: 'customer', id: expect.any(String) },
      });
      const cookies = login.headers['set-cookie'] as unknown as string[];
      expect(cookies.every((c) => c.includes('HttpOnly'))).toBe(true);
      await agent
        .post('/auth/browser/session')
        .send({})
        .expect(200, login.body);
      await agent
        .get(path)
        .expect(200)
        .expect(/Wings mark/);
      await agent
        .get('/auth/browser/history/jordan-1/fr')
        .expect(200)
        .expect(/Dessinée/);
      await agent.get('/auth/browser/history/missing/en').expect(404);
      await request(app.getHttpServer())
        .post('/auth/browser/logout')
        .expect(403);
      const second = request
        .agent(app.getHttpServer())
        .set('X-Kicks-Client', 'web');
      await second.post('/auth/browser/login').send(credentials).expect(202);
      await second
        .post('/auth/browser/verify')
        .send({ email: credentials.email, code: codes.get('login') })
        .expect(200);
      await second.get(path).expect(200);
      const oldSession = await tokens.verifyAccessToken(
        decodeURIComponent(
          cookies
            .find((c) => c.startsWith('kicks_access='))!
            .split(';')[0]
            .slice('kicks_access='.length),
        ),
      );
      vi.useFakeTimers({ toFake: ['Date'] });
      try {
        vi.setSystemTime(Date.now() + 1000 * 3600);
        await agent.get(path).expect(401);
        await agent
          .post('/auth/browser/session')
          .send({})
          .expect(200, login.body);
        await agent.get(path).expect(200);
        expect(
          await sessions.findActiveUser(oldSession.sub, oldSession.sid),
        ).toBeNull();
      } finally {
        vi.useRealTimers();
      }

      const saved = '/auth/browser/saved';
      await agent.put(saved + '/missing').expect(404);
      for (let i = 0; i < 2; i++)
        await agent.put(saved + '/jordan-1').expect(204);
      await agent.get(saved).expect(200, ['jordan-1']);
      await agent.delete(saved + '/jordan-1').expect(204);
      await agent.get(saved).expect(200, []);
      const editor = '/auth/browser/editor';
      await agent.get(editor + '/stats').expect(403);
      await agent.get(editor + '/products/jordan-1').expect(403);
      vi.stubEnv('ARCHIVE_EDITOR_IDS', login.body.user.id);
      const stats = await agent.get(editor + '/stats').expect(200);
      expect(
        stats.body.find((r: { id: string }) => r.id === 'jordan-1').reads,
      ).toBeGreaterThanOrEqual(3);
      const unknown = await agent.get(editor + '/products/nonexistent');
      expect(unknown.status).toBe(404);
      const draft = await agent.get(editor + '/products/jordan-1').expect(200);
      const data = { ...draft.body, revision: 0, published: false };
      const url = editor + '/products/test-shoe';
      const publicUrl = '/auth/browser/products/test-shoe';
      await agent
        .put(url)
        .send({ ...data, source: 'javascript:alert(1)' })
        .expect(400);
      await agent
        .put(url)
        .send({ ...data, copy: [] })
        .expect(400);
      await agent
        .put(url)
        .send({ ...data, copy: { en: { ...data.copy.en, history: 'x' } } })
        .expect(400);
      await agent
        .put(url)
        .send(data)
        .expect(200, { id: 'test-shoe', revision: 1 });
      await agent.put(url).send(data).expect(409);
      await agent.get(publicUrl).expect(404);
      await agent.get('/auth/browser/history/test-shoe/en').expect(404);
      await agent
        .put(url)
        .send({ ...data, revision: 1, published: true })
        .expect(200);
      await agent.get(publicUrl).expect(200);
      const event = { eventId: crypto.randomUUID(), language: 'en' };
      await agent
        .post(publicUrl + '/views')
        .send(event)
        .expect(200);
      await agent
        .post(publicUrl + '/views')
        .send(event)
        .expect(200);
      await agent
        .post(publicUrl + '/views')
        .send({ ...event, eventId: crypto.randomUUID() })
        .expect(200);
      await agent.get('/auth/browser/history/test-shoe/rw').expect(200);
      await agent.get('/auth/browser/history/test-shoe/de').expect(404);
      await agent
        .put(url)
        .send({ ...data, revision: 1 })
        .expect(409);
      await agent
        .put(url)
        .send({ ...data, revision: 2 })
        .expect(200);
      await agent.get(publicUrl).expect(404);
      const totals = await agent.get(editor + '/stats').expect(200);
      expect(
        totals.body.find((r: { id: string }) => r.id === 'test-shoe'),
      ).toMatchObject({
        views: 2,
        reads: 1,
        lastDayViews: 2,
        published: false,
      });
      vi.stubEnv('ARCHIVE_EDITOR_IDS', '');
      await agent.put(url).send(data).expect(403);
      await agent.post('/auth/browser/logout').expect(204);
      await agent.get(path).expect(401);
      await request(app.getHttpServer())
        .get(path)
        .set('X-Kicks-Client', 'web')
        .set(
          'Cookie',
          cookies.map((c) => c.split(';')[0]),
        )
        .expect(401);
      await second.get(path).expect(200);
      await second.post('/auth/browser/logout/all').expect(204);
      await second.get(path).expect(401);
    } finally {
      await app.close();
    }
  }, 15000);
  it('limits OTP attempts, cooldown, expiry and passwordless code reuse', async () => {
    const email = 'codes@example.invalid';
    await auth.register(email, undefined, context);
    const code = codes.get('email_verification')!;
    await auth.resendVerificationOtp(email);
    expect(codes.get('email_verification')).toBe(code);
    for (let i = 0; i < 5; i++)
      await expect(
        auth.verifyEmailOtp(
          email,
          code === '000000' ? '111111' : '000000',
          context,
        ),
      ).rejects.toMatchObject({ status: 400 });
    await expect(
      auth.verifyEmailOtp(email, code, context),
    ).rejects.toMatchObject({ status: 400 });
    await pool.query(
      "UPDATE otp_challenges SET created_at=now()-interval '2 minutes' WHERE email=$1",
      [email],
    );
    await auth.resendVerificationOtp(email);
    await auth.verifyEmailOtp(email, codes.get('email_verification')!, context);
    await auth.requestLoginOtp(email);
    const login = codes.get('login')!;
    await auth.loginWithOtp(email, login, context);
    await expect(
      auth.loginWithOtp(email, login, context),
    ).rejects.toMatchObject({ status: 400 });
    await auth.requestPasswordReset(email);
    await pool.query(
      "UPDATE otp_challenges SET created_at=now()-interval '12 minutes',expires_at=now()-interval '1 minute' WHERE email=$1",
      [email],
    );
    await expect(
      auth.resetPassword(email, codes.get('password_reset')!, secret()),
    ).rejects.toMatchObject({ status: 400 });
  });
  it('rejects replay and prevents cross-account revocation', async () => {
    const email = 'rotate@example.invalid',
      password = secret();
    await auth.register(email, password, context);
    await auth.verifyEmailOtp(email, codes.get('email_verification')!, context);
    const first = await auth.login(email, password, context);
    if (!('accessToken' in first)) throw Error();
    const { sid, sub } = await tokens.verifyAccessToken(first.accessToken);
    expect(await sessions.revokeSession(crypto.randomUUID(), sid)).toBe(false);
    const results = await Promise.allSettled(
      [1, 2].map(() =>
        sessions.rotateRefreshToken(first.refreshToken, context),
      ),
    );
    expect(results.filter((x) => x.status === 'fulfilled')).toHaveLength(1);
    expect(await sessions.listSessions(sub)).toHaveLength(0);
  });

  it('invalidates undelivered codes and expires pending registrations', async () => {
    const email = 'failed@example.invalid';
    vi.spyOn(mail, 'sendOtp').mockRejectedValueOnce(Error('offline'));
    await auth.register(email, undefined, context);

    expect(
      (
        await pool.query(
          'SELECT invalidated_at FROM otp_challenges WHERE email=$1',
          [email],
        )
      ).rows[0].invalidated_at,
    ).toBeTruthy();
    await pool.query(
      "UPDATE users SET created_at=now()-interval '25 hours' WHERE email=$1",
      [email],
    );
    await expect(
      auth.verifyEmailOtp(email, '000000', context),
    ).rejects.toMatchObject({ status: 400 });
    expect(
      (await pool.query('SELECT id FROM users WHERE email=$1', [email]))
        .rowCount,
    ).toBe(0);
  });
  it.each(['google', 'github'] as const)(
    'checks verified %s identity and device on refresh',
    async (provider) => {
      const oauth = new OAuthService(db, tokens, sessions);
      vi.stubEnv(provider.toUpperCase() + '_CLIENT_ID', 'test');
      vi.stubEnv(provider.toUpperCase() + '_CLIENT_SECRET', secret());
      const callback = async (verified: boolean) => {
        const email = provider + '@example.invalid';
        const responses = vi
          .fn()
          .mockResolvedValueOnce(Response.json({ access_token: 'test' }));
        if (provider === 'google')
          responses.mockResolvedValueOnce(
            Response.json({ sub: 'subject', email, email_verified: verified }),
          );
        else
          responses
            .mockResolvedValueOnce(Response.json({ id: 42 }))
            .mockResolvedValueOnce(
              Response.json([{ email, verified, primary: true }]),
            );
        vi.stubGlobal('fetch', responses);
        const { state } = oauth.buildAuthorizationUrl(provider, 'UTC');
        return oauth.handleCallback(provider, 'code', state, context);
      };
      await expect(callback(false)).rejects.toMatchObject({ status: 400 });
      const pair = await callback(true);
      await expect(
        sessions.rotateRefreshToken(pair.refreshToken, {
          ...context,
          deviceToken: newDeviceToken(),
        }),
      ).rejects.toMatchObject({ status: 401 });
      await expect(
        sessions.rotateRefreshToken(pair.refreshToken, context),
      ).resolves.toHaveProperty('accessToken');
    },
  );
});
