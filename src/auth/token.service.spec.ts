import { generateKeyPairSync } from 'node:crypto';
import { vi } from 'vitest';
import {
  base64url,
  compactDecrypt,
  createLocalJWKSet,
  exportJWK,
  generateKeyPair,
  jwtVerify,
} from 'jose';
import { TokenService } from './token.service.js';

describe('TokenService', () => {
  let tokens: TokenService;
  const user = {
    id: '5df4f7a4-3c9d-4ea7-9f7d-9f4f8c0a8f31',
    email: 'customer@example.com',
    emailVerifiedAt: null,
    timezone: 'UTC',
    operatingSystem: 'Linux',
    browser: 'Chrome',
    registrationMethod: 'password',
    registrationProvider: 'email',
    createdAt: '2026-01-01T00:00:00Z',
  } as const;
  beforeAll(() => {
    vi.stubEnv('JWT_SECRET', 'test-only-oauth-secret-at-least-32-characters');
    vi.stubEnv(
      'JWT_SIGNING_KEY',
      generateKeyPairSync('ec', { namedCurve: 'P-256' })
        .privateKey.export({ format: 'der', type: 'pkcs8' })
        .toString('base64'),
    );
    tokens = new TokenService();
  });
  afterAll(() => vi.unstubAllEnvs());

  it('allows public verification and encrypts profile data for the browser key', async () => {
    const browser = await generateKeyPair('ECDH-ES', { crv: 'P-256' });
    const header = base64url.encode(
      JSON.stringify(await exportJWK(browser.publicKey)),
    );
    const pair = await tokens.issuePair(user, 'session', header);
    expect(Object.keys(pair).sort()).toEqual(['accessToken', 'refreshToken']);
    const { payload } = await jwtVerify(
      pair.accessToken,
      createLocalJWKSet(tokens.jwks()),
      {
        algorithms: ['ES256'],
        issuer: 'kicks-store',
        audience: 'kicks-access',
        typ: 'access+jwt',
      },
    );
    expect(JSON.stringify(payload)).not.toContain(user.email);
    const { plaintext } = await compactDecrypt(
      String(payload.profile),
      browser.privateKey,
    );
    expect(JSON.parse(new TextDecoder().decode(plaintext))).toEqual(user);
    const { payload: refresh } = await jwtVerify(
      pair.refreshToken,
      createLocalJWKSet(tokens.jwks()),
    );
    expect(refresh.profile).toBeUndefined();
    expect(tokens.jwks().keys[0]).not.toHaveProperty('d');
  });

  it('rejects expired access and refresh tokens', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      const pair = await tokens.issuePair(user, 'session');
      vi.setSystemTime(
        Date.now() + 1000 * (tokens.getRefreshTokenTtlSeconds() + 1),
      );
      await expect(
        tokens.verifyAccessToken(pair.accessToken),
      ).rejects.toMatchObject({ status: 401 });
      await expect(
        tokens.verifyRefreshToken(pair.refreshToken),
      ).rejects.toMatchObject({ status: 401 });
    } finally {
      vi.useRealTimers();
    }
  });
  it('separates token types and rejects modified signatures', async () => {
    const pair = await tokens.issuePair(user, 'session');
    await expect(tokens.verifyAccessToken(pair.refreshToken)).rejects.toThrow();
    await expect(tokens.verifyRefreshToken(pair.accessToken)).rejects.toThrow();
    const [header, body, signature] = pair.accessToken.split('.');
    const modified =
      (signature.startsWith('A') ? 'B' : 'A') + signature.slice(1);
    await expect(
      tokens.verifyAccessToken([header, body, modified].join('.')),
    ).rejects.toThrow();
  });

  it('keeps OAuth state provider-bound', () => {
    const state = tokens.signOAuthState({
      provider: 'google',
      timezone: 'UTC',
    });
    expect(tokens.verifyOAuthState(state, 'google').timezone).toBe('UTC');
    expect(() => tokens.verifyOAuthState(state, 'github')).toThrow();
  });
});
