import {
  BadRequestException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from 'node:crypto';
import { CompactEncrypt, SignJWT, importJWK, jwtVerify, base64url } from 'jose';
import type { AuthProvider, AuthResponse, UserProfile } from './auth.types.js';

const MIN_SECRET_LENGTH = 32;
const OAUTH_STATE_TTL_SECONDS = 10 * 60;
const issuer = 'kicks-store';
const algorithm = 'ES256';

export interface OAuthStatePayload {
  provider: AuthProvider;
  timezone?: string;
}

function loadKey() {
  const encoded = process.env.JWT_SIGNING_KEY;
  if (!encoded)
    throw new Error(
      'Set JWT_SIGNING_KEY or run node scripts/init-signing-key.mjs locally',
    );
  const key = createPrivateKey({
    key: Buffer.from(encoded, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  if (key.asymmetricKeyDetails?.namedCurve !== 'prime256v1')
    throw new Error('JWT_SIGNING_KEY must be a P-256 key');
  return key;
}

@Injectable()
export class TokenService {
  private readonly privateKey = loadKey();
  private readonly publicKey = createPublicKey(this.privateKey);
  private readonly kid = createHash('sha256')
    .update(this.publicKey.export({ format: 'der', type: 'spki' }))
    .digest('base64url');

  jwks() {
    return {
      keys: [
        {
          ...this.publicKey.export({ format: 'jwk' }),
          kid: this.kid,
          alg: algorithm,
          use: 'sig',
        },
      ],
    };
  }

  async issuePair(
    user: UserProfile,
    sid: string,
    profileKey?: string,
  ): Promise<AuthResponse> {
    const now = Math.floor(Date.now() / 1000);
    const profile = profileKey
      ? await this.encryptProfile(user, profileKey)
      : undefined;
    const sign = (type: 'access' | 'refresh', ttl: number) =>
      new SignJWT({
        type,
        sid,
        ...(type === 'access' && profile ? { profile } : {}),
      })
        .setProtectedHeader({
          alg: algorithm,
          typ: type + '+jwt',
          kid: this.kid,
        })
        .setSubject(user.id)
        .setIssuer(issuer)
        .setAudience('kicks-' + type)
        .setJti(randomUUID())
        .setIssuedAt(now)
        .setExpirationTime(now + ttl)
        .sign(this.privateKey);
    const [accessToken, refreshToken] = await Promise.all([
      sign('access', readPositiveInt('ACCESS_TOKEN_TTL_SECONDS', 900)),
      sign('refresh', this.getRefreshTokenTtlSeconds()),
    ]);
    return { accessToken, refreshToken };
  }

  // Only accept the public coordinates of a browser-generated P-256 key.
  private async encryptProfile(user: UserProfile, encoded: string) {
    try {
      if (encoded.length > 1024) throw new Error();
      const { kty, crv, x, y, d } = JSON.parse(
        new TextDecoder().decode(base64url.decode(encoded)),
      );
      if (
        kty !== 'EC' ||
        crv !== 'P-256' ||
        d !== undefined ||
        typeof x !== 'string' ||
        typeof y !== 'string'
      )
        throw new Error();
      const publicKey = await importJWK({ kty, crv, x, y }, 'ECDH-ES');
      return await new CompactEncrypt(
        new TextEncoder().encode(JSON.stringify(user)),
      )
        .setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM' })
        .encrypt(publicKey);
    } catch {
      throw new BadRequestException(
        'Invalid X-Profile-Key. Send a base64url-encoded P-256 public JWK.',
      );
    }
  }

  verifyAccessToken(token: string) {
    return this.verify(token, 'access');
  }
  verifyRefreshToken(token: string) {
    return this.verify(token, 'refresh');
  }

  private async verify(token: string, type: 'access' | 'refresh') {
    try {
      const { payload, protectedHeader } = await jwtVerify(
        token,
        this.publicKey,
        {
          issuer,
          audience: 'kicks-' + type,
          typ: type + '+jwt',
          algorithms: [algorithm],
          requiredClaims: ['sub', 'sid', 'exp', 'iat', 'jti'],
        },
      );
      if (
        protectedHeader.kid !== this.kid ||
        payload.type !== type ||
        typeof payload.sub !== 'string' ||
        typeof payload.sid !== 'string'
      )
        throw new Error();
      return { sub: payload.sub, sid: payload.sid };
    } catch {
      throw new UnauthorizedException('Invalid or expired ' + type + ' token.');
    }
  }

  hashRefreshToken(token: string): string {
    return createHash('sha256').update(token).digest('hex');
  }

  getRefreshTokenTtlSeconds(): number {
    return readPositiveInt('REFRESH_TOKEN_TTL_SECONDS', 30 * 24 * 60 * 60);
  }

  signOAuthState(input: OAuthStatePayload): string {
    const now = Math.floor(Date.now() / 1000);
    return this.signJwt({
      type: 'oauth_state',
      provider: input.provider,
      timezone: input.timezone,
      nonce: randomBytes(16).toString('base64url'),
      iat: now,
      exp: now + OAUTH_STATE_TTL_SECONDS,
    });
  }

  verifyOAuthState(
    token: string,
    expectedProvider: AuthProvider,
  ): OAuthStatePayload {
    let payload: Record<string, unknown>;
    try {
      payload = this.verifyJwt(token);
    } catch {
      throw new UnauthorizedException('Invalid or expired OAuth state.');
    }

    if (
      payload.type !== 'oauth_state' ||
      payload.provider !== expectedProvider
    ) {
      throw new UnauthorizedException('Invalid or expired OAuth state.');
    }

    return {
      provider: expectedProvider,
      timezone:
        typeof payload.timezone === 'string' ? payload.timezone : undefined,
    };
  }

  private signJwt(payload: Record<string, unknown>): string {
    const header = Buffer.from(
      JSON.stringify({ alg: 'HS256', typ: 'JWT' }),
    ).toString('base64url');
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const signature = createHmac('sha256', this.getJwtSecret())
      .update(`${header}.${body}`)
      .digest('base64url');
    return `${header}.${body}.${signature}`;
  }

  private verifyJwt(token: string): Record<string, unknown> {
    const parts = token.split('.');
    if (parts.length !== 3) throw new Error('Malformed token');
    const [headerPart, bodyPart, signaturePart] = parts;
    if (!headerPart || !bodyPart || !signaturePart) {
      throw new Error('Malformed token');
    }

    const header = parseJsonPart(headerPart);
    if (header.alg !== 'HS256' || header.typ !== 'JWT') {
      throw new Error('Unsupported token');
    }

    const expected = createHmac('sha256', this.getJwtSecret())
      .update(`${headerPart}.${bodyPart}`)
      .digest('base64url');
    const actualBuffer = Buffer.from(signaturePart, 'base64url');
    const expectedBuffer = Buffer.from(expected, 'base64url');
    if (
      actualBuffer.length !== expectedBuffer.length ||
      !timingSafeEqual(actualBuffer, expectedBuffer)
    ) {
      throw new Error('Invalid signature');
    }

    const payload = parseJsonPart(bodyPart);
    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== 'number' || payload.exp <= now) {
      throw new Error('Expired token');
    }
    return payload;
  }

  private getJwtSecret(): string {
    const secret = process.env.JWT_SECRET;
    if (!secret || secret.length < MIN_SECRET_LENGTH) {
      throw new Error('JWT_SECRET must be at least 32 characters');
    }
    return secret;
  }
}

function parseJsonPart(part: string): Record<string, unknown> {
  return parseJsonObject(Buffer.from(part, 'base64url').toString('utf8'));
}

function parseJsonObject(value: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(value);
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Invalid token payload');
  }
  return parsed as Record<string, unknown>;
}

function readPositiveInt(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error(`${name} must be a positive integer`);
  }
  return value;
}
