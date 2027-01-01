import { rememberDevice } from './device-trust.js';
import {
  BadGatewayException,
  BadRequestException,
  ConflictException,
  Injectable,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';
import { DatabaseService } from '../database.service.js';
import { isEmail } from 'class-validator';
import {
  USER_PROFILE_COLUMNS,
  toUserProfile,
  type UserProfileRow,
} from './auth.mappers.js';
import type {
  AuthResponse,
  RequestContext,
  SessionMetadata,
} from './auth.types.js';
import {
  isUniqueViolation,
  normalizeEmail,
  rollbackQuietly,
} from './auth.utils.js';
import { normalizeTimezone } from './request-metadata.js';
import { SessionService } from './session.service.js';
import { TokenService } from './token.service.js';

export type OAuthProvider = 'google' | 'github' | 'microsoft';

interface ProviderConfig {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  authorizeUrl: string;
  tokenUrl: string;
  scope: string;
}

interface OAuthProfile {
  providerUserId: string;
  email: string;
}

@Injectable()
export class OAuthService {
  private readonly logger = new Logger(OAuthService.name);

  constructor(
    private readonly database: DatabaseService,
    private readonly tokens: TokenService,
    private readonly sessions: SessionService,
  ) {}

  buildAuthorizationUrl(
    provider: OAuthProvider,
    timezone: string | undefined,
  ): { url: string; state: string } {
    let normalizedTimezone: string;
    try {
      normalizedTimezone = normalizeTimezone(timezone);
    } catch {
      throw new BadRequestException('Invalid timezone.');
    }
    const config = this.getConfig(provider);
    const state = this.tokens.signOAuthState({
      provider,
      timezone: normalizedTimezone,
    });
    const params = new URLSearchParams({
      client_id: config.clientId,
      redirect_uri: config.redirectUri,
      response_type: 'code',
      scope: config.scope,
      state,
    });
    if (provider === 'microsoft') {
      params.set('response_mode', 'query');
    }
    return { url: `${config.authorizeUrl}?${params.toString()}`, state };
  }

  async handleCallback(
    provider: OAuthProvider,
    code: string | undefined,
    state: string | undefined,
    context: RequestContext,
  ): Promise<AuthResponse> {
    if (!code) {
      throw new BadRequestException('Missing OAuth authorization code.');
    }
    if (!state) {
      throw new BadRequestException('Missing OAuth state.');
    }

    let stateTimezone: string | undefined;
    try {
      stateTimezone = this.tokens.verifyOAuthState(state, provider).timezone;
    } catch {
      throw new BadRequestException('Invalid or expired OAuth state.');
    }

    const config = this.getConfig(provider);
    const accessToken = await this.exchangeCode(config, code);
    const profile = await this.fetchProfile(provider, accessToken);
    const timezone = this.resolveTimezone(stateTimezone ?? context.timezone);
    if (
      !profile.providerUserId.trim() ||
      !isEmail(profile.email) ||
      profile.email.length > 254
    ) {
      throw new BadRequestException('Invalid provider profile.');
    }
    return this.createProviderSession(provider, profile, {
      ...context,
      timezone,
    });
  }

  private async exchangeCode(
    config: ProviderConfig,
    code: string,
  ): Promise<string> {
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: config.redirectUri,
      client_id: config.clientId,
      client_secret: config.clientSecret,
    });
    const data = await this.requestJson<Record<string, unknown>>(
      config.tokenUrl,
      {
        method: 'POST',
        headers: {
          accept: 'application/json',
          'content-type': 'application/x-www-form-urlencoded',
        },
        body,
      },
    );

    if (typeof data.access_token !== 'string' || !data.access_token) {
      throw new BadGatewayException('OAuth provider did not return a token.');
    }
    return data.access_token;
  }

  private async fetchProfile(
    provider: OAuthProvider,
    accessToken: string,
  ): Promise<OAuthProfile> {
    switch (provider) {
      case 'google':
        return this.fetchGoogleProfile(accessToken);
      case 'microsoft':
        return this.fetchMicrosoftProfile(accessToken);
      case 'github':
        return this.fetchGithubProfile(accessToken);
    }
  }

  private async fetchGoogleProfile(accessToken: string): Promise<OAuthProfile> {
    const data = await this.requestJson<Record<string, unknown>>(
      'https://openidconnect.googleapis.com/v1/userinfo',
      { headers: this.bearerHeaders(accessToken) },
    );
    if (
      (typeof data.sub !== 'string' && typeof data.sub !== 'number') ||
      typeof data.email !== 'string' ||
      !data.email
    ) {
      throw new BadRequestException(
        'Google account did not provide an email address.',
      );
    }
    if (data.email_verified !== true) {
      throw new BadRequestException('Google account email is not verified.');
    }
    return {
      providerUserId: String(data.sub),
      email: normalizeEmail(data.email),
    };
  }

  private async fetchMicrosoftProfile(
    accessToken: string,
  ): Promise<OAuthProfile> {
    const data = await this.requestJson<Record<string, unknown>>(
      'https://graph.microsoft.com/oidc/userinfo',
      { headers: this.bearerHeaders(accessToken) },
    );
    if (
      data.email_verified !== true ||
      typeof data.email !== 'string' ||
      typeof data.sub !== 'string'
    ) {
      throw new BadRequestException(
        'Microsoft did not confirm a verified email. Use email sign-in.',
      );
    }
    return { providerUserId: data.sub, email: normalizeEmail(data.email) };
  }

  private async fetchGithubProfile(accessToken: string): Promise<OAuthProfile> {
    const headers = {
      ...this.bearerHeaders(accessToken),
      accept: 'application/vnd.github+json',
      'user-agent': 'KicksStoreBackend',
    };
    const profile = await this.requestJson<Record<string, unknown>>(
      'https://api.github.com/user',
      { headers },
    );
    if (typeof profile.id !== 'number' && typeof profile.id !== 'string') {
      throw new BadRequestException(
        'GitHub account did not provide an account id.',
      );
    }

    const emails = await this.requestJson<unknown>(
      'https://api.github.com/user/emails',
      { headers },
    );
    if (!Array.isArray(emails)) {
      throw new BadGatewayException('GitHub returned an invalid email list.');
    }
    const verified = emails.filter(
      (
        entry,
      ): entry is { email: string; primary?: boolean; verified: boolean } =>
        typeof entry === 'object' &&
        entry !== null &&
        'email' in entry &&
        typeof entry.email === 'string' &&
        'verified' in entry &&
        entry.verified === true,
    );
    const selected =
      verified.find((entry) => entry.primary === true) ?? verified[0];
    if (!selected) {
      throw new BadRequestException(
        'GitHub account has no verified email address.',
      );
    }

    return {
      providerUserId: String(profile.id),
      email: normalizeEmail(selected.email),
    };
  }

  private async createProviderSession(
    provider: OAuthProvider,
    profile: OAuthProfile,
    metadata: SessionMetadata & { timezone: string },
  ): Promise<AuthResponse> {
    const client = await this.database.pool.connect();
    try {
      await client.query('BEGIN');
      const identityResult = await client.query<UserProfileRow>(
        `SELECT
           u.id,
           u.email,
           u.email_verified_at,
           u.timezone,
           u.operating_system,
           u.browser,
           u.registration_method,
           u.registration_provider,
           u.created_at
         FROM auth_identities i
         JOIN users u ON u.id = i.user_id
         WHERE i.provider = $1::auth_provider
           AND i.provider_user_id = $2
         FOR UPDATE OF u`,
        [provider, profile.providerUserId],
      );
      let user = identityResult.rows[0];
      if (
        user &&
        (!user.email_verified_at || user.registration_provider !== provider)
      ) {
        throw new ConflictException(
          'Sign in with the original account method.',
        );
      }
      // Never convert a matching email into a provider link. The unique
      // email constraint rejects collisions, including pending registrations.
      if (!user) {
        const inserted = await client.query<UserProfileRow>(
          `INSERT INTO users (
             email,
             password_hash,
             email_verified_at,
             timezone,
             operating_system,
             browser,
             registration_method,
             registration_provider
           )
           VALUES (
             $1, NULL, now(), $2, $3, $4,
             $5::auth_method, $6::auth_provider
           )
           RETURNING ${USER_PROFILE_COLUMNS}`,
          [
            profile.email,
            metadata.timezone,
            metadata.operatingSystem,
            metadata.browser,
            provider,
            provider,
          ],
        );
        user = inserted.rows[0];
        if (!user) throw new Error('Failed to create OAuth account');
        await client.query(
          `INSERT INTO auth_identities (user_id, provider, provider_user_id)
           VALUES ($1, $2::auth_provider, $3)`,
          [user.id, provider, profile.providerUserId],
        );
      }
      await rememberDevice(client, user.id, metadata);
      const session = await this.sessions.createSession(
        client,
        toUserProfile(user),
        provider,
        metadata,
      );
      await client.query('COMMIT');
      return session;
    } catch (error) {
      await rollbackQuietly(client);
      if (
        isUniqueViolation(error, 'auth_identities_unique_user_provider') ||
        isUniqueViolation(error, 'auth_identities_unique_provider_account')
      ) {
        throw new ConflictException(
          'This account is already linked to a different provider account.',
        );
      }
      if (isUniqueViolation(error, 'users_email_key')) {
        throw new ConflictException('Unable to link this provider account.');
      }
      throw error;
    } finally {
      client.release();
    }
  }

  private getConfig(provider: OAuthProvider): ProviderConfig {
    const label =
      provider === 'google'
        ? 'Google'
        : provider === 'microsoft'
          ? 'Microsoft'
          : 'GitHub';
    const prefix = provider.toUpperCase();
    const clientId = this.requiredEnv(`${prefix}_CLIENT_ID`, label);
    const clientSecret = this.requiredEnv(`${prefix}_CLIENT_SECRET`, label);
    const redirectUri =
      process.env[`${prefix}_REDIRECT_URI`]?.trim() ||
      `http://127.0.0.1:${process.env.PORT ?? 3000}/auth/${provider}/callback`;

    switch (provider) {
      case 'google':
        return {
          clientId,
          clientSecret,
          redirectUri,
          authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
          tokenUrl: 'https://oauth2.googleapis.com/token',
          scope: 'openid email profile',
        };
      case 'microsoft': {
        const tenant = encodeURIComponent(
          process.env.MICROSOFT_TENANT_ID?.trim() || 'common',
        );
        return {
          clientId,
          clientSecret,
          redirectUri,
          authorizeUrl: `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/authorize`,
          tokenUrl: `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`,
          scope: 'openid profile email',
        };
      }
      case 'github':
        return {
          clientId,
          clientSecret,
          redirectUri,
          authorizeUrl: 'https://github.com/login/oauth/authorize',
          tokenUrl: 'https://github.com/login/oauth/access_token',
          scope: 'read:user user:email',
        };
    }
  }

  private requiredEnv(name: string, label: string): string {
    const value = process.env[name]?.trim();
    if (!value) {
      throw new ServiceUnavailableException(
        `${label} login is not configured.`,
      );
    }
    return value;
  }

  private resolveTimezone(value: string | undefined): string {
    try {
      return normalizeTimezone(value);
    } catch {
      return 'UTC';
    }
  }

  private bearerHeaders(accessToken: string): Record<string, string> {
    return {
      authorization: `Bearer ${accessToken}`,
      accept: 'application/json',
    };
  }

  private async requestJson<T>(url: string, init: RequestInit): Promise<T> {
    let response: Response;
    try {
      response = await fetch(url, {
        ...init,
        signal: AbortSignal.timeout(10_000),
      });
    } catch (error) {
      this.logger.warn(
        `OAuth provider request failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      throw new BadGatewayException('Unable to reach the OAuth provider.');
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      throw new BadGatewayException(
        'OAuth provider returned an invalid response.',
      );
    }
    if (!response.ok) {
      throw new BadGatewayException('OAuth provider rejected the request.');
    }
    return payload as T;
  }
}
