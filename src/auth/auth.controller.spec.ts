import type { TokenService } from './token.service.js';
import { vi } from 'vitest';
import { AuthController } from './auth.controller.js';
import type { AuthService } from './auth.service.js';
import type { OAuthService } from './oauth.service.js';
import type { SessionService } from './session.service.js';

describe('Registration metadata', () => {
  const email = 'customer@example.com';
  const register = vi.fn().mockResolvedValue({ message: 'Accepted' });
  const controller = new AuthController(
    { register } as unknown as AuthService,
    {} as OAuthService,
    {} as SessionService,
    {} as TokenService,
  );

  it('reads the browser header and prefers the submitted timezone', async () => {
    const userAgent = 'Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0';
    await controller.register(
      { email, timezone: 'Africa/Kigali' },
      { headers: { 'user-agent': userAgent, 'x-timezone': 'UTC' } },
    );
    expect(register).toHaveBeenLastCalledWith(email, undefined, {
      userAgent,
      timezone: 'Africa/Kigali',
    });
  });

  it('accepts an email without a user agent', async () => {
    await controller.register({ email }, { headers: {} });
    expect(register).toHaveBeenLastCalledWith(email, undefined, {
      userAgent: undefined,
      timezone: undefined,
    });
  });
});
