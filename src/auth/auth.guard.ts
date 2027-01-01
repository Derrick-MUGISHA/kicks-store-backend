import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import type { HttpRequestLike } from './auth.types.js';
import { getHeader } from './request-metadata.js';
import { SessionService } from './session.service.js';
import { TokenService } from './token.service.js';

@Injectable()
export class AuthGuard implements CanActivate {
  constructor(
    private readonly tokens: TokenService,
    private readonly sessions: SessionService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<HttpRequestLike>();
    const authorization = getHeader(request, 'authorization');
    if (!authorization?.toLowerCase().startsWith('bearer ')) {
      throw new UnauthorizedException('Authentication required.');
    }

    const token = authorization.slice(7).trim();
    if (!token) {
      throw new UnauthorizedException('Authentication required.');
    }

    const payload = await this.tokens.verifyAccessToken(token);
    const user = await this.sessions.findActiveUser(payload.sub, payload.sid);
    if (!user) {
      throw new UnauthorizedException('Session is invalid or expired.');
    }

    request.user = {
      id: user.id,
      email: user.email,
      sessionId: payload.sid,
    };
    return true;
  }
}
