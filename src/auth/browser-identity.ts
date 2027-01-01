import {
  Injectable,
  UnauthorizedException,
  ForbiddenException,
} from '@nestjs/common';
import type { Request } from 'express';
import { parseCookieValue } from './auth.utils.js';
import { TokenService } from './token.service.js';
import { SessionService } from './session.service.js';
@Injectable()
export class BrowserIdentity {
  constructor(
    private tokens: TokenService,
    private sessions: SessionService,
  ) {}
  async current(req: Request) {
    if (req.get('X-Kicks-Client') !== 'web') throw new ForbiddenException();
    const token = parseCookieValue(req.headers.cookie, 'kicks_access');
    if (!token) throw new UnauthorizedException();
    const claims = await this.tokens.verifyAccessToken(token);
    if (!(await this.sessions.findActiveUser(claims.sub, claims.sid)))
      throw new UnauthorizedException();
    return claims;
  }

  canEdit(sub: string) {
    return !!process.env.ARCHIVE_EDITOR_IDS?.split(',').some(
      (id) => id.trim() === sub,
    );
  }
  async editor(req: Request) {
    const { sub } = await this.current(req);
    if (!this.canEdit(sub)) throw new ForbiddenException();
    return sub;
  }
}
