import {
  Body,
  Controller,
  ForbiddenException,
  Get,
  HttpCode,
  NotFoundException,
  Param,
  Post,
  Req,
  Res,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { DatabaseService } from '../database.service.js';
import { AuthRateGuard } from './auth-rate.guard.js';
import { deviceContext } from './auth.controller.js';
import { AuthService } from './auth.service.js';
import { parseCookieValue } from './auth.utils.js';
import type { AuthResponse } from './auth.types.js';
import { LoginDto } from './dto/login.dto.js';
import { VerifyOtpDto } from './dto/verify-otp.dto.js';
import { histories } from './histories.js';
import { getRequestContext, toSessionMetadata } from './request-metadata.js';
import { SessionService } from './session.service.js';
import { TokenService } from './token.service.js';

const options = () => ({
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'lax' as const,
  path: '/auth/browser',
});

// Same-origin browser API. A custom header prevents cross-origin form submissions.
@Controller('auth/browser')
@UseGuards(AuthRateGuard)
export class BrowserController {
  constructor(
    private auth: AuthService,
    private sessions: SessionService,
    private tokens: TokenService,
    private db: DatabaseService,
  ) {}
  private check(req: Request) {
    if (req.get('X-Kicks-Client') !== 'web') throw new ForbiddenException();
  }
  private async current(req: Request) {
    this.check(req);
    const token = parseCookieValue(req.headers.cookie, 'kicks_access');
    if (!token) throw new UnauthorizedException();
    const claims = await this.tokens.verifyAccessToken(token);
    if (!(await this.sessions.findActiveUser(claims.sub, claims.sid)))
      throw new UnauthorizedException();
    return claims;
  }
  private async profile(id: string) {
    const { rows } = await this.db.pool.query<{ id: string; name: string }>(
      "SELECT id, COALESCE(NULLIF(trim(display_name),''),split_part(email,'@',1)) AS name FROM users WHERE id=$1 AND email_verified_at IS NOT NULL",
      [id],
    );
    if (!rows[0]) throw new UnauthorizedException();
    return { user: { ...rows[0], role: 'customer' as const } };
  }
  private async accept(pair: AuthResponse, res: Response) {
    const claims = await this.tokens.verifyAccessToken(pair.accessToken);
    const profile = await this.profile(claims.sub);
    const settings = {
      ...options(),
      maxAge: this.tokens.getRefreshTokenTtlSeconds() * 1000,
    };
    res.cookie('kicks_access', pair.accessToken, settings);
    res.cookie('kicks_refresh', pair.refreshToken, settings);
    return profile;
  }
  @Post('login')
  @HttpCode(200)
  async login(
    @Body() body: LoginDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    this.check(req);
    const result = await this.auth.login(
      body.email,
      body.password,
      deviceContext(req, res),
    );
    if ('otpRequired' in result) {
      res.status(202);
      return result;
    }
    return this.accept(result, res);
  }
  @Post('verify')
  @HttpCode(200)
  async loginWithOtp(
    @Body() body: VerifyOtpDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    this.check(req);
    return this.accept(
      await this.auth.loginWithOtp(
        body.email,
        body.code,
        deviceContext(req, res),
      ),
      res,
    );
  }
  @Post('session')
  @HttpCode(200)
  async restore(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    this.check(req);
    const refresh = parseCookieValue(req.headers.cookie, 'kicks_refresh');
    if (!refresh) return { user: null };
    try {
      return await this.profile((await this.current(req)).sub);
    } catch (e) {
      if (!(e instanceof UnauthorizedException)) throw e;
    }
    return this.accept(
      await this.sessions.rotateRefreshToken(
        refresh,
        toSessionMetadata(getRequestContext(req)),
      ),
      res,
    );
  }
  @Get('history/:id/:language')
  async history(
    @Param('id') id: string,
    @Param('language') lang: string,
    @Req() req: Request,
  ) {
    await this.current(req);
    const history = Object.hasOwn(histories, id)
      ? histories[id]?.[lang]
      : undefined;
    if (typeof history !== 'string') throw new NotFoundException();
    return { history };
  }
  @Post('logout')
  @HttpCode(204)
  async logout(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
    this.check(req);
    const refresh = parseCookieValue(req.headers.cookie, 'kicks_refresh');
    if (refresh) {
      try {
        const claims = await this.tokens.verifyRefreshToken(refresh);
        await this.sessions.revokeSession(claims.sub, claims.sid);
      } catch (e) {
        if (!(e instanceof UnauthorizedException)) throw e;
      }
    }
    res.clearCookie('kicks_access', options());
    res.clearCookie('kicks_refresh', options());
  }
}
