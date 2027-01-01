import {
  ApiTags,
  ApiHeader,
  ApiOperation,
  ApiAcceptedResponse,
} from '@nestjs/swagger';
import { ChangePasswordDto } from './dto/change-password.dto.js';
import {
  Body,
  Get,
  Delete,
  Param,
  ParseUUIDPipe,
  Controller,
  ForbiddenException,
  HttpCode,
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
import { BrowserIdentity } from './browser-identity.js';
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
@ApiTags('Reader accounts')
@ApiHeader({ name: 'X-Kicks-Client', required: true, example: 'web' })
@Controller('auth/browser')
@UseGuards(AuthRateGuard)
export class BrowserController {
  constructor(
    private identity: BrowserIdentity,
    private auth: AuthService,
    private sessions: SessionService,
    private tokens: TokenService,
    private db: DatabaseService,
  ) {}
  private check(req: Request) {
    if (req.get('X-Kicks-Client') !== 'web') throw new ForbiddenException();
  }
  private async profile(id: string) {
    const { rows } = await this.db.pool.query<{ id: string; name: string }>(
      "SELECT id, COALESCE(NULLIF(trim(display_name),''),split_part(email,'@',1)) AS name FROM users WHERE id=$1 AND email_verified_at IS NOT NULL",
      [id],
    );
    if (!rows[0]) throw new UnauthorizedException();
    return {
      user: {
        ...rows[0],
        ...(this.identity.canEdit(id) ? { canEdit: true } : {}),
        role: 'customer' as const,
      },
    };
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
  @ApiOperation({
    summary: 'Sign in with cookies or request a new-device code',
  })
  @ApiAcceptedResponse({
    description: 'Verify the device using the email code',
  })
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
  @ApiOperation({
    summary: 'Verify the login code and start a browser session',
  })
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
  @ApiOperation({
    summary: 'Restore a reader profile and rotate expired access credentials',
  })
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
      return await this.profile((await this.identity.current(req)).sub);
    } catch (e) {
      if (!(e instanceof UnauthorizedException)) throw e;
    }
    // A browser may still carry cookies after remote sign-out. Do not rotate a closed session.
    const { sub, sid } = await this.tokens.verifyRefreshToken(refresh);
    if (!(await this.sessions.findActiveUser(sub, sid))) {
      this.clear(res);
      return { user: null };
    }
    return this.accept(
      await this.sessions.rotateRefreshToken(
        refresh,
        toSessionMetadata(getRequestContext(req)),
      ),
      res,
    );
  }
  @Get('sessions')
  @ApiOperation({
    summary: 'List active reader devices and identify this browser',
  })
  async devices(@Req() req: Request) {
    const { sub, sid } = await this.identity.current(req);
    return (await this.sessions.listSessions(sub)).map(
      ({ id, deviceName, lastSeenAt }) => ({
        id,
        deviceName,
        lastSeenAt,
        current: id === sid,
      }),
    );
  }
  @Delete('sessions/:id')
  @HttpCode(204)
  @ApiOperation({ summary: 'Revoke a session owned by this reader' })
  async removeDevice(
    @Param('id', ParseUUIDPipe) id: string,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const { sub, sid } = await this.identity.current(req);
    await this.sessions.revokeSessionOrFail(sub, id);
    if (id === sid) this.clear(res);
  }
  @Post('logout/all')
  @HttpCode(204)
  @ApiOperation({ summary: 'Revoke all sessions and remove trusted devices' })
  async revokeAll(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    await this.sessions.revokeAllSessions(
      (await this.identity.current(req)).sub,
    );
    this.clear(res);
  }
  @Post('password/change')
  @HttpCode(204)
  @ApiOperation({ summary: 'Change password and revoke all sessions' })
  async changePassword(
    @Body() body: ChangePasswordDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    await this.auth.changePassword(
      (await this.identity.current(req)).sub,
      body.currentPassword,
      body.newPassword,
    );
    this.clear(res);
  }
  @ApiOperation({ summary: 'Revoke this session and clear reader cookies' })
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
    this.clear(res);
  }
  private clear(res: Response) {
    res.clearCookie('kicks_access', options());
    res.clearCookie('kicks_refresh', options());
  }
}
