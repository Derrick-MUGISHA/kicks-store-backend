import { TokenService } from './token.service.js';
import { DEVICE_TTL_SECONDS, newDeviceToken } from './device-trust.js';
import { AuthRateGuard } from './auth-rate.guard.js';
import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  Get,
  applyDecorators,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Query,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import {
  ApiAcceptedResponse,
  ApiBadRequestResponse,
  ApiBearerAuth,
  ApiConflictResponse,
  ApiGoneResponse,
  ApiHeader,
  ApiNoContentResponse,
  ApiOkResponse,
  ApiOperation,
  ApiQuery,
  ApiParam,
  ApiResponse,
  ApiServiceUnavailableResponse,
  ApiTags,
  ApiTooManyRequestsResponse,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import type { Response } from 'express';
import { AuthGuard } from './auth.guard.js';
import { AuthService } from './auth.service.js';
import type {
  AuthResponse,
  HttpRequestLike,
  UserProfile,
} from './auth.types.js';
import { parseCookieValue, timingSafeStringEqual } from './auth.utils.js';
import { CurrentUser } from './current-user.decorator.js';
import { ChangePasswordDto } from './dto/change-password.dto.js';
import { EmailDto } from './dto/email.dto.js';
import { LoginDto } from './dto/login.dto.js';
import { MessageResponseDto } from './dto/message-response.dto.js';
import { RefreshTokenDto } from './dto/refresh-token.dto.js';
import { RegisterDto } from './dto/register.dto.js';
import { ResendOtpDto } from './dto/resend-otp.dto.js';
import { ResetPasswordDto } from './dto/reset-password.dto.js';
import { SessionResponseDto } from './dto/session-response.dto.js';
import {
  LoginChallengeDto,
  TokenResponseDto,
} from './dto/token-response.dto.js';
import { UserProfileDto } from './dto/user-profile.dto.js';
import { VerifyOtpDto } from './dto/verify-otp.dto.js';
import { OAuthService, type OAuthProvider } from './oauth.service.js';
import {
  getHeader,
  getRequestContext,
  toSessionMetadata,
} from './request-metadata.js';
import { SessionService } from './session.service.js';

function ProfileHeader() {
  return ApiHeader({
    name: 'X-Profile-Key',
    required: false,
    description:
      'Base64url-encoded public P-256 JWK for the encrypted profile claim.',
  });
}

export function deviceContext(request: HttpRequestLike, response: Response) {
  const context = getRequestContext(request);
  if (
    !context.deviceToken ||
    !/^[A-Za-z0-9_-]{43}$/.test(context.deviceToken)
  ) {
    context.deviceToken = newDeviceToken();
    response.cookie('kicks_device', context.deviceToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      path: '/auth',
      maxAge: DEVICE_TTL_SECONDS * 1000,
    });
  }
  return context;
}

const OAUTH_STATE_COOKIE = 'kicks_oauth_state';
const OAUTH_STATE_COOKIE_PATH = '/auth';
const OAUTH_STATE_COOKIE_MAX_AGE_MS = 10 * 60 * 1000;

function OAuthCallbackParameters() {
  return applyDecorators(
    ApiQuery({
      name: 'code',
      type: String,
      required: true,
      example: 'provider-authorization-code',
      description: 'Single-use authorization code supplied by the provider.',
    }),
    ApiQuery({
      name: 'state',
      type: String,
      required: true,
      example: 'state-from-authorization-redirect',
      description: 'Return the original state in the same browser.',
    }),
    ApiQuery({
      name: 'error',
      type: String,
      required: false,
      example: 'access_denied',
      description: 'Only sent on failure. Omit for successful sign-in.',
    }),
  );
}

@ApiTags('auth')
@Controller('auth')
@UseGuards(AuthRateGuard)
@ApiTooManyRequestsResponse({
  description: 'Request limit reached. Wait before retrying.',
})
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly oauthService: OAuthService,
    private readonly sessionService: SessionService,
    private readonly tokens: TokenService,
  ) {}

  @Get('jwks')
  @ApiOperation({ summary: 'Public JWT verification keys' })
  jwks() {
    return this.tokens.jwks();
  }

  @Post('register')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiOperation({
    summary: 'Register with email (optional password)',
    description:
      'Requests registration. A 202 response does not confirm account status or email delivery. Provide only email for passwordless registration, or include a password for password sign-in. Verification confirms the address without starting a session.',
  })
  @ApiAcceptedResponse({ type: MessageResponseDto })
  @ApiBadRequestResponse({
    description: 'Invalid email, password or timezone.',
  })
  @ApiHeader({
    name: 'X-Timezone',
    schema: { type: 'string', example: 'Africa/Kigali' },
    required: false,
    description:
      'Browser IANA timezone, for example Africa/Kampala. Defaults to UTC; the request body timezone takes precedence.',
  })
  register(
    @Body() dto: RegisterDto,
    @Req() request: HttpRequestLike,
  ): Promise<MessageResponseDto> {
    return this.authService.register(dto.email, dto.password, {
      name: dto.name,
      phone: dto.phone,
      privacyAccepted: dto.privacyAccepted,
      timezone: dto.timezone ?? getHeader(request, 'x-timezone'),
      userAgent: getHeader(request, 'user-agent'),
    });
  }

  @Post('otp/verify')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Verify an email verification code',
    description:
      'Confirms the email and remembers this browser. Sign in separately. Unverified accounts expire 24 hours after registration.',
  })
  @ApiOkResponse({ type: MessageResponseDto })
  @ApiBadRequestResponse({
    description: 'Invalid or expired verification code.',
  })
  verifyEmail(
    @Body() dto: VerifyOtpDto,
    @Req() request: HttpRequestLike,
    @Res({ passthrough: true }) response: Response,
  ): Promise<MessageResponseDto> {
    return this.authService.verifyEmailOtp(
      dto.email,
      dto.code,
      deviceContext(request, response),
    );
  }

  @Post('otp/resend')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiOperation({
    summary: 'Resend an email verification code',
    description:
      'Requests a replacement for an eligible account. Wait 60 seconds between requests.',
  })
  @ApiAcceptedResponse({ type: MessageResponseDto })
  @ApiBadRequestResponse({ description: 'Invalid email address.' })
  resendOtp(@Body() dto: ResendOtpDto): Promise<MessageResponseDto> {
    return this.authService.resendVerificationOtp(dto.email);
  }

  @ProfileHeader()
  @Post('login')
  @ApiAcceptedResponse({
    type: LoginChallengeDto,
    description: 'New device or location. Verify the code in the same browser.',
  })
  @ApiServiceUnavailableResponse({
    description: 'The login code could not be sent.',
  })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Sign in with email and password',
    description:
      'Returns two JWTs for a trusted browser and location. Otherwise continue with POST /auth/login/otp/verify.',
  })
  @ApiOkResponse({ type: TokenResponseDto })
  @ApiUnauthorizedResponse({ description: 'Invalid email or password.' })
  @ApiGoneResponse({
    description: 'The unverified account expired and was removed.',
  })
  @ApiResponse({
    status: HttpStatus.FORBIDDEN,
    description: 'Email address has not been verified.',
  })
  async login(
    @Body() dto: LoginDto,
    @Req() request: HttpRequestLike,
    @Res({ passthrough: true }) response: Response,
  ): Promise<TokenResponseDto | LoginChallengeDto> {
    const result = await this.authService.login(
      dto.email,
      dto.password,
      deviceContext(request, response),
    );
    if ('otpRequired' in result) response.status(HttpStatus.ACCEPTED);
    return result;
  }

  @Post('login/otp/request')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiOperation({
    summary: 'Request an email login code',
    description:
      'Requests a code for a verified passwordless account. Password accounts must use POST /auth/login first. A 202 response does not confirm delivery. Wait 60 seconds before requesting another code.',
  })
  @ApiAcceptedResponse({ type: MessageResponseDto })
  @ApiBadRequestResponse({ description: 'Invalid email address.' })
  requestLoginOtp(@Body() dto: EmailDto): Promise<MessageResponseDto> {
    return this.authService.requestLoginOtp(dto.email);
  }

  @ProfileHeader()
  @Post('login/otp/verify')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Sign in with an email login code',
    description:
      'Consumes a valid login code and returns access and refresh tokens.',
  })
  @ApiOkResponse({ type: TokenResponseDto })
  @ApiBadRequestResponse({ description: 'Invalid or expired login code.' })
  loginWithOtp(
    @Body() dto: VerifyOtpDto,
    @Req() request: HttpRequestLike,
    @Res({ passthrough: true }) response: Response,
  ): Promise<TokenResponseDto> {
    return this.authService.loginWithOtp(
      dto.email,
      dto.code,
      deviceContext(request, response),
    );
  }

  @Post('password/forgot')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiOperation({
    summary: 'Request a password reset code',
    description:
      'Sends a six-digit password reset code to a verified account. A 202 response does not confirm delivery. Wait 60 seconds before requesting another code.',
  })
  @ApiAcceptedResponse({ type: MessageResponseDto })
  @ApiBadRequestResponse({ description: 'Invalid email address.' })
  requestPasswordReset(@Body() dto: EmailDto): Promise<MessageResponseDto> {
    return this.authService.requestPasswordReset(dto.email);
  }

  @Post('password/reset')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Reset a forgotten password',
    description:
      'Consumes a valid password reset code, hashes the new password with Argon2id and revokes all sessions and pending codes.',
  })
  @ApiOkResponse({ type: MessageResponseDto })
  @ApiBadRequestResponse({
    description: 'Invalid or expired password reset code.',
  })
  resetPassword(@Body() dto: ResetPasswordDto): Promise<MessageResponseDto> {
    return this.authService.resetPassword(dto.email, dto.code, dto.newPassword);
  }

  @Post('password/change')
  @HttpCode(HttpStatus.OK)
  @ApiBearerAuth()
  @UseGuards(AuthGuard)
  @ApiOperation({
    summary: 'Change the current account password',
    description:
      'Verifies the current password, stores the new Argon2id hash and revokes all sessions and pending codes.',
  })
  @ApiOkResponse({ type: MessageResponseDto })
  @ApiBadRequestResponse({ description: 'Current password is incorrect.' })
  @ApiUnauthorizedResponse({ description: 'Authentication required.' })
  changePassword(
    @CurrentUser() user: { id: string },
    @Body() dto: ChangePasswordDto,
  ): Promise<MessageResponseDto> {
    return this.authService.changePassword(
      user.id,
      dto.currentPassword,
      dto.newPassword,
    );
  }

  @ProfileHeader()
  @Post('refresh')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Rotate a refresh token',
    description:
      'Closes the current session and returns a new token pair. Send only one refresh request at a time. Reusing a revoked token revokes every session for that account.',
  })
  @ApiOkResponse({ type: TokenResponseDto })
  @ApiUnauthorizedResponse({
    description: 'Invalid, expired or already used refresh token.',
  })
  refresh(
    @Body() dto: RefreshTokenDto,
    @Req() request: HttpRequestLike,
  ): Promise<TokenResponseDto> {
    return this.sessionService.rotateRefreshToken(
      dto.refreshToken,
      toSessionMetadata(getRequestContext(request)),
    );
  }

  @Get('me')
  @ApiBearerAuth()
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'Get the authenticated user profile' })
  @ApiOkResponse({ type: UserProfileDto })
  @ApiUnauthorizedResponse({ description: 'Authentication required.' })
  me(@CurrentUser() user: { id: string }): Promise<UserProfile> {
    return this.sessionService.getProfile(user.id);
  }

  @Get('sessions')
  @ApiBearerAuth()
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'List active sessions for the current user' })
  @ApiOkResponse({ type: SessionResponseDto, isArray: true })
  @ApiUnauthorizedResponse({ description: 'Authentication required.' })
  sessions(@CurrentUser() user: { id: string }): Promise<SessionResponseDto[]> {
    return this.sessionService.listSessions(user.id);
  }

  @Delete('sessions/:id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiBearerAuth()
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'Revoke one active session' })
  @ApiParam({
    name: 'id',
    format: 'uuid',
    type: String,
    example: 'a728eb5c-5a21-4125-8af8-11fef946247d',
    description: 'Session ID returned by GET /auth/sessions.',
  })
  @ApiNoContentResponse({ description: 'Session revoked.' })
  @ApiUnauthorizedResponse({ description: 'Authentication required.' })
  @ApiResponse({ status: 404, description: 'Active session not found.' })
  async revokeSession(
    @CurrentUser() user: { id: string },
    @Param('id', ParseUUIDPipe) sessionId: string,
  ): Promise<void> {
    await this.sessionService.revokeSessionOrFail(user.id, sessionId);
  }

  @Post('logout')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiBearerAuth()
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'Sign out of the current session' })
  @ApiNoContentResponse({ description: 'Signed out.' })
  @ApiUnauthorizedResponse({ description: 'Authentication required.' })
  async logout(
    @CurrentUser() user: { id: string; sessionId: string },
  ): Promise<void> {
    await this.sessionService.revokeSession(user.id, user.sessionId);
  }

  @Post('logout/all')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiBearerAuth()
  @UseGuards(AuthGuard)
  @ApiOperation({ summary: 'Sign out of every session' })
  @ApiNoContentResponse({ description: 'All sessions revoked.' })
  @ApiUnauthorizedResponse({ description: 'Authentication required.' })
  async logoutAll(@CurrentUser() user: { id: string }): Promise<void> {
    await this.sessionService.revokeAllSessions(user.id);
  }

  @Get('google')
  @ApiOperation({
    summary: 'Start Google sign-in',
    description:
      'Redirects to Google OAuth. Configure GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI.',
  })
  @ApiQuery({
    name: 'timezone',
    type: String,
    example: 'Africa/Kigali',
    required: false,
    description: 'Browser IANA timezone. Falls back to X-Timezone or UTC.',
  })
  @ApiResponse({ status: HttpStatus.FOUND, description: 'Redirect to Google.' })
  @ApiServiceUnavailableResponse({
    description: 'Google login is not configured.',
  })
  startGoogle(
    @Query('timezone') timezone: string | undefined,
    @Req() request: HttpRequestLike,
    @Res() response: Response,
  ): void {
    this.redirectToOAuth('google', timezone, request, response);
  }

  @Get('google/callback')
  @ApiOperation({
    summary: 'Complete Google sign-in',
    description:
      'Requires the state cookie from the same browser. Exchanges the code and returns a token pair as JSON. Restart sign-in if state expires after ten minutes.',
  })
  @OAuthCallbackParameters()
  @ApiOkResponse({ type: TokenResponseDto })
  @ApiBadRequestResponse({ description: 'Invalid OAuth state or code.' })
  @ApiConflictResponse({
    description:
      'Use the original sign-in method. Accounts are not linked by email.',
  })
  @ApiResponse({ status: 502, description: 'OAuth provider request failed.' })
  googleCallback(
    @Query('code') code: string | undefined,
    @Query('state') state: string | undefined,
    @Query('error') error: string | undefined,
    @Req() request: HttpRequestLike,
    @Res({ passthrough: true }) response: Response,
  ): Promise<TokenResponseDto> {
    return this.completeOAuth('google', code, state, error, request, response);
  }

  @Get('microsoft')
  @ApiOperation({
    summary: 'Start Microsoft sign-in',
    description:
      'Requires an explicitly verified email from Microsoft. Configure MICROSOFT_CLIENT_ID, MICROSOFT_CLIENT_SECRET, MICROSOFT_TENANT_ID and MICROSOFT_REDIRECT_URI.',
  })
  @ApiQuery({
    name: 'timezone',
    type: String,
    example: 'Africa/Kigali',
    required: false,
    description: 'Browser IANA timezone. Falls back to X-Timezone or UTC.',
  })
  @ApiResponse({
    status: HttpStatus.FOUND,
    description: 'Redirect to Microsoft.',
  })
  @ApiServiceUnavailableResponse({
    description: 'Microsoft login is not configured.',
  })
  startMicrosoft(
    @Query('timezone') timezone: string | undefined,
    @Req() request: HttpRequestLike,
    @Res() response: Response,
  ): void {
    this.redirectToOAuth('microsoft', timezone, request, response);
  }

  @Get('microsoft/callback')
  @ApiOperation({
    summary: 'Complete Microsoft sign-in',
    description:
      'Requires the state cookie from the same browser. Exchanges the code and returns a token pair as JSON. Restart sign-in if state expires after ten minutes.',
  })
  @OAuthCallbackParameters()
  @ApiOkResponse({ type: TokenResponseDto })
  @ApiBadRequestResponse({ description: 'Invalid OAuth state or code.' })
  @ApiConflictResponse({
    description:
      'Use the original sign-in method. Accounts are not linked by email.',
  })
  @ApiResponse({ status: 502, description: 'OAuth provider request failed.' })
  microsoftCallback(
    @Query('code') code: string | undefined,
    @Query('state') state: string | undefined,
    @Query('error') error: string | undefined,
    @Req() request: HttpRequestLike,
    @Res({ passthrough: true }) response: Response,
  ): Promise<TokenResponseDto> {
    return this.completeOAuth(
      'microsoft',
      code,
      state,
      error,
      request,
      response,
    );
  }

  @Get('github')
  @ApiOperation({
    summary: 'Start GitHub sign-in',
    description:
      'Redirects to GitHub OAuth. Configure GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET and GITHUB_REDIRECT_URI.',
  })
  @ApiQuery({
    name: 'timezone',
    type: String,
    example: 'Africa/Kigali',
    required: false,
    description: 'Browser IANA timezone. Falls back to X-Timezone or UTC.',
  })
  @ApiResponse({ status: HttpStatus.FOUND, description: 'Redirect to GitHub.' })
  @ApiServiceUnavailableResponse({
    description: 'GitHub login is not configured.',
  })
  startGithub(
    @Query('timezone') timezone: string | undefined,
    @Req() request: HttpRequestLike,
    @Res() response: Response,
  ): void {
    this.redirectToOAuth('github', timezone, request, response);
  }

  @Get('github/callback')
  @ApiOperation({
    summary: 'Complete GitHub sign-in',
    description:
      'Requires the state cookie from the same browser. Exchanges the code and returns a token pair as JSON. Restart sign-in if state expires after ten minutes.',
  })
  @OAuthCallbackParameters()
  @ApiOkResponse({ type: TokenResponseDto })
  @ApiBadRequestResponse({ description: 'Invalid OAuth state or code.' })
  @ApiConflictResponse({
    description:
      'Use the original sign-in method. Accounts are not linked by email.',
  })
  @ApiResponse({ status: 502, description: 'OAuth provider request failed.' })
  githubCallback(
    @Query('code') code: string | undefined,
    @Query('state') state: string | undefined,
    @Query('error') error: string | undefined,
    @Req() request: HttpRequestLike,
    @Res({ passthrough: true }) response: Response,
  ): Promise<TokenResponseDto> {
    return this.completeOAuth('github', code, state, error, request, response);
  }

  private redirectToOAuth(
    provider: OAuthProvider,
    timezone: string | undefined,
    request: HttpRequestLike,
    response: Response,
  ): void {
    const resolvedTimezone = timezone ?? getRequestContext(request).timezone;
    const { url, state } = this.oauthService.buildAuthorizationUrl(
      provider,
      resolvedTimezone,
    );
    response.cookie(OAUTH_STATE_COOKIE, state, {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      path: OAUTH_STATE_COOKIE_PATH,
      maxAge: OAUTH_STATE_COOKIE_MAX_AGE_MS,
    });
    response.redirect(HttpStatus.FOUND, url);
  }

  private completeOAuth(
    provider: OAuthProvider,
    code: string | undefined,
    state: string | undefined,
    error: string | undefined,
    request: HttpRequestLike,
    response: Response,
  ): Promise<AuthResponse> {
    const cookieState = parseCookieValue(
      getHeader(request, 'cookie'),
      OAUTH_STATE_COOKIE,
    );
    response.clearCookie(OAUTH_STATE_COOKIE, {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      path: OAUTH_STATE_COOKIE_PATH,
    });

    if (error) {
      throw new BadRequestException(
        'OAuth sign-in was cancelled or rejected by the provider.',
      );
    }
    if (!state || !cookieState || !timingSafeStringEqual(state, cookieState)) {
      throw new BadRequestException('Invalid or expired OAuth state.');
    }

    return this.oauthService.handleCallback(
      provider,
      code,
      state,
      deviceContext(request, response),
    );
  }
}
