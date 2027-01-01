import { BrowserIdentity } from './browser-identity.js';
import { ArchiveController } from '../archive/archive.controller.js';
import { ArchiveService } from '../archive/archive.service.js';
import { BrowserController } from './browser.controller.js';
import { AuthRateGuard } from './auth-rate.guard.js';
import { Module } from '@nestjs/common';
import { DatabaseModule } from '../database.module.js';
import { AuthController } from './auth.controller.js';
import { AuthGuard } from './auth.guard.js';
import { AuthService } from './auth.service.js';
import { MailService } from './mail.service.js';
import { OAuthService } from './oauth.service.js';
import { OtpService } from './otp.service.js';
import { PasswordService } from './password.service.js';
import { SessionService } from './session.service.js';
import { TokenService } from './token.service.js';

@Module({
  imports: [DatabaseModule],
  controllers: [AuthController, BrowserController, ArchiveController],
  providers: [
    BrowserIdentity,
    ArchiveService,
    AuthService,
    AuthGuard,
    AuthRateGuard,
    MailService,
    OAuthService,
    OtpService,
    PasswordService,
    SessionService,
    TokenService,
  ],
  exports: [AuthGuard, SessionService, TokenService],
})
export class AuthModule {}
