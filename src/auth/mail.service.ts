import {
  Injectable,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';
import nodemailer, { type Transporter } from 'nodemailer';
import { OTP_TTL_SECONDS } from './auth.constants.js';
import type { OtpPurpose } from './auth.types.js';

interface OtpEmailContent {
  subject: string;
  label: string;
}

const OTP_EMAILS: Record<OtpPurpose, OtpEmailContent> = {
  email_verification: {
    subject: 'Your Kicks Store verification code',
    label: 'verification code',
  },
  login: {
    subject: 'Your Kicks Store login code',
    label: 'login code',
  },
  password_reset: {
    subject: 'Reset your Kicks Store password',
    label: 'password reset code',
  },
};

@Injectable()
export class MailService {
  private readonly logger = new Logger(MailService.name);
  private transporter?: Transporter;

  async sendOtp(to: string, code: string, purpose: OtpPurpose): Promise<void> {
    const { transporter, from } = this.getConfiguration();
    const minutes = Math.round(OTP_TTL_SECONDS / 60);
    const content = OTP_EMAILS[purpose];

    try {
      await transporter.sendMail({
        from,
        to,
        subject: content.subject,
        text: `Your Kicks Store ${content.label} is ${code}. It expires in ${minutes} minutes.`,
        html: `<p>Your Kicks Store ${content.label} is <strong>${code}</strong>.</p><p>It expires in ${minutes} minutes.</p>`,
      });
    } catch (error) {
      this.logger.error(
        'Failed to send authentication email',
        error instanceof Error ? error.stack : String(error),
      );
      throw new ServiceUnavailableException(
        'Unable to send authentication email. Please try again later.',
      );
    }
  }

  private getConfiguration(): { transporter: Transporter; from: string } {
    const user = process.env.SMTP_USER?.trim();
    const pass = process.env.SMTP_PASS;

    if (!user || !pass) {
      throw new ServiceUnavailableException(
        'Email delivery is not configured.',
      );
    }

    const host = process.env.SMTP_HOST?.trim() || 'smtp.gmail.com';
    const port = parsePort(process.env.SMTP_PORT);
    const secure = parseBoolean(process.env.SMTP_SECURE, true);
    const from = process.env.MAIL_FROM?.trim() || `Kicks Store <${user}>`;

    this.transporter ??= nodemailer.createTransport({
      host,
      port,
      secure,
      auth: { user, pass },
      connectionTimeout: 10_000,
      greetingTimeout: 10_000,
      socketTimeout: 15_000,
    });

    return { transporter: this.transporter, from };
  }
}

function parsePort(value: string | undefined): number {
  const port = value === undefined || value.trim() === '' ? 465 : Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('SMTP_PORT must be a valid TCP port');
  }
  return port;
}

function parseBoolean(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value.trim() === '') return fallback;
  return !['false', '0', 'no'].includes(value.trim().toLowerCase());
}
