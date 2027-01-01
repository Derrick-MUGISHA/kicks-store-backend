import {
  type CanActivate,
  type ExecutionContext,
  HttpException,
  HttpStatus,
  Injectable,
} from '@nestjs/common';
import { createHmac } from 'node:crypto';
import type { Request, Response } from 'express';
import { DatabaseService } from '../database.service.js';
import { normalizeEmail } from './auth.utils.js';

@Injectable()
export class AuthRateGuard implements CanActivate {
  constructor(private readonly database: DatabaseService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const http = context.switchToHttp();
    const request = http.getRequest<Request>();
    const response = http.getResponse<Response>();
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('Referrer-Policy', 'no-referrer');
    const action = context.getHandler().name;
    const ip = request.ip ?? request.socket.remoteAddress ?? 'unknown';
    const email: unknown = request.body?.email;
    const limit = request.method === 'POST' && action !== 'view' ? 30 : 120;
    await this.check(action, 'ip', ip, limit, response);
    if (request.method === 'POST' && typeof email === 'string') {
      await this.check(action, 'email', normalizeEmail(email), 10, response);
    }
    return true;
  }

  private async check(
    action: string,
    kind: string,
    value: string,
    limit: number,
    response: Response,
  ) {
    const key = process.env.OTP_HASH_SECRET;
    if (!key) throw new Error('OTP_HASH_SECRET is required');
    const bucket = createHmac('sha256', key)
      .update(JSON.stringify(['rate', action, kind, value]))
      .digest('hex');
    const result = await this.database.pool.query<{
      hits: number;
      retry: number;
    }>(
      `INSERT INTO auth_request_limits AS r (bucket, hits, expires_at)
       VALUES ($1, 1, now() + interval '1 minute')
       ON CONFLICT (bucket) DO UPDATE SET
         hits = CASE WHEN r.expires_at <= now() THEN 1 ELSE r.hits + 1 END,
         expires_at = CASE WHEN r.expires_at <= now() THEN excluded.expires_at ELSE r.expires_at END
       RETURNING hits, ceil(extract(epoch FROM expires_at - now()))::int AS retry`,
      [bucket],
    );
    const { hits, retry } = result.rows[0];
    if (hits === 1) {
      await this.database.pool.query(
        `DELETE FROM auth_request_limits WHERE bucket IN
          (SELECT bucket FROM auth_request_limits WHERE expires_at <= now() LIMIT 50)
          AND expires_at <= now()`,
      );
    }
    if (hits > limit) {
      response.setHeader('Retry-After', String(Math.max(1, retry)));
      throw new HttpException(
        'Too many requests. Try again later.',
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }
  }
}
