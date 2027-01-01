import {
  createParamDecorator,
  ExecutionContext,
  UnauthorizedException,
} from '@nestjs/common';
import type { AuthenticatedUser, HttpRequestLike } from './auth.types.js';

export const CurrentUser = createParamDecorator(
  (_data: unknown, context: ExecutionContext): AuthenticatedUser => {
    const request = context
      .switchToHttp()
      .getRequest<HttpRequestLike & { user?: AuthenticatedUser }>();
    if (!request.user) throw new UnauthorizedException();
    return request.user;
  },
);
