import { CanActivate, ExecutionContext, ForbiddenException, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Request } from 'express';
import { isProgrammatic, type AuthedUser } from '../common/current-user.decorator.js';
import { IS_PUBLIC_KEY } from '../common/public.decorator.js';
import { CLIENT_ALLOWED_KEY } from './client-allowed.decorator.js';
import { isInternalRole } from './internal-role.js';

/**
 * What a client user is refused with. Deliberately says nothing about the
 * route: a closed feature and an unknown one look the same.
 */
const REFUSED = 'Not available for this account.';

/**
 * Default deny for CLIENT_USER. Runs on every non-public route after
 * `AuthGuard`, independent of the permission rules, so `@AuthedOnly()` and
 * `@MfaSetupAllowed()` routes are covered too. Only handlers marked
 * `@ClientAllowed()` are open, and only to a browser session: API keys and
 * AI connections of a client user are refused everywhere.
 *
 * Fails closed: no user, or a role it does not know, is a refusal.
 */
@Injectable()
export class ClientAccessGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(ctx: ExecutionContext): boolean {
    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [
      ctx.getHandler(),
      ctx.getClass(),
    ]);
    if (isPublic) return true;

    const user = ctx.switchToHttp().getRequest<Request & { user?: AuthedUser }>().user;
    if (isInternalRole(user?.role)) return true;

    if (
      user?.role === 'CLIENT_USER' &&
      !isProgrammatic(user) &&
      this.reflector.get<boolean>(CLIENT_ALLOWED_KEY, ctx.getHandler()) === true
    ) {
      return true;
    }
    throw new ForbiddenException(REFUSED);
  }
}
