import { SetMetadata } from '@nestjs/common';

export const CLIENT_ALLOWED_KEY = 'rbac:client_allowed';

/**
 * Opens one route to CLIENT_USER. Without it `ClientAccessGuard` refuses the
 * route to them, whatever `@RequirePermission()` or `@AuthedOnly()` say; the
 * normal permission check still runs afterwards.
 *
 * Method only: the guard never reads it from the class, so a handler added
 * later starts closed. Every use is pinned in `client-access.guard.spec.ts`.
 */
export const ClientAllowed = () => SetMetadata(CLIENT_ALLOWED_KEY, true);
