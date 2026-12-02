import type { UserRole } from '@weavestream/shared';

const INTERNAL_ROLES: ReadonlySet<string> = new Set<UserRole>(['SUPER_ADMIN', 'OPERATOR', 'CONTRACTOR']);

/**
 * True for the roles the client restrictions do not apply to. An allow list,
 * so a missing or new role is treated as a client user, never as internal.
 */
export function isInternalRole(role: string | null | undefined): boolean {
  return typeof role === 'string' && INTERNAL_ROLES.has(role);
}
