import type { UserRole } from '@weavestream/shared';

const STAFF_ROLES: ReadonlySet<string> = new Set<UserRole>(['SUPER_ADMIN', 'OPERATOR', 'CONTRACTOR']);

/**
 * True for the roles the client restrictions do not apply to. An allow list,
 * so a missing or new role is treated as a client user, never as staff.
 */
export function isStaffRole(role: string | null | undefined): boolean {
  return typeof role === 'string' && STAFF_ROLES.has(role);
}
