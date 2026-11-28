import { ConflictException, ForbiddenException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import type { GlobalAccess, PlatformCapability, UserRole } from '@weavestream/shared';
import type { AuthedUser } from '../common/current-user.decorator.js';

type ActorRole = Pick<AuthedUser, 'role'>;
type ActorAuthority = Pick<AuthedUser, 'role' | 'globalAccess' | 'platformCapabilities'>;

export interface OperatorAuthority {
  globalAccess?: GlobalAccess | null;
  platformCapabilities?: readonly PlatformCapability[];
}

const GLOBAL_ACCESS_RANK: Record<GlobalAccess, number> = { NONE: 0, READONLY: 1, FULL: 2 };

function rankOf(access: GlobalAccess | null | undefined): number {
  return access ? GLOBAL_ACCESS_RANK[access] : 0;
}

/**
 * Holding `user.manage` does not make an actor a SUPER_ADMIN. Every
 * operation that can reset or take over another account (re-invite, MFA
 * reset, edit, deactivate, session or key revocation) refuses a
 * SUPER_ADMIN target unless the actor is one too.
 */
export function assertActorMayManageTarget(actor: ActorRole, targetRole: UserRole): void {
  if (targetRole === 'SUPER_ADMIN' && actor.role !== 'SUPER_ADMIN') {
    throw new ForbiddenException('Only SUPER_ADMIN can act on a SUPER_ADMIN account');
  }
}

/**
 * A non-SUPER_ADMIN may not hand out authority they do not hold: every
 * platform capability granted must be one the actor has, and `globalAccess`
 * may not exceed the actor's own. `held` is the target's current authority,
 * so an edit that leaves a value unchanged is not treated as a grant.
 *
 * The test is on the value being SET, not on the direction of the change:
 * an actor whose own level is NONE cannot move a FULL target to READONLY,
 * because READONLY is still above the actor's own level. They can lower it
 * to NONE (or leave it as it is). Only the target's current value is exempt.
 */
export function assertMayGrantOperatorAuthority(
  actor: ActorAuthority,
  requested: OperatorAuthority,
  held?: { globalAccess: GlobalAccess | null; platformCapabilities: readonly PlatformCapability[] },
): void {
  if (actor.role === 'SUPER_ADMIN') return;

  if (requested.platformCapabilities !== undefined) {
    const alreadyHeld = new Set(held?.platformCapabilities ?? []);
    const actorHolds = new Set(actor.platformCapabilities);
    const missing = requested.platformCapabilities.filter(
      (cap) => !alreadyHeld.has(cap) && !actorHolds.has(cap),
    );
    if (missing.length > 0) {
      throw new ForbiddenException(
        `Cannot grant platform capabilities you do not hold: ${missing.join(', ')}`,
      );
    }
  }

  if (
    requested.globalAccess !== undefined &&
    requested.globalAccess !== (held?.globalAccess ?? undefined) &&
    rankOf(requested.globalAccess) > rankOf(actor.globalAccess)
  ) {
    throw new ForbiddenException('Cannot grant global access above your own');
  }
}

/**
 * Serialize every change that could remove an active SUPER_ADMIN. Locking
 * only the target row is not enough: two admins demoting each other lock
 * different rows, each sees the other still active, and both commit. A
 * transaction-scoped advisory lock gives them one queue. Take it BEFORE any
 * user-row lock so every caller acquires the two in the same order.
 *
 * Selects a constant rather than returning the bare lock call: the function
 * returns `void`, which the query client cannot deserialize.
 */
export async function lockSuperAdminRoster(tx: Prisma.TransactionClient): Promise<void> {
  await tx.$queryRaw(Prisma.sql`
    SELECT 1 AS locked FROM (SELECT pg_advisory_xact_lock(hashtext('weavestream:super-admin-roster'))) AS l
  `);
}

/**
 * Throws unless a SUPER_ADMIN other than `userId` is active. Call after
 * `lockSuperAdminRoster`, inside the same transaction as the write.
 */
export async function assertAnotherActiveSuperAdmin(
  tx: Prisma.TransactionClient,
  userId: string,
): Promise<void> {
  const others = await tx.user.count({
    where: { role: 'SUPER_ADMIN', isActive: true, id: { not: userId } },
  });
  if (others === 0) {
    throw new ConflictException('Cannot demote or deactivate the last active SUPER_ADMIN');
  }
}
