import { ConflictException, ForbiddenException, NotFoundException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import type { GlobalAccess, PlatformCapability, UserRole } from '@weavestream/shared';
import type { AuthedUser } from '../common/current-user.decorator.js';
import { lockUserForDelegatedMint } from '../auth/revoke-api-keys.js';

type ActorAuthority = Pick<AuthedUser, 'role' | 'globalAccess' | 'platformCapabilities'>;

export interface OperatorAuthority {
  globalAccess?: GlobalAccess | null;
  platformCapabilities?: readonly PlatformCapability[];
}

/** The authority of an account someone acts on. */
export interface TargetAuthority {
  role: UserRole;
  globalAccess: GlobalAccess | null;
  platformCapabilities: readonly PlatformCapability[];
}

const TARGET_AUTHORITY_SELECT = {
  role: true,
  globalAccess: true,
  platformCapabilities: true,
} as const satisfies Prisma.UserSelect;

const GLOBAL_ACCESS_RANK: Record<GlobalAccess, number> = { NONE: 0, READONLY: 1, FULL: 2 };

function rankOf(access: GlobalAccess | null | undefined): number {
  return access ? GLOBAL_ACCESS_RANK[access] : 0;
}

// The two comparisons every authority rule here is built from: who may act
// on whom, and who may grant what.

/** The capabilities in `wanted` that `base` does not hold. */
function capabilitiesBeyond(
  base: Pick<TargetAuthority, 'platformCapabilities'>,
  wanted: readonly PlatformCapability[],
): PlatformCapability[] {
  const held = new Set(base.platformCapabilities);
  return wanted.filter((cap) => !held.has(cap));
}

/**
 * Is `access` above `base`'s own level? `base`'s `globalAccess` counts for an
 * OPERATOR only, as in the permission resolver.
 */
function globalAccessBeyond(
  base: Pick<TargetAuthority, 'role' | 'globalAccess'>,
  access: GlobalAccess | null | undefined,
): boolean {
  return rankOf(access) > (base.role === 'OPERATOR' ? rankOf(base.globalAccess) : 0);
}

/**
 * True when `account` holds something `base` does not: a platform capability
 * or a higher `globalAccess`. Both count whatever the account's role: the
 * permission resolver honours the first that way, the tenant scope check the
 * second. SUPER_ADMIN is not judged here. Memberships and password access
 * are `assertActorCoversAccountReach`.
 */
export function exceedsAuthority(base: TargetAuthority, account: TargetAuthority): boolean {
  return (
    capabilitiesBeyond(base, account.platformCapabilities).length > 0 ||
    globalAccessBeyond(base, account.globalAccess)
  );
}

/**
 * Holding `user.manage` does not put an actor above every account. Each
 * operation that can reset or take over another account (re-invite, MFA
 * reset, edit, deactivate, session, key or connection revocation) refuses,
 * unless the actor is a SUPER_ADMIN:
 *   - a SUPER_ADMIN target;
 *   - a target that holds any authority the actor lacks (`exceedsAuthority`).
 *     Otherwise resetting that account and signing in to it would hand the
 *     actor that authority.
 *
 * Equal authority is allowed, so peers, and an actor working on their own
 * account, are not refused. Where the row is locked, pass the locked row.
 */
export function assertActorMayManageTarget(actor: ActorAuthority, target: TargetAuthority): void {
  if (actor.role === 'SUPER_ADMIN') return;
  if (target.role === 'SUPER_ADMIN') {
    throw new ForbiddenException('Only SUPER_ADMIN can act on a SUPER_ADMIN account');
  }
  if (exceedsAuthority(actor, target)) {
    throw new ForbiddenException('Cannot act on an account that holds access you do not hold');
  }
}

/**
 * `assertActorMayManageTarget` for the owner of a session, API key or AI
 * connection: share-locks the owner's row, then judges what it holds. The
 * lock makes a concurrent raise of the owner wait, or be seen.
 *
 * Lock order: owner row first, then the session / key / connection row, as in
 * `lockUserForAuthorityChange` callers (user row, then what hangs off it).
 * The super-admin roster lock is taken before any user row and never here, so
 * the two cannot wait on each other. A SUPER_ADMIN is never refused, so
 * nothing is locked for one.
 */
export async function assertActorMayManageOwner(
  tx: Prisma.TransactionClient,
  actor: ActorAuthority,
  ownerId: string,
): Promise<void> {
  if (actor.role === 'SUPER_ADMIN') return;
  await lockUserForDelegatedMint(tx, ownerId);
  const owner = await tx.user.findUnique({ where: { id: ownerId }, select: TARGET_AUTHORITY_SELECT });
  if (!owner) throw new NotFoundException();
  assertActorMayManageTarget(actor, owner);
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
  held?: TargetAuthority,
): void {
  if (actor.role === 'SUPER_ADMIN') return;
  // A value left over on another role has no effect there, so keeping it on
  // a promotion to OPERATOR is a grant.
  const heldAccess = held?.role === 'OPERATOR' ? held.globalAccess : null;

  if (requested.platformCapabilities !== undefined) {
    const missing = capabilitiesBeyond(
      { platformCapabilities: [...actor.platformCapabilities, ...(held?.platformCapabilities ?? [])] },
      requested.platformCapabilities,
    );
    if (missing.length > 0) {
      throw new ForbiddenException(
        `Cannot grant platform capabilities you do not hold: ${missing.join(', ')}`,
      );
    }
  }

  if (
    requested.globalAccess !== undefined &&
    requested.globalAccess !== (heldAccess ?? undefined) &&
    globalAccessBeyond(actor, requested.globalAccess)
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
