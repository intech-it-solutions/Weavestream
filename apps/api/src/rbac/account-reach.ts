import { ForbiddenException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import {
  passwordAccessForCompany,
  readMembershipPasswordAccess,
  type GlobalAccess,
} from '@weavestream/shared';
import type { AuthedUser } from '../common/current-user.decorator.js';
import { passesGlobalPasswordPolicy, resolvePasswordAccessScope } from '../passwords/password-access-policy.js';
import { readPasswordAccessPolicy } from '../settings/settings.service.js';
import { assertActorMayManageTarget } from './actor-authority.js';
import { isInternalRole } from './internal-role.js';
import { isActiveMembership, resolveEffectiveAccess, type MembershipSnapshot } from './permission.service.js';

/** Names no company, so a refusal does not tell where the other account reaches. */
const REFUSED = 'Cannot act on an account that holds access you do not hold';

const LEVEL: Record<GlobalAccess, number> = { NONE: 0, READONLY: 1, FULL: 2 };

const ACCOUNT_SELECT = {
  id: true,
  role: true,
  globalAccess: true,
  platformCapabilities: true,
  isActive: true,
} as const satisfies Prisma.UserSelect;

type Account = Prisma.UserGetPayload<{ select: typeof ACCOUNT_SELECT }>;

function refuse(): never {
  throw new ForbiddenException(REFUSED);
}

/**
 * Resetting an account (re-invite, MFA reset) lets the actor sign in to it,
 * so the actor must already cover what that account can open. This is the
 * company and password half of `assertActorMayManageTarget`, which judges
 * role, capabilities and global access and must have passed first.
 *
 * Refuses unless all hold, for any actor but a SUPER_ADMIN or the account
 * itself:
 *   A. company reach: in each company where either has an active membership
 *      (one can also hold global access down), the actor's effective level is
 *      at least the target's. Skipped for a MEMBERSHIP_MANAGE holder, who
 *      could grant that membership to anyone.
 *   B. password reach: every entry without its own list that the target can
 *      open, the actor can open too. MEMBERSHIP_MANAGE skips the per-company
 *      overrides (its holder sets them), never the global user list.
 *   C. entry lists: no entry names the target and not the actor.
 *      MEMBERSHIP_MANAGE does not help here.
 *
 * Call inside the caller's transaction, after locking the target row. All
 * reads use `tx`, uncached. The actor is read, not locked: two people acting
 * on each other would otherwise wait for one another.
 */
export async function assertActorCoversAccountReach(
  tx: Prisma.TransactionClient,
  actor: Pick<AuthedUser, 'id' | 'role'>,
  targetId: string,
): Promise<void> {
  if (actor.role === 'SUPER_ADMIN' || actor.id === targetId) return;

  const me = await tx.user.findUnique({ where: { id: actor.id }, select: ACCOUNT_SELECT });
  // A client user (or an unknown role) holds no capability and opens nothing here.
  if (!me?.isActive || !isInternalRole(me.role)) refuse();
  if (me.role === 'SUPER_ADMIN') return;
  const target = await tx.user.findUnique({ where: { id: targetId }, select: ACCOUNT_SELECT });
  if (!target || target.role === 'SUPER_ADMIN') refuse();

  const mine = await activeMemberships(tx, me.id);
  const theirs = await activeMemberships(tx, target.id);
  const managesMemberships = me.platformCapabilities.includes('MEMBERSHIP_MANAGE');
  const companies = theirs.map((m) => m.companyId);

  // A. Company reach. Any other company is at each one's global access, which
  // `exceedsAuthority` compares.
  const eitherIn = [...companies, ...mine.map((m) => m.companyId)];
  if (!managesMemberships && eitherIn.some((c) => levelIn(target, theirs, c) > levelIn(me, mine, c))) refuse();

  // B. Entries without their own list.
  const policy = readPasswordAccessPolicy(
    (await tx.systemSetting.findUnique({
      where: { id: 'singleton' },
      select: { passwordAccessMode: true, passwordAccessUserIds: true },
    })) ?? {},
  );
  const myScope = resolvePasswordAccessScope(me, policy, mine);
  // As this actor, ignoring the overrides they could change themselves.
  const iOpen = (companyId: string) =>
    passwordAccessForCompany(managesMemberships ? { ...myScope, denyCompanyIds: [] } : myScope, companyId);

  if (!isInternalRole(target.role)) {
    // A client user opens the entries shown to clients, whatever their list
    // says, and a list naming them gives them nothing. The portal switch is
    // left out: it may be turned on once the account has been taken over.
    if (await hidesShownEntry(tx, me.id, companies, companies.filter((c) => !iOpen(c)))) refuse();
    return;
  }

  // Judged whatever the role, as `exceedsAuthority` does.
  const everywhere = target.globalAccess !== null && target.globalAccess !== 'NONE';
  const theirScope = resolvePasswordAccessScope(target, policy, theirs);
  const listed = passesGlobalPasswordPolicy(target, policy);
  const iAmListed = passesGlobalPasswordPolicy(me, policy);
  if (managesMemberships) {
    // Whether or not a company is in reach today: this actor could add one.
    if (listed && !iAmListed) refuse();
  } else {
    // Where they reach every company, their default meets my default and my
    // own denials. A company where they hold a membership is judged on it.
    if (everywhere && listed && !iAmListed) refuse();
    const compared = everywhere ? [...companies, ...myScope.denyCompanyIds] : companies;
    if (compared.some((c) => passwordAccessForCompany(theirScope, c) && !iOpen(c))) refuse();
  }

  // C. Entries with their own list. A MEMBERSHIP_MANAGE holder can put the
  // account in any company afterwards, so no company is out of its reach.
  if (await listsOnlyTarget(tx, me.id, target.id, everywhere || managesMemberships ? null : companies)) refuse();
}

/**
 * A setup link sets a password and clears MFA, so redeeming it is judged
 * against its issuer as they are now: someone who could not issue it today
 * gets nothing from having issued it earlier. Throws ForbiddenException.
 *
 * A link with no issuer left is refused: every link is issued by a signed-in
 * user, so `created_by` is null only when that user's row was deleted.
 */
export async function assertSetupLinkIssuerStillCovers(
  tx: Prisma.TransactionClient,
  issuerId: string | null,
  targetId: string,
): Promise<void> {
  const issuer = issuerId
    ? await tx.user.findUnique({ where: { id: issuerId }, select: ACCOUNT_SELECT })
    : null;
  const target = await tx.user.findUnique({ where: { id: targetId }, select: ACCOUNT_SELECT });
  if (!issuer?.isActive || !target) refuse();
  const mayManageUsers =
    issuer.role === 'SUPER_ADMIN' ||
    (isInternalRole(issuer.role) && issuer.platformCapabilities.includes('USER_MANAGE'));
  if (!mayManageUsers) refuse();
  assertActorMayManageTarget(issuer, target);
  await assertActorCoversAccountReach(tx, issuer, targetId);
}

async function activeMemberships(tx: Prisma.TransactionClient, userId: string): Promise<MembershipSnapshot[]> {
  const rows = await tx.membership.findMany({
    where: { userId, revokedAt: null },
    select: { companyId: true, role: true, expiresAt: true, revokedAt: true, passwordAccess: true },
  });
  return rows
    .map((r) => ({ ...r, passwordAccess: readMembershipPasswordAccess(r.passwordAccess) }))
    .filter((m) => isActiveMembership(m));
}

/** As the permission resolver: a membership decides, also below global access. */
function levelIn(user: Account, memberships: MembershipSnapshot[], companyId: string): number {
  return LEVEL[resolveEffectiveAccess(user, memberships, companyId) ?? 'NONE'];
}

// Raw SQL for both: the tenant middleware refuses a Password query that spans
// companies outside the caller's scope, and these answer only yes or no.

const uuids = (ids: readonly string[]) => Prisma.join(ids.map((id) => Prisma.sql`${id}::uuid`));

/**
 * Is an unarchived entry shown to clients in `companies` one that `actorId`
 * may not open: on a list without them, or without a list in `closed`?
 */
async function hidesShownEntry(
  tx: Prisma.TransactionClient,
  actorId: string,
  companies: readonly string[],
  closed: readonly string[],
): Promise<boolean> {
  if (companies.length === 0) return false;
  const closedTo =
    closed.length > 0
      ? Prisma.sql`cardinality(p.restricted_to_user_ids) = 0 AND p.company_id IN (${uuids(closed)})`
      : Prisma.sql`FALSE`;
  const rows = await tx.$queryRaw<unknown[]>(Prisma.sql`
    SELECT 1 AS found FROM passwords p
    WHERE p.archived_at IS NULL AND p.visible_to_clients = TRUE
      AND p.company_id IN (${uuids(companies)})
      AND (
        (cardinality(p.restricted_to_user_ids) > 0 AND NOT (${actorId}::uuid = ANY(p.restricted_to_user_ids)))
        OR (${closedTo})
      )
    LIMIT 1
  `);
  return rows.length > 0;
}

/** Is there an unarchived entry whose list has the target and not the actor? `null`: in any company. */
async function listsOnlyTarget(
  tx: Prisma.TransactionClient,
  actorId: string,
  targetId: string,
  companies: readonly string[] | null,
): Promise<boolean> {
  if (companies?.length === 0) return false;
  const inReach = companies ? Prisma.sql`AND p.company_id IN (${uuids(companies)})` : Prisma.empty;
  const rows = await tx.$queryRaw<unknown[]>(Prisma.sql`
    SELECT 1 AS found FROM passwords p
    WHERE p.archived_at IS NULL
      AND ${targetId}::uuid = ANY(p.restricted_to_user_ids)
      AND NOT (${actorId}::uuid = ANY(p.restricted_to_user_ids))
      ${inReach}
    LIMIT 1
  `);
  return rows.length > 0;
}
