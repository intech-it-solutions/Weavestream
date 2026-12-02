// SPDX-License-Identifier: AGPL-3.0-or-later

import { Prisma } from '@prisma/client';
import { isInternalRole } from '../rbac/internal-role.js';

/**
 * What a client user may see: the one definition every client read path uses.
 *
 *   portal on for the company AND company not archived
 *   AND the record's own flag AND the record not archived
 *
 * Membership is not part of it: the permission check and the company id in
 * each query carry that. A field inside a shown asset needs its own flag too.
 *
 * Three forms of the same rule (Prisma filter, row check, SQL). They are
 * compared over the same rows in `client-visibility.db.spec.ts`.
 */

/** Anyone not known to be internal is held to the client rules. */
export function isClientReader(role: string | null | undefined): boolean {
  return !isInternalRole(role);
}

/** Companies a client user may know of. */
export function clientCompanyWhere() {
  return { portalEnabled: true, archivedAt: null } satisfies Prisma.CompanyWhereInput;
}

/** Assets, articles, passwords and domains a client user may see. */
export function clientRecordWhere() {
  return { visibleToClients: true, archivedAt: null, company: clientCompanyWhere() };
}

/**
 * `clientRecordWhere` for a client reader, nothing for anyone else. Spread it
 * LAST into a `where` that already carries `companyId`.
 */
export function clientOnly(
  role: string | null | undefined,
): Partial<ReturnType<typeof clientRecordWhere>> {
  return isClientReader(role) ? clientRecordWhere() : {};
}

/** Asset fields a client user may see inside a shown asset. */
export function clientFieldOnly(
  role: string | null | undefined,
): { visibleToClients?: true; archivedAt?: null } {
  return isClientReader(role) ? { visibleToClients: true, archivedAt: null } : {};
}

/**
 * Whether a new asset starts shown: only when its company has a type rule for
 * the layout. Asked once, on create; later changes of the rule or the asset do
 * not consult it again.
 */
export async function newAssetShown(
  tx: Pick<Prisma.TransactionClient, 'clientVisibilityTypeRule'>,
  companyId: string,
  layoutId: string,
): Promise<boolean> {
  const rule = await tx.clientVisibilityTypeRule.findFirst({
    where: { companyId, layoutId },
    select: { id: true },
  });
  return rule !== null;
}

/** Row form, for a row already loaded with its company. */
export function isShownToClients(row: {
  visibleToClients: boolean;
  archivedAt: Date | null;
  company: { portalEnabled: boolean; archivedAt: Date | null } | null;
}): boolean {
  return (
    row.visibleToClients === true &&
    row.archivedAt === null &&
    row.company !== null &&
    row.company.portalEnabled === true &&
    row.company.archivedAt === null
  );
}

/** Alias of the surrounding query: a constant of the caller, never input. */
function alias(name: string): Prisma.Sql {
  if (!/^[a-z][a-z0-9_]*$/.test(name)) throw new Error(`Not a SQL alias: ${name}`);
  return Prisma.raw(name);
}

/** SQL form of `clientCompanyWhere` for a row with `company_id`. */
export function clientCompanySql(tableAlias: string): Prisma.Sql {
  const t = alias(tableAlias);
  return Prisma.sql`EXISTS (
    SELECT 1 FROM companies portal_co
    WHERE portal_co.id = ${t}.company_id
      AND portal_co.portal_enabled = TRUE AND portal_co.archived_at IS NULL
  )`;
}

/** SQL form of `clientRecordWhere` for an asset, article, password or domain. */
export function clientRecordSql(tableAlias: string): Prisma.Sql {
  const t = alias(tableAlias);
  return Prisma.sql`(${t}.visible_to_clients = TRUE AND ${t}.archived_at IS NULL AND ${clientCompanySql(tableAlias)})`;
}
