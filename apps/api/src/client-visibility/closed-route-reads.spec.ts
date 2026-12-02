import { NotFoundException } from '@nestjs/common';
import { GetRelatedItemsAiTool } from '../ai-tools/tools/get-related-items.tool.js';
import { ExpirationDismissalsService } from '../expirations/expiration-dismissals.service.js';
import { ExpirationsService } from '../expirations/expirations.service.js';
import { IpamService } from '../ipam/ipam.service.js';
import { FULL_PASSWORD_ACCESS } from '../passwords/password-access-policy.js';
import { tenantGuarded } from '../prisma/tenant-scope.testing.js';
import { RelationsService } from '../relations/relations.service.js';

/**
 * Routes that are closed to client users. Their services hold the same rule
 * anyway, so opening a route by mistake shows nothing that is hidden.
 */

const CO = '00000000-0000-4000-8000-0000000000c1';
const ID = '00000000-0000-4000-8000-0000000000a1';
const FIELD = '00000000-0000-4000-8000-0000000000f1';
const client = { id: 'client-1', role: 'CLIENT_USER', passwordAccess: FULL_PASSWORD_ACCESS } as never;
const staff = { id: 'staff-1', role: 'OPERATOR', passwordAccess: FULL_PASSWORD_ACCESS } as never;
const RULE = {
  visibleToClients: true,
  archivedAt: null,
  company: { portalEnabled: true, archivedAt: null },
};
// Passwords add the ws-0g3/ws-eds rule: a credential with its own access list
// is hidden from clients until the client-facing allow-list feature ships.
const PW_RULE = { ...RULE, restrictedToUserIds: { isEmpty: true } };
const none = {} as never;
type Args = { where: Record<string, unknown> };

function model(rows: unknown[] = []) {
  return {
    findFirst: jest.fn(async (_: Args) => null as unknown),
    findMany: jest.fn(async (_: Args) => rows),
  };
}

function world() {
  return {
    asset: model(), article: model(), password: model(), monitoredDomain: model(),
    relation: model(), assetField: model(), assetFieldValue: model(), company: model(),
    expirationDismissal: model(), ipReservation: model(),
    $queryRaw: jest.fn(async (..._: unknown[]) => [] as unknown[]),
  };
}

describe('expiries', () => {
  it('a client sees only shown domains, passwords and visible fields of shown assets', async () => {
    const prisma = world();
    prisma.assetField.findMany.mockResolvedValue([
      { id: FIELD, slug: 'warranty', name: 'Warranty', fieldType: 'DATE', options: { isExpiry: true } },
    ]);
    const service = new ExpirationsService(tenantGuarded(prisma, [CO]) as never, none);
    for (const name of ['listDomainExpirations', 'listPasswordExpirations', 'listAssetFieldExpirations'] as const) {
      await (service as unknown as Record<string, (o: unknown) => Promise<unknown>>)[name]!({ actor: client, companyId: CO });
    }
    expect(prisma.monitoredDomain.findMany.mock.calls[0]![0].where).toMatchObject({ companyId: CO, ...RULE });
    expect(prisma.password.findMany.mock.calls[0]![0].where).toMatchObject({ companyId: CO, ...RULE });
    expect(prisma.assetField.findMany.mock.calls[0]![0].where).toMatchObject({ visibleToClients: true, archivedAt: null });
    expect(prisma.assetFieldValue.findMany.mock.calls[0]![0].where).toMatchObject({ companyId: CO, asset: RULE });
  });

  it.each([
    ['domain', 'tls', 'monitoredDomain'], ['password', 'expiry', 'password'], ['asset-field', FIELD, 'asset'],
  ] as const)('a client cannot dismiss a hidden %s', async (kind, source, table) => {
    const prisma = world();
    const service = new ExpirationDismissalsService(tenantGuarded(prisma, [CO]) as never, none, none);
    const due = (service as unknown as { currentDueDate: (...a: unknown[]) => Promise<unknown> }).currentDueDate(
      client, CO, { kind, entityId: ID, source },
    );
    await expect(due).rejects.toBeInstanceOf(NotFoundException);
    expect(prisma[table].findFirst.mock.calls[0]![0].where).toEqual({ id: ID, companyId: CO, ...RULE });
  });
});

describe('related items', () => {
  it.each(['asset', 'article', 'password'] as const)('a client needs a shown %s to ask for its links', async (kind) => {
    const prisma = world();
    const service = new RelationsService(tenantGuarded(prisma, [CO]) as never);
    await expect(
      service.listRelated({ actor: client, companyId: CO, entityType: kind, entityId: ID }),
    ).rejects.toBeInstanceOf(NotFoundException);
    expect(prisma[kind].findFirst.mock.calls[0]![0].where).toEqual({
      id: ID,
      companyId: CO,
      ...(kind === 'password' ? PW_RULE : RULE),
    });
    expect(prisma.relation.findMany).not.toHaveBeenCalled();
  });

  it('a client gets only shown counterparts; staff queries are unchanged', async () => {
    for (const [actor, rule] of [[client, RULE], [staff, { archivedAt: null }]] as const) {
      const prisma = world();
      prisma.asset.findFirst.mockResolvedValue({ id: ID });
      prisma.relation.findMany.mockResolvedValue([
        { sourceType: 'Asset', sourceId: ID, targetType: 'Asset', targetId: 'a2' },
        { sourceType: 'Asset', sourceId: ID, targetType: 'Article', targetId: 'r2' },
      ]);
      await new RelationsService(tenantGuarded(prisma, [CO]) as never).listRelated({
        actor, companyId: CO, entityType: 'asset', entityId: ID,
      });
      expect(prisma.asset.findMany.mock.calls[0]![0].where).toEqual({ companyId: CO, id: { in: ['a2'] }, ...rule });
      expect(prisma.article.findMany.mock.calls[0]![0].where).toEqual({ companyId: CO, id: { in: ['r2'] }, ...rule });
    }
  });

  it('labels: every link that touches a record that is not shown is left out', async () => {
    const prisma = world();
    await new RelationsService(tenantGuarded(prisma, [CO]) as never).listRelationTypes(CO, undefined, client);
    for (const table of ['asset', 'article', 'password'] as const) {
      expect(prisma[table].findMany.mock.calls[0]![0].where).toEqual({
        companyId: CO,
        NOT: table === 'password' ? PW_RULE : RULE,
      });
    }
  });

  it.each(['asset', 'article'] as const)('the assistant tool needs a shown %s too', async (kind) => {
    const prisma = world();
    const tool = new GetRelatedItemsAiTool(
      none, { can: async () => ({ allowed: true }) } as never, tenantGuarded(prisma, [CO]) as never, none,
    );
    await expect(
      tool.execute({ actor: client } as never, { entity_type: kind, entity_id: ID, entity_name: 'x' }, CO),
    ).rejects.toBeInstanceOf(NotFoundException);
    expect(prisma[kind].findFirst.mock.calls[0]![0].where).toEqual({ id: ID, companyId: CO, ...RULE });
  });
});

describe('subnet occupants', () => {
  it('a client gets only shown assets', async () => {
    const prisma = world();
    const service = new IpamService(tenantGuarded(prisma, [CO]) as never, none);
    await service.listOccupants(CO, '10.0.0.0/24', { clientVisibleOnly: true });
    await service.listOccupants(CO, '10.0.0.0/24');
    const text = (call: unknown[]) => JSON.stringify(call);
    expect(text(prisma.$queryRaw.mock.calls[0]!)).toContain('.visible_to_clients = TRUE AND');
    expect(text(prisma.$queryRaw.mock.calls[0]!)).toContain('portal_enabled');
    expect(text(prisma.$queryRaw.mock.calls[1]!)).not.toContain('portal_enabled');
  });
});
