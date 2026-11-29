import { BadRequestException, NotFoundException } from '@nestjs/common';
import { tenantGuarded } from '../prisma/tenant-scope.testing.js';
import { AssetsService } from './assets.service.js';

/**
 * An asset is hidden from client users unless it is shown: its own flag, its
 * company's portal and not archived. Every query on a client path carries the
 * rule; staff queries are unchanged.
 */

const CO = '00000000-0000-4000-8000-0000000000c1';
const ASSET = '00000000-0000-4000-8000-0000000000a1';
const SHOWN = '00000000-0000-4000-8000-0000000000a2';
const HIDDEN = '00000000-0000-4000-8000-0000000000a3';
const LAYOUT = '00000000-0000-4000-8000-0000000000d1';

const client = { id: 'client-1', role: 'CLIENT_USER' } as never;
const staff = { id: 'staff-1', role: 'OPERATOR' } as never;
const RULE = {
  visibleToClients: true,
  archivedAt: null,
  company: { portalEnabled: true, archivedAt: null },
};

function assetRow() {
  return {
    id: ASSET, companyId: CO, assetLayoutId: LAYOUT, name: 'Router', externalId: null, externalSource: null,
    archivedAt: null, createdBy: null, updatedBy: null, createdAt: new Date(0), updatedAt: new Date(0),
    assetLayout: {
      id: LAYOUT, name: 'Devices', slug: 'devices', icon: 'server', color: '#000',
      fields: [
        { id: 'f-ref', slug: 'uplink', name: 'Uplink', fieldType: 'ASSET_REFERENCE', position: 0, isPrimary: false,
          visibleToClients: true, options: {}, archivedAt: null, showInTable: true },
      ],
    },
    fieldValues: [{ assetFieldId: 'f-ref', value: [SHOWN, HIDDEN] }],
  };
}

function build(found: unknown = assetRow()) {
  const refs = [
    { id: SHOWN, name: 'Core switch', archivedAt: null, visibleToClients: true },
    { id: HIDDEN, name: 'Secret host', archivedAt: null, visibleToClients: false },
  ];
  const prisma = {
    asset: {
      findFirst: jest.fn().mockResolvedValue(found),
      findMany: jest.fn(async ({ where, select }: { where: Record<string, unknown>; select?: object }) => {
        if (!select) return [assetRow()];
        const hits = where.visibleToClients === true ? refs.filter((r) => r.visibleToClients) : refs;
        return hits.map(({ id, name, archivedAt }) => ({ id, name, archivedAt }));
      }),
      groupBy: jest.fn().mockResolvedValue([]),
    },
    assetField: { findMany: jest.fn().mockResolvedValue([]) },
    assetVersion: { findMany: jest.fn().mockResolvedValue([]), findFirst: jest.fn().mockResolvedValue(null) },
    integrationSyncRecord: { findMany: jest.fn().mockResolvedValue([]) },
    user: { findMany: jest.fn().mockResolvedValue([]) },
    $queryRaw: jest.fn().mockResolvedValue([]),
  };
  const searchIndex = { matchAssetIds: jest.fn().mockResolvedValue([]) };
  const service = new AssetsService(
    tenantGuarded(prisma, [CO]) as never, {} as never, {} as never, {} as never, {} as never,
    searchIndex as never, {} as never, { isStarred: jest.fn().mockResolvedValue(false) } as never, {} as never,
  );
  for (const name of ['hydrateFileFields', 'hydrateTagFields']) {
    jest.spyOn(service as never, name as never).mockResolvedValue(undefined as never);
  }
  return { service, prisma };
}

describe('asset reads for a client user', () => {
  it('list carries the rule and ignores includeArchived', async () => {
    const { service, prisma } = build();
    await service.list(client, CO, { includeArchived: true, q: 'router' });
    expect(prisma.asset.findMany.mock.calls[0]![0].where).toMatchObject({ companyId: CO, ...RULE });
  });

  it('get carries the rule in the query', async () => {
    const { service, prisma } = build(null);
    await expect(service.get(client, CO, ASSET)).rejects.toBeInstanceOf(NotFoundException);
    expect(prisma.asset.findFirst.mock.calls[0]![0].where).toEqual({ id: ASSET, companyId: CO, ...RULE });
  });

  it('counts only shown assets', async () => {
    const { service, prisma } = build();
    await service.countsByLayout(client, CO);
    expect(prisma.asset.groupBy.mock.calls[0]![0].where).toEqual({ companyId: CO, ...RULE });
  });

  it('version history needs a shown asset', async () => {
    const { service, prisma } = build(null);
    await expect(service.listVersions(client, CO, ASSET, { limit: 10 })).rejects.toBeInstanceOf(NotFoundException);
    expect(prisma.asset.findFirst.mock.calls[0]![0].where).toEqual({ id: ASSET, companyId: CO, ...RULE });
    await expect(service.getVersion(client, CO, ASSET, 1)).rejects.toBeInstanceOf(NotFoundException);
    expect(prisma.asset.findFirst.mock.calls[1]![0].where).toEqual({ id: ASSET, companyId: CO, ...RULE });
  });

  it('names neither a hidden referenced asset nor its id', async () => {
    const { service } = build();
    const out = await service.get(client, CO, ASSET);
    expect(out.references).toEqual({ [SHOWN]: { id: SHOWN, name: 'Core switch', archivedAt: null } });
    expect(out.fieldValues.uplink).toEqual([SHOWN]);
    expect(JSON.stringify(out)).not.toContain(HIDDEN);
    expect(JSON.stringify(out)).not.toContain('Secret host');
  });

  it('cannot filter on a hidden field, and cannot tell it from a missing one', async () => {
    const { service, prisma } = build();
    const asked = service.list(client, CO, { fieldFilters: { internal: 'x' } });
    await expect(asked).rejects.toBeInstanceOf(BadRequestException);
    expect(prisma.assetField.findMany.mock.calls[0]![0].where).toMatchObject({
      slug: { in: ['internal'] },
      archivedAt: null,
      visibleToClients: true,
      assetLayout: { assets: { some: { companyId: CO, ...RULE } } },
    });
    expect(prisma.$queryRaw).not.toHaveBeenCalled();
  });
});

describe('asset reads for staff are unchanged', () => {
  it('no visibility condition on any query', async () => {
    const { service, prisma } = build();
    await service.list(staff, CO, { includeArchived: true });
    expect(prisma.asset.findMany.mock.calls[0]![0].where).toEqual({ companyId: CO });
    await service.get(staff, CO, ASSET);
    expect(prisma.asset.findFirst.mock.calls[0]![0].where).toEqual({ id: ASSET, companyId: CO });
    await service.countsByLayout(staff, CO);
    expect(prisma.asset.groupBy.mock.calls[0]![0].where).toEqual({ companyId: CO, archivedAt: null });
  });

  it('keeps every reference', async () => {
    const { service } = build();
    const out = await service.get(staff, CO, ASSET);
    expect(Object.keys(out.references).sort()).toEqual([SHOWN, HIDDEN]);
    expect(out.fieldValues.uplink).toEqual([SHOWN, HIDDEN]);
  });
});
