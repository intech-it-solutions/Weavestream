import { BadRequestException } from '@nestjs/common';
import { tenantGuarded } from '../prisma/tenant-scope.testing.js';
import { AssetsService } from './assets.service.js';

/**
 * A new asset is hidden from client users unless a type rule of its company
 * shows its layout. The rule stamps on create only; a restored asset comes
 * back hidden. Both leave an audit trail.
 */

const CO = '00000000-0000-4000-8000-0000000000c1';
const ASSET = '00000000-0000-4000-8000-0000000000a1';
const LAYOUT = '00000000-0000-4000-8000-0000000000d1';
const META = { ip: '127.0.0.1', userAgent: 'jest' };
const actor = { id: 'op-1', role: 'OPERATOR' } as never;

function build(opts: { rule?: boolean; archivedShown?: boolean } = {}) {
  const tx = {
    asset: {
      create: jest.fn(async ({ data }: { data: Record<string, unknown> }) => ({ id: ASSET, ...data })),
      // No row to snapshot: the version history is not what is tested here.
      findFirst: jest.fn(async () => null),
      updateMany: jest.fn(async (_: { data: Record<string, unknown> }) => ({ count: 1 })),
    },
    clientVisibilityTypeRule: {
      findFirst: jest.fn(async (_: unknown) => (opts.rule ? { id: 'rule-1' } : null)),
    },
  };
  const prisma = {
    ...tx,
    asset: {
      ...tx.asset,
      findFirst: jest.fn(async () => ({
        id: ASSET, companyId: CO, archivedAt: new Date(0), visibleToClients: opts.archivedShown ?? false,
      })),
    },
    auditLog: { findMany: jest.fn(async (_: { where: object }) => [] as Array<{ after: unknown }>) },
    $transaction: async (fn: (t: unknown) => Promise<unknown>) => fn(tx),
  };
  const audit = { log: jest.fn(async (_: { before: unknown; after: unknown }) => undefined) };
  const none = {} as never;
  const upsertAsset = jest.fn();
  const passwords = {
    cascadeArchiveFromAsset: jest.fn(async () => ({ archived: 0 })),
    cascadeRestoreFromAsset: jest.fn(async () => ({ restored: 0 })),
  };
  const service = new AssetsService(
    tenantGuarded(prisma, [CO]) as never, audit as never, none, none, none, { upsertAsset } as never,
    passwords as never, none, none,
  );
  for (const [name, value] of [
    ['loadLayout', { id: LAYOUT, archivedAt: null, fields: [] }],
    ['validateValues', {}], ['assertUniqueValues', undefined], ['persistFieldValues', undefined],
    ['linkFileFieldUploadsToAsset', undefined], ['get', { id: ASSET }],
  ] as const) {
    jest.spyOn(service as never, name as never).mockReturnValue(value as never);
  }
  return { service, tx, audit, prisma, upsertAsset, passwords };
}

describe('create', () => {
  const input = { assetLayoutId: LAYOUT, name: 'Router', fieldValues: {} } as never;

  it('stores a hidden asset when no rule applies', async () => {
    const { service, tx, audit } = build();
    await service.create(actor, CO, input, META);
    expect(tx.asset.create.mock.calls[0]![0].data).toMatchObject({ visibleToClients: false });
    expect(tx.clientVisibilityTypeRule.findFirst.mock.calls[0]![0]).toMatchObject({
      where: { companyId: CO, layoutId: LAYOUT },
    });
    expect(audit.log.mock.calls[0]![0].after).toMatchObject({ visibleToClients: false });
  });

  it('stores a shown asset when the type rule applies, and audits it', async () => {
    const { service, tx, audit } = build({ rule: true });
    await service.create(actor, CO, input, META);
    expect(tx.asset.create.mock.calls[0]![0].data).toMatchObject({ visibleToClients: true });
    expect(audit.log.mock.calls[0]![0].after).toMatchObject({ visibleToClients: true });
  });

  it('ignores a flag in the request body', async () => {
    const { service, tx } = build();
    await service.create(actor, CO, { ...(input as object), visibleToClients: true } as never, META);
    expect(tx.asset.create.mock.calls[0]![0].data).toMatchObject({ visibleToClients: false });
  });
});

describe('archive', () => {
  it('clears the flag, so a later sync cannot bring the asset back shown, and audits it', async () => {
    const { service, tx, audit, prisma, upsertAsset, passwords } = build();
    prisma.asset.findFirst.mockResolvedValue({
      id: ASSET, companyId: CO, archivedAt: null as never, visibleToClients: true,
    });
    await service.archive(actor, CO, ASSET, META);
    const { data } = tx.asset.updateMany.mock.calls[0]![0];
    expect(data).toMatchObject({ visibleToClients: false });
    expect(upsertAsset).toHaveBeenCalledWith(tenantGuarded(tx, [CO]), ASSET, CO);
    expect(passwords.cascadeArchiveFromAsset).toHaveBeenCalledWith(CO, ASSET, data.archivedAt);
    expect(audit.log.mock.calls[0]![0]).toMatchObject({
      before: { archivedAt: null, visibleToClients: true },
      after: { visibleToClients: false },
    });
  });
});

describe('two archives at the same time', () => {
  it('the second changes nothing and takes no passwords', async () => {
    const { service, tx, audit, prisma, upsertAsset, passwords } = build();
    prisma.asset.findFirst.mockResolvedValue({
      id: ASSET, companyId: CO, archivedAt: null as never, visibleToClients: true,
    });
    // Archived between the read and the write.
    tx.asset.updateMany.mockResolvedValue({ count: 0 });
    await expect(service.archive(actor, CO, ASSET, META)).rejects.toBeInstanceOf(BadRequestException);
    expect(tx.asset.updateMany.mock.calls[0]![0]).toMatchObject({ where: { id: ASSET, companyId: CO, archivedAt: null } });
    expect(upsertAsset).not.toHaveBeenCalled();
    expect(passwords.cascadeArchiveFromAsset).not.toHaveBeenCalled();
    expect(audit.log).not.toHaveBeenCalled();
  });
});

describe('restore', () => {
  it('asks for only the passwords this archive took', async () => {
    const { service, passwords } = build();
    await service.restore(actor, CO, ASSET, META);
    expect(passwords.cascadeRestoreFromAsset).toHaveBeenCalledWith(CO, ASSET, [new Date(0)]);
  });

  it('also asks for those an earlier archive by hand took, which a sync un-archived without them', async () => {
    const { service, passwords, prisma } = build();
    prisma.auditLog.findMany.mockResolvedValue([
      { after: { archivedAt: '2026-11-01T10:00:00.123Z', cascadedPasswords: 2 } },
      { after: null },
      { after: { archivedAt: 'not a date' } },
      { after: { archivedAt: null } },
    ]);
    await service.restore(actor, CO, ASSET, META);
    expect(prisma.auditLog.findMany.mock.calls[0]![0].where).toEqual({
      companyId: CO, entityType: 'Asset', entityId: ASSET, action: 'asset.archive',
    });
    expect(passwords.cascadeRestoreFromAsset).toHaveBeenCalledWith(CO, ASSET, [
      new Date(0), new Date('2026-11-01T10:00:00.123Z'),
    ]);
  });

  it('brings an asset back hidden, whatever the type rule says, and audits the change', async () => {
    const { service, tx, audit } = build({ rule: true, archivedShown: true });
    await service.restore(actor, CO, ASSET, META);
    expect(tx.asset.updateMany.mock.calls[0]![0].data).toMatchObject({ archivedAt: null, visibleToClients: false });
    expect(audit.log.mock.calls[0]![0]).toMatchObject({
      before: { visibleToClients: true },
      after: { visibleToClients: false },
    });
  });
});
