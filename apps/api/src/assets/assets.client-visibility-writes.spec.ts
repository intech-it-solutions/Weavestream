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
    $transaction: async (fn: (t: unknown) => Promise<unknown>) => fn(tx),
  };
  const audit = { log: jest.fn(async (_: { before: unknown; after: unknown }) => undefined) };
  const none = {} as never;
  const service = new AssetsService(
    prisma as never, audit as never, none, none, none, { upsertAsset: jest.fn() } as never,
    { cascadeRestoreFromAsset: async () => ({ restored: 0 }) } as never, none, none,
  );
  for (const [name, value] of [
    ['loadLayout', { id: LAYOUT, archivedAt: null, fields: [] }],
    ['validateValues', {}], ['assertUniqueValues', undefined], ['persistFieldValues', undefined],
    ['linkFileFieldUploadsToAsset', undefined], ['get', { id: ASSET }],
  ] as const) {
    jest.spyOn(service as never, name as never).mockReturnValue(value as never);
  }
  return { service, tx, audit, prisma };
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

describe('restore', () => {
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
