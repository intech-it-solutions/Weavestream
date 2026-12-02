import { ArticlesService } from '../articles/articles.service.js';
import { AssetsService } from '../assets/assets.service.js';
import { CompaniesService } from '../companies/companies.service.js';
import { DomainsService } from '../domains/domains.service.js';
import { tenantGuarded } from '../prisma/tenant-scope.testing.js';
import { UploadsService } from '../uploads/uploads.service.js';

/**
 * A page cursor is an id the caller sends. The position of a row a client user
 * may not read (hidden, or another company's) must not decide what the page
 * holds, so the cursor row is held to the same `where` as the list.
 */

const CO = '00000000-0000-4000-8000-0000000000c1';
const CURSOR = '00000000-0000-4000-8000-0000000000a1';
const client = { id: 'client-1', role: 'CLIENT_USER' } as never;
const staff = { id: 'staff-1', role: 'SUPER_ADMIN' } as never;
const RULE = { visibleToClients: true, archivedAt: null, company: { portalEnabled: true, archivedAt: null } };

type Args = { where: unknown };
type Page = { items: unknown[]; nextCursor: string | null };

function model() {
  return {
    findFirst: jest.fn(async (_: Args) => null as unknown),
    findMany: jest.fn(async (_: Args) => [] as unknown[]),
  };
}

function build() {
  const fake = {
    asset: model(), article: model(), articleVersion: model(), monitoredDomain: model(), company: model(), upload: model(),
    user: model(), companyStar: model(), assetField: model(),
    membership: { findMany: jest.fn(async () => [{ companyId: CO }]) },
    $queryRaw: jest.fn(async () => []),
  };
  // The services ask through the real tenant rule; the mocks are read directly.
  const prisma = tenantGuarded(fake, [CO]);
  const none = {} as never;
  const opts = { cursor: CURSOR };
  const lists = {
    asset: (a: never, over: object = {}, search: object = {}) =>
      new AssetsService(prisma as never, none, none, none, none, search as never, none, none, none).list(a, CO, { ...opts, ...over }),
    article: (a: never) => new ArticlesService(prisma as never, none, none, none, none, none, none).list(a, CO, opts),
    monitoredDomain: (a: never) => new DomainsService(prisma as never, none).list(a, CO, opts),
    company: (a: never) => new CompaniesService(prisma as never, none, none).list(a, opts),
    upload: (a: never) =>
      new UploadsService(prisma as never, none, { client: {} } as never, none, {
        values: { MAX_UPLOAD_MB: 1, ALLOWED_UPLOAD_MIME: '' },
      } as never).listPhotos(CO, { actor: a, ...opts }),
  };
  return { prisma: fake, lists };
}

const KINDS = ['asset', 'article', 'monitoredDomain', 'company', 'upload'] as const;

describe.each(KINDS)('%s list cursor', (kind) => {
  it('of a row the client user cannot read gives an empty page, without a query', async () => {
    const { prisma, lists } = build();
    const page = (await lists[kind](client)) as Page;
    expect(page).toEqual({ items: [], nextCursor: null });
    expect(prisma[kind].findFirst).toHaveBeenCalledTimes(1);
    expect(prisma[kind].findMany).not.toHaveBeenCalled();
    const where = JSON.stringify(prisma[kind].findFirst.mock.calls[0]![0].where);
    expect(where).toContain(CURSOR);
    expect(where).toContain(CO);
  });

  it('is not looked up for staff', async () => {
    const { prisma, lists } = build();
    await lists[kind](staff);
    expect(prisma[kind].findFirst).not.toHaveBeenCalled();
    expect(prisma[kind].findMany.mock.calls[0]![0]).toMatchObject({ cursor: { id: CURSOR }, skip: 1 });
  });
});

// Uploads need a readable file: uploads.client-asset-files.spec.ts pages with one.
it.each(['asset', 'article', 'monitoredDomain', 'company'] as const)('%s: a readable cursor row pages on as before', async (kind) => {
  const { prisma, lists } = build();
  prisma[kind].findFirst.mockResolvedValue({ id: CURSOR });
  await lists[kind](client);
  expect(prisma[kind].findMany.mock.calls[0]![0]).toMatchObject({ cursor: { id: CURSOR }, skip: 1 });
});

it.each(['asset', 'article', 'monitoredDomain'] as const)('%s: the cursor row carries the client rule', async (kind) => {
  const { prisma, lists } = build();
  await lists[kind](client);
  const { where } = prisma[kind].findFirst.mock.calls[0]![0];
  expect(where).toMatchObject({ companyId: CO, ...RULE, AND: [{ id: CURSOR }] });
});

it('asset: the cursor row is held to the search terms of the list too', async () => {
  const { prisma, lists } = build();
  const search = { matchAssetIds: jest.fn(async () => ['a-9']) };
  await lists.asset(client, { q: 'printer' }, search);
  const { where } = prisma.asset.findFirst.mock.calls[0]![0] as { where: { AND: unknown[] } };
  expect(where.AND).toHaveLength(2);
  expect(where.AND[0]).toHaveProperty('OR');
  expect(where.AND[1]).toEqual({ id: CURSOR });
});

it('company: the cursor row must be one of the client user\'s companies with the portal on', async () => {
  const { prisma, lists } = build();
  await lists.company(client);
  expect(prisma.company.findFirst.mock.calls[0]![0].where).toEqual({
    id: { in: [CO] }, portalEnabled: true, archivedAt: null, AND: [{ id: CURSOR }],
  });
});
