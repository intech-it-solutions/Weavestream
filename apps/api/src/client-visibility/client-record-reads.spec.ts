import { NotFoundException } from '@nestjs/common';
import { ArticlesService } from '../articles/articles.service.js';
import { newAssetShown } from './client-visibility.js';
import { DomainsService } from '../domains/domains.service.js';
import { FoldersService } from '../folders/folders.service.js';
import {
  canReadPassword,
  FULL_PASSWORD_ACCESS,
  passwordReadWhereFor,
} from '../passwords/password-access-policy.js';
import { PasswordsService } from '../passwords/passwords.service.js';
import { tenantGuarded } from '../prisma/tenant-scope.testing.js';

/**
 * Articles, folders, passwords and domains: every read a client user can reach
 * carries the one rule (own flag, not archived, portal on). Staff reads do not.
 */

const CO = '00000000-0000-4000-8000-0000000000c1';
const ID = '00000000-0000-4000-8000-0000000000a1';
const client = { id: 'client-1', role: 'CLIENT_USER', passwordAccess: FULL_PASSWORD_ACCESS } as never;
const unknown = { id: 'x-1', role: 'SOMETHING_NEW', passwordAccess: FULL_PASSWORD_ACCESS } as never;
const staff = { id: 'staff-1', role: 'OPERATOR', passwordAccess: FULL_PASSWORD_ACCESS } as never;
const RULE = {
  visibleToClients: true,
  archivedAt: null,
  company: { portalEnabled: true, archivedAt: null },
};
// The password rule is the shared client rule plus the ws-0g3/ws-eds
// requirement that a credential carrying its own access list is hidden from
// clients until the client-facing allow-list feature ships.
const PW_RULE = { ...RULE, restrictedToUserIds: { isEmpty: true } };

type Args = { where: Record<string, unknown> };

/** A model whose reads find nothing and whose `where` is kept. */
function model() {
  return {
    findFirst: jest.fn(async (_: Args) => null as unknown),
    findMany: jest.fn(async (_: Args) => [] as unknown[]),
    groupBy: jest.fn(async (_: Args) => [] as unknown[]),
  };
}

function build() {
  const prisma = {
    article: model(), articleVersion: model(), folder: model(), password: model(), passwordFolder: model(),
    passwordVersion: model(), monitoredDomain: model(), domainCheck: model(),
    user: { findMany: jest.fn(async () => []) },
    $queryRaw: jest.fn(async (_: { sql: string }) => [] as unknown[]),
  };
  const guarded = tenantGuarded(prisma, [CO]);
  const none = {} as never;
  return {
    prisma,
    articles: new ArticlesService(guarded as never, none, none, none, none, none, none),
    folders: new FoldersService(guarded as never, none),
    passwords: new PasswordsService(guarded as never, none, none, none, none, none),
    domains: new DomainsService(guarded as never, none),
  };
}

describe.each([['a client user', client], ['a role the code does not know', unknown]])('%s', (_n, actor) => {
  it('lists only shown articles, whatever includeArchived says', async () => {
    const { articles, prisma } = build();
    await articles.list(actor, CO, { includeArchived: true });
    expect(prisma.article.findMany.mock.calls[0]![0].where).toEqual({ companyId: CO, ...RULE });
  });

  it.each([
    ['getById', (s: ArticlesService) => s.getById(actor, CO, ID)],
    ['getBySlug', (s: ArticlesService) => s.getBySlug(actor, CO, 'how-to')],
    ['listVersions', (s: ArticlesService) => s.listVersions(actor, CO, ID)],
    ['getVersion', (s: ArticlesService) => s.getVersion(actor, CO, ID, 1)],
  ])('article %s carries the rule in the query', async (_m, call) => {
    const { articles, prisma } = build();
    await expect(call(articles)).rejects.toBeInstanceOf(NotFoundException);
    expect(prisma.article.findFirst.mock.calls[0]![0].where).toMatchObject({ companyId: CO, ...RULE });
  });

  it('folder tree counts and prunes by the rule', async () => {
    const { folders, prisma } = build();
    await folders.tree(actor, CO);
    expect(prisma.article.groupBy.mock.calls[0]![0].where).toMatchObject({ companyId: CO, ...RULE });
    expect(prisma.$queryRaw.mock.calls[0]![0].sql).toContain('portal_co.portal_enabled = TRUE');
    expect(prisma.folder.findMany.mock.calls[0]![0].where).toMatchObject({ id: { in: [] } });
  });

  it('password list, detail and folders carry the rule', async () => {
    const { passwords, prisma } = build();
    await passwords.list(actor, CO, { archived: true } as never);
    expect(prisma.password.findMany.mock.calls[0]![0].where).toEqual({ companyId: CO, AND: [PW_RULE] });
    await expect(passwords.getDetail(actor, CO, ID)).rejects.toBeInstanceOf(NotFoundException);
    // Detail fetches by the generic client rule, then `canReadPassword` rejects
    // a list-bearing row with a 404 (asserted above) - so the query stays RULE.
    expect(prisma.password.findFirst.mock.calls[0]![0].where).toEqual({ id: ID, companyId: CO, ...RULE });
    await passwords.listFolders(actor, CO);
    expect(prisma.password.groupBy.mock.calls[0]![0].where).toMatchObject({ companyId: CO, ...RULE });
  });

  it('a credential list for one asset needs that asset to be shown', async () => {
    const { passwords, prisma } = build();
    await passwords.list(actor, CO, { assetId: ID } as never);
    expect(prisma.password.findMany.mock.calls[0]![0].where).toEqual({
      companyId: CO, archivedAt: null, assetId: ID, AND: [{ asset: RULE }, PW_RULE],
    });
  });

  it('a password does not name the asset it belongs to', async () => {
    const { passwords, prisma } = build();
    prisma.password.findMany.mockResolvedValue([{ id: ID, assetId: 'a-1', restrictedToUserIds: ['u'] }]);
    const [item] = await passwords.list(actor, CO);
    expect(item).toMatchObject({ assetId: null, restrictedToUserIds: [], createdBy: null });
  });

  it('domain list and detail carry the rule', async () => {
    const { domains, prisma } = build();
    await domains.list(actor, CO, { includeArchived: true });
    expect(prisma.monitoredDomain.findMany.mock.calls[0]![0].where).toEqual({ companyId: CO, ...RULE });
    await expect(domains.getById(actor, CO, ID)).rejects.toBeInstanceOf(NotFoundException);
    expect(prisma.monitoredDomain.findFirst.mock.calls[0]![0].where).toEqual({ id: ID, companyId: CO, ...RULE });
  });

  it('domain checks carry the verdicts but not the diagnostics', async () => {
    const { domains, prisma } = build();
    prisma.monitoredDomain.findFirst.mockResolvedValue({ id: ID, visibleToClients: true });
    prisma.domainCheck.findMany.mockResolvedValue([
      { id: 'k', dnsStatus: 'OK', details: { dns: { resolver: '10.0.0.1' } }, error: 'ECONNREFUSED 10.0.0.1' },
    ]);
    const [check] = await domains.listChecks(actor, CO, ID);
    expect(check).toMatchObject({ dnsStatus: 'OK', details: {}, error: null });
  });

  it('password policy: an archived, hidden or list-bearing row is never readable', () => {
    expect(passwordReadWhereFor(actor)).toEqual(PW_RULE);
    const row = { companyId: CO, visibleToClients: true, archivedAt: null, restrictedToUserIds: [] };
    expect(canReadPassword(actor, row)).toBe(true);
    expect(canReadPassword(actor, { ...row, archivedAt: new Date() })).toBe(false);
    expect(canReadPassword(actor, { ...row, visibleToClients: false })).toBe(false);
    // ws-0g3/ws-eds: a credential with its own access list is hidden too.
    expect(canReadPassword(actor, { ...row, restrictedToUserIds: ['someone'] })).toBe(false);
  });
});

describe('restores that hide', () => {
  // `updateMany` runs through the real tenant rule, like the reads.
  const world = () => {
    const w = build();
    const updateMany = jest.fn(async (_: Args) => ({ count: 1 }));
    const findFirstOrThrow = jest.fn(async (_: Args) => ({ id: ID, restrictedToUserIds: [] }));
    Object.assign(w.prisma.password, { updateMany, findFirstOrThrow });
    Object.assign(w.prisma.monitoredDomain, { updateMany, findFirstOrThrow });
    return { ...w, updateMany };
  };

  it('a password', async () => {
    const { passwords, prisma, updateMany } = world();
    prisma.password.findFirst.mockResolvedValue({
      id: ID, companyId: CO, archivedAt: new Date(0), visibleToClients: true, restrictedToUserIds: [],
    });
    // Ends at the audit log, which this world does not have.
    await passwords.restore(staff, CO, ID, {} as never).catch(() => undefined);
    expect(updateMany.mock.calls[0]![0]).toMatchObject({ where: { companyId: CO }, data: { visibleToClients: false } });
  });

  it('a domain', async () => {
    const { domains, prisma, updateMany } = world();
    // The second read asks whether the host name is free.
    prisma.monitoredDomain.findFirst.mockResolvedValueOnce({ id: ID, companyId: CO, archivedAt: new Date(0) });
    await domains.restore(staff, CO, ID, {} as never).catch(() => undefined);
    expect(updateMany.mock.calls[0]![0]).toMatchObject({ where: { companyId: CO }, data: { visibleToClients: false } });
  });

  it('the passwords of an asset', async () => {
    const { passwords } = world();
    await expect(passwords.cascadeRestoreFromAsset(CO, ID, [new Date(0)])).resolves.toEqual({ restored: 1 });
  });

  it('the type rule of a new asset is asked for inside its company', async () => {
    const guarded = tenantGuarded({ clientVisibilityTypeRule: { findFirst: async (_: Args) => null } }, [CO]);
    await expect(newAssetShown(guarded as never, CO, ID)).resolves.toBe(false);
  });
});

describe('staff', () => {
  it('queries carry no client rule', async () => {
    const { articles, domains, passwords, prisma } = build();
    await articles.list(staff, CO, { includeArchived: true });
    expect(prisma.article.findMany.mock.calls[0]![0].where).toEqual({ companyId: CO });
    await domains.list(staff, CO, { includeArchived: true });
    expect(prisma.monitoredDomain.findMany.mock.calls[0]![0].where).toEqual({ companyId: CO });
    await expect(passwords.getDetail(staff, CO, ID)).rejects.toBeInstanceOf(NotFoundException);
    expect(prisma.password.findFirst.mock.calls[0]![0].where).toEqual({ id: ID, companyId: CO });
  });

  it('domain checks keep the diagnostics', async () => {
    const { domains, prisma } = build();
    prisma.monitoredDomain.findFirst.mockResolvedValue({ id: ID });
    prisma.domainCheck.findMany.mockResolvedValue([{ id: 'k', details: { a: 1 }, error: 'boom' }]);
    expect((await domains.listChecks(staff, CO, ID))[0]).toMatchObject({ details: { a: 1 }, error: 'boom' });
  });
});
