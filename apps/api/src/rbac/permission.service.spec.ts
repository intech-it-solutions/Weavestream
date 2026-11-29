import { allowedCompanyIds, PermissionService, resolveEffectiveAccess, type PermissionInput } from './permission.service.js';
import { MembershipCacheService } from '../cache/membership-cache.service.js';
import { inMemoryRedis } from '../cache/in-memory-redis.testing.js';

const COMPANY = 'c-1';
const FULL = [{ companyId: COMPANY, role: 'FULL', expiresAt: null, revokedAt: null }];
const READONLY = [{ companyId: COMPANY, role: 'READONLY', expiresAt: null, revokedAt: null }];

function setup() {
  const redis = inMemoryRedis();
  const cache = new MembershipCacheService(redis as never);
  const prisma = { membership: { findMany: jest.fn() } };
  return { redis, cache, prisma, svc: new PermissionService(prisma as never, cache) };
}

const CONTRACTOR: PermissionInput = {
  id: 'u-1',
  role: 'CONTRACTOR',
  globalAccess: null,
  platformCapabilities: [],
};

const canWrite = (svc: PermissionService, user: PermissionInput = CONTRACTOR) =>
  svc.can(user, 'asset.write', { companyId: COMPANY }).then((d) => d.allowed);

describe('PermissionService membership cache', () => {
  it('serves an interactive session from the cache until invalidated', async () => {
    const { cache, prisma, svc } = setup();
    prisma.membership.findMany.mockResolvedValueOnce(FULL).mockResolvedValueOnce(READONLY);
    expect(await canWrite(svc)).toBe(true);
    expect(await canWrite(svc)).toBe(true);
    expect(prisma.membership.findMany).toHaveBeenCalledTimes(1);
    await cache.invalidate('u-1');
    expect(await canWrite(svc)).toBe(false);
  });

  it('a browser load that read FULL before a downgrade cannot restore write access', async () => {
    const { cache, prisma, svc } = setup();
    // Browser request misses and reads FULL; its result is held back.
    let release!: () => void;
    prisma.membership.findMany.mockImplementationOnce(
      () => new Promise((r) => (release = () => r(FULL))),
    );
    const stale = canWrite(svc);
    await new Promise((r) => setImmediate(r));
    // The downgrade commits and invalidates; the database now says READONLY.
    prisma.membership.findMany.mockResolvedValue(READONLY);
    await cache.invalidate('u-1');
    // The stale load finishes and writes its FULL snapshot to the cache.
    release();
    expect(await stale).toBe(true);
    // Every later browser request is still denied.
    expect(await canWrite(svc)).toBe(false);
    expect(await canWrite(svc)).toBe(false);
  });

  it.each([
    ['API key', { apiKeyId: 'k-1' }],
    ['remote MCP connection', { mcpConnectionId: 'mc-1' }],
  ])('reads the database for a %s and never touches Redis', async (_label, marker) => {
    const { redis, prisma, svc } = setup();
    // The cache still says FULL from an earlier browser request.
    prisma.membership.findMany.mockResolvedValueOnce(FULL).mockResolvedValue(READONLY);
    await canWrite(svc);
    redis.client.mget.mockClear();
    redis.client.set.mockClear();

    expect(await canWrite(svc, { ...CONTRACTOR, ...marker })).toBe(false);
    expect(prisma.membership.findMany).toHaveBeenLastCalledWith(
      expect.objectContaining({ where: { userId: 'u-1' } }),
    );
    expect(redis.client.mget).not.toHaveBeenCalled();
    expect(redis.client.set).not.toHaveBeenCalled();
  });

  it('revives Dates from a cached snapshot', async () => {
    const { prisma, svc } = setup();
    const expiresAt = new Date('2030-01-01T00:00:00Z');
    prisma.membership.findMany.mockResolvedValue([{ ...READONLY[0], expiresAt }]);
    await svc.loadMemberships('u-1');
    const [cached] = await svc.loadMemberships('u-1');
    expect(prisma.membership.findMany).toHaveBeenCalledTimes(1);
    expect(cached?.expiresAt).toEqual(expiresAt);
  });

  it('keeps passwordAccess through the cache and reads unknown values as inherit', async () => {
    const { prisma, svc } = setup();
    prisma.membership.findMany.mockResolvedValue([
      { ...READONLY[0], companyId: 'co-deny', passwordAccess: 'deny' },
      { ...READONLY[0], companyId: 'co-odd', passwordAccess: 'something-else' },
    ]);
    await svc.loadMemberships('u-1');
    const cached = await svc.loadMemberships('u-1');
    expect(prisma.membership.findMany).toHaveBeenCalledTimes(1);
    expect(cached.map((m) => [m.companyId, m.passwordAccess])).toEqual([
      ['co-deny', 'deny'],
      ['co-odd', 'inherit'],
    ]);
  });
});

describe('client users', () => {
  const CLIENT: PermissionInput = { id: 'u-9', role: 'CLIENT_USER', globalAccess: null, platformCapabilities: [] };

  function clientSetup(portalOn: boolean, memberships: unknown[] = READONLY) {
    const s = setup();
    s.prisma.membership.findMany.mockResolvedValue(memberships);
    const findFirst = jest.fn().mockResolvedValue(portalOn ? { id: COMPANY } : null);
    Object.assign(s.prisma, { company: { findFirst } });
    return { ...s, findFirst };
  }

  it('reads a company only while its portal is on', async () => {
    expect((await clientSetup(true).svc.can(CLIENT, 'asset.read', { companyId: COMPANY })).allowed).toBe(true);
    const off = clientSetup(false);
    expect((await off.svc.can(CLIENT, 'asset.read', { companyId: COMPANY })).allowed).toBe(false);
    expect(off.findFirst).toHaveBeenCalledWith({
      where: { id: COMPANY, portalEnabled: true, archivedAt: null },
      select: { id: true },
    });
  });

  it('never writes, even with a stored FULL membership', async () => {
    const { svc } = clientSetup(true, FULL);
    expect((await svc.can(CLIENT, 'asset.write', { companyId: COMPANY })).allowed).toBe(false);
    expect((await svc.can(CLIENT, 'asset.read', { companyId: COMPANY })).allowed).toBe(true);
    expect(resolveEffectiveAccess(CLIENT, FULL as never, COMPANY)).toBe('READONLY');
  });

  it('holds no capability, whatever is stored', async () => {
    const { svc } = clientSetup(true);
    const decision = await svc.can(
      { ...CLIENT, platformCapabilities: ['COMPANY_MANAGE'] },
      'company.manage',
      { companyId: COMPANY },
    );
    expect(decision.allowed).toBe(false);
  });

  it('gives an unknown role nothing, membership or not', async () => {
    const { svc } = clientSetup(true, FULL);
    const odd = { ...CLIENT, role: 'PARTNER' as never };
    expect((await svc.can(odd, 'asset.read', { companyId: COMPANY })).allowed).toBe(false);
    expect(resolveEffectiveAccess(odd, FULL as never, COMPANY)).toBeNull();
  });

  it('does not ask about the portal for internal users', async () => {
    const { svc, findFirst } = clientSetup(false);
    expect((await svc.can(CONTRACTOR, 'asset.read', { companyId: COMPANY })).allowed).toBe(true);
    expect(findFirst).not.toHaveBeenCalled();
  });

  it('lists only companies with the portal on', async () => {
    const findMany = jest.fn().mockResolvedValue([{ companyId: COMPANY }]);
    const prisma = { membership: { findMany } } as never;
    await allowedCompanyIds(prisma, CLIENT);
    expect(findMany.mock.calls[0][0].where.company).toEqual({ portalEnabled: true, archivedAt: null });
    await allowedCompanyIds(prisma, CONTRACTOR);
    expect(findMany.mock.calls[1][0].where.company).toBeUndefined();
  });
});
