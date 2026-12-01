import 'reflect-metadata';
import { ConflictException, ForbiddenException } from '@nestjs/common';
import { UsersService } from './users.service.js';
import { UsersController } from './users.controller.js';
import type { AuthedUser } from '../common/current-user.decorator.js';
import { REQUIRE_STEP_UP_KEY } from '../auth/step-up/require-step-up.decorator.js';
import { FULL_PASSWORD_ACCESS } from '../passwords/password-access-policy.js';

const META = { ip: '127.0.0.1', userAgent: 'jest' };

function actorOf(overrides: Partial<AuthedUser>): AuthedUser {
  return {
    id: 'actor-1',
    email: 'actor@example.com',
    role: 'OPERATOR',
    globalAccess: 'READONLY',
    platformCapabilities: ['USER_MANAGE'],
    sessionId: 's-1',
    mfaEnforcementCompletedAt: new Date(),
    mfaPending: false,
    passwordAccess: FULL_PASSWORD_ACCESS,
    ...overrides,
  };
}

const OPERATOR_ACTOR = actorOf({});
const SUPER_ACTOR = actorOf({ role: 'SUPER_ADMIN', globalAccess: null, platformCapabilities: [] });

function userRow(overrides: Record<string, unknown>) {
  return {
    id: 'target-1',
    email: 't@example.com',
    name: 'T',
    role: 'SUPER_ADMIN',
    globalAccess: null,
    platformCapabilities: [],
    isActive: true,
    mfaEnabled: true,
    mfaEnforcementCompletedAt: null,
    deactivatedAt: null,
    timezone: null,
    ...overrides,
  };
}

interface ActorInDb {
  memberships?: unknown[];
  capabilities?: string[];
  /** Rows the two password queries find; none by default. */
  listedEntries?: unknown[];
  shownEntries?: unknown[];
  targetMemberships?: unknown[];
}

function build(target: Record<string, unknown>, otherActiveSuperAdmins = 1, db: ActorInDb = {}) {
  const actorRow = { ...OPERATOR_ACTOR, platformCapabilities: db.capabilities ?? ['USER_MANAGE'], isActive: true };
  const prisma: {
    user: {
      findUnique: jest.Mock;
      create: jest.Mock;
      update: jest.Mock;
      count: jest.Mock;
    };
    session: { updateMany: jest.Mock };
    membership: { updateMany: jest.Mock; findMany: jest.Mock; count: jest.Mock };
    systemSetting: { findUnique: jest.Mock };
    userMfaBackupCode: { deleteMany: jest.Mock };
    apiKey: { updateMany: jest.Mock };
    mcpConnection: { findMany: jest.Mock; updateMany: jest.Mock };
    oAuthArtifact: { deleteMany: jest.Mock };
    userSetupToken: { updateMany: jest.Mock };
    $queryRaw: jest.Mock;
    $transaction: jest.Mock;
  } = {
    user: {
      findUnique: jest.fn().mockImplementation(async ({ where }: { where: { id: string } }) =>
        where.id === 'actor-1' && target.id !== 'actor-1' ? actorRow : target,
      ),
      create: jest.fn(),
      update: jest.fn().mockImplementation(async ({ data }: { data: Record<string, unknown> }) => ({
        ...target,
        ...data,
      })),
      count: jest.fn().mockResolvedValue(otherActiveSuperAdmins),
    },
    session: { updateMany: jest.fn().mockResolvedValue({ count: 0 }) },
    membership: {
      updateMany: jest.fn().mockResolvedValue({ count: 0 }),
      findMany: jest.fn().mockImplementation(async ({ where }: { where: { userId: string } }) =>
        (where.userId === 'actor-1' ? db.memberships : db.targetMemberships) ?? [],
      ),
      count: jest.fn().mockResolvedValue(0),
    },
    systemSetting: {
      findUnique: jest.fn().mockResolvedValue({ passwordAccessMode: 'all_users', passwordAccessUserIds: [] }),
    },
    userMfaBackupCode: { deleteMany: jest.fn().mockResolvedValue({ count: 0 }) },
    apiKey: { updateMany: jest.fn().mockResolvedValue({ count: 0 }) },
    mcpConnection: {
      findMany: jest.fn().mockResolvedValue([]),
      updateMany: jest.fn().mockResolvedValue({ count: 0 }),
    },
    oAuthArtifact: { deleteMany: jest.fn().mockResolvedValue({ count: 0 }) },
    userSetupToken: { updateMany: jest.fn().mockResolvedValue({ count: 0 }) },
    // Row locks find their row; each password query finds its own entries.
    $queryRaw: jest.fn().mockImplementation(async (sql: { strings: readonly string[] }) => {
      const text = sql.strings.join('');
      if (!/FROM passwords/.test(text)) return [{ id: 'locked' }];
      return (/visible_to_clients/.test(text) ? db.shownEntries : db.listedEntries) ?? [];
    }),
    $transaction: jest.fn(async (fn: (tx: unknown) => unknown) => fn(prisma)),
  };
  const audit = { log: jest.fn().mockResolvedValue(undefined) };
  const cache = { invalidate: jest.fn().mockResolvedValue(undefined) };
  const tokens = {
    issue: jest.fn().mockResolvedValue({
      token: 't',
      expiresAt: new Date(Date.now() + 1000),
      url: 'https://weavestream.example/setup/t',
    }),
  };
  const svc = new UsersService(prisma as never, audit as never, cache as never, tokens as never);
  return { svc, prisma, tokens, audit, cache };
}

describe('H1: a non-SUPER_ADMIN cannot act on a SUPER_ADMIN', () => {
  it('refuses invite re-issue, and issues no token', async () => {
    const { svc, tokens, prisma } = build(userRow({}));
    await expect(svc.reissueInvite(OPERATOR_ACTOR, 'target-1', META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(tokens.issue).not.toHaveBeenCalled();
    expect(prisma.apiKey.updateMany).not.toHaveBeenCalled();
  });

  it('refuses reset MFA, and writes nothing', async () => {
    const { svc, prisma } = build(userRow({}));
    await expect(svc.resetMfa(OPERATOR_ACTOR, 'target-1', META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    // The check now runs on the locked row inside the transaction, which
    // rolls back on the throw: no write of any kind may have happened.
    expect(prisma.user.update).not.toHaveBeenCalled();
    expect(prisma.userMfaBackupCode.deleteMany).not.toHaveBeenCalled();
    expect(prisma.session.updateMany).not.toHaveBeenCalled();
    expect(prisma.apiKey.updateMany).not.toHaveBeenCalled();
  });

  it.each<[string, Record<string, unknown>]>([
    ['a name edit', { name: 'Renamed' }],
    ['a timezone edit', { timezone: 'Europe/London' }],
    ['a deactivation', { isActive: false }],
    ['a role resubmitted unchanged', { role: 'SUPER_ADMIN' }],
  ])('refuses update: %s', async (_label, input) => {
    const { svc, prisma } = build(userRow({}));
    await expect(svc.update(OPERATOR_ACTOR, 'target-1', input as never, META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(prisma.user.update).not.toHaveBeenCalled();
  });

  it('refuses deactivate', async () => {
    const { svc, prisma } = build(userRow({}));
    await expect(svc.deactivate(OPERATOR_ACTOR, 'target-1', META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(prisma.user.update).not.toHaveBeenCalled();
  });

  it('still lets a non-SUPER_ADMIN act on an ordinary user', async () => {
    const { svc } = build(userRow({ role: 'CLIENT_USER' }));
    await expect(svc.reissueInvite(OPERATOR_ACTOR, 'target-1', META)).resolves.toBeDefined();
    await expect(svc.update(OPERATOR_ACTOR, 'target-1', { name: 'N' }, META)).resolves.toBeDefined();
  });

  it('lets a SUPER_ADMIN act on a SUPER_ADMIN', async () => {
    const { svc } = build(userRow({}));
    await expect(svc.reissueInvite(SUPER_ACTOR, 'target-1', META)).resolves.toBeDefined();
    await expect(svc.resetMfa(SUPER_ACTOR, 'target-1', META)).resolves.toEqual({ ok: true });
  });
});

describe('H1: the invite route needs a step-up', () => {
  it('carries @RequireStepUp()', () => {
    expect(
      Reflect.getMetadata(REQUIRE_STEP_UP_KEY, UsersController.prototype.reissueInvite),
    ).toBeDefined();
  });
});

describe('H1: the last active SUPER_ADMIN cannot be demoted or deactivated', () => {
  it('refuses deactivating the last active SUPER_ADMIN', async () => {
    const { svc, prisma } = build(userRow({}), 0);
    await expect(svc.update(SUPER_ACTOR, 'target-1', { isActive: false }, META)).rejects.toBeInstanceOf(
      ConflictException,
    );
    expect(prisma.user.update).not.toHaveBeenCalled();
  });

  it('refuses demoting the last active SUPER_ADMIN', async () => {
    const { svc, prisma } = build(userRow({}), 0);
    await expect(
      svc.update(SUPER_ACTOR, 'target-1', { role: 'CLIENT_USER' }, META),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(prisma.user.update).not.toHaveBeenCalled();
  });

  it('allows it when another active SUPER_ADMIN exists, counting others only', async () => {
    const { svc, prisma } = build(userRow({}), 1);
    await svc.update(SUPER_ACTOR, 'target-1', { isActive: false }, META);
    expect(prisma.user.count).toHaveBeenCalledWith({
      where: { role: 'SUPER_ADMIN', isActive: true, id: { not: 'target-1' } },
    });
    expect(prisma.user.update).toHaveBeenCalled();
  });

  it('serializes on a roster lock taken before the target row is locked and read', async () => {
    const { svc, prisma } = build(userRow({}), 1);
    await svc.update(SUPER_ACTOR, 'target-1', { isActive: false }, META);
    const firstLock = prisma.$queryRaw.mock.calls[0]![0] as { strings: string[] };
    expect(firstLock.strings.join('?')).toMatch(/pg_advisory_xact_lock/);
    expect(prisma.$queryRaw.mock.invocationCallOrder[0]!).toBeLessThan(
      prisma.user.findUnique.mock.invocationCallOrder[0]!,
    );
    expect(prisma.user.count.mock.invocationCallOrder[0]!).toBeGreaterThan(
      prisma.user.findUnique.mock.invocationCallOrder[0]!,
    );
  });

  it('does not count when the target is not an active SUPER_ADMIN', async () => {
    const { svc, prisma } = build(userRow({ role: 'CLIENT_USER' }), 0);
    await svc.update(SUPER_ACTOR, 'target-1', { isActive: false }, META);
    expect(prisma.user.count).not.toHaveBeenCalled();
  });
});

describe('H1: a non-SUPER_ADMIN cannot grant authority they do not hold', () => {
  // Holds nothing the actor lacks, so the grant rule is what refuses.
  const OPERATOR_TARGET = userRow({
    role: 'OPERATOR',
    globalAccess: 'NONE',
    platformCapabilities: ['USER_MANAGE'],
  });

  it('update refuses a new capability the actor lacks', async () => {
    const { svc, prisma } = build(OPERATOR_TARGET);
    await expect(
      svc.update(OPERATOR_ACTOR, 'target-1', { platformCapabilities: ['USER_MANAGE', 'AUDIT_READ'] }, META),
    ).rejects.toThrow(/Cannot grant/);
    await expect(
      svc.update(OPERATOR_ACTOR, 'target-1', { platformCapabilities: ['USER_MANAGE', 'AUDIT_READ'] }, META),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(prisma.user.update).not.toHaveBeenCalled();
  });

  it('update refuses any edit of a target that already holds a capability the actor lacks', async () => {
    const { svc, prisma } = build(
      userRow({ role: 'OPERATOR', globalAccess: 'NONE', platformCapabilities: ['TAG_MANAGE'] }),
    );
    await expect(
      svc.update(OPERATOR_ACTOR, 'target-1', { platformCapabilities: ['TAG_MANAGE'] }, META),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(prisma.user.update).not.toHaveBeenCalled();
  });

  it('update refuses raising globalAccess above the actor', async () => {
    const { svc } = build(OPERATOR_TARGET);
    await expect(
      svc.update(OPERATOR_ACTOR, 'target-1', { globalAccess: 'FULL' }, META),
    ).rejects.toThrow(/Cannot grant global access/);
  });

  it('create refuses a capability the actor lacks', async () => {
    const { svc, prisma } = build(OPERATOR_TARGET);
    prisma.user.findUnique.mockResolvedValue(null);
    await expect(
      svc.create(
        OPERATOR_ACTOR,
        { email: 'n@example.com', name: 'N', role: 'OPERATOR', globalAccess: 'NONE', platformCapabilities: ['TAG_MANAGE'] },
        META,
      ),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(prisma.user.create).not.toHaveBeenCalled();
  });

  it('create refuses globalAccess above the actor', async () => {
    const { svc, prisma } = build(OPERATOR_TARGET);
    prisma.user.findUnique.mockResolvedValue(null);
    await expect(
      svc.create(
        OPERATOR_ACTOR,
        { email: 'n@example.com', name: 'N', role: 'OPERATOR', globalAccess: 'FULL', platformCapabilities: [] },
        META,
      ),
    ).rejects.toBeInstanceOf(ForbiddenException);
  });
});

describe('a non-SUPER_ADMIN cannot act on an account that holds more than they do', () => {
  const cases: Array<[string, Record<string, unknown>]> = [
    ['a platform capability the actor lacks', { role: 'OPERATOR', globalAccess: 'NONE', platformCapabilities: ['SETTINGS_MANAGE'] }],
    ['a higher globalAccess', { role: 'OPERATOR', globalAccess: 'FULL', platformCapabilities: [] }],
  ];

  it.each(cases)('refuses reset MFA, invite, edit, deactivate: %s', async (_label, over) => {
    const { svc, prisma, tokens } = build(userRow(over));
    for (const act of [
      () => svc.resetMfa(OPERATOR_ACTOR, 'target-1', META),
      () => svc.reissueInvite(OPERATOR_ACTOR, 'target-1', META),
      () => svc.update(OPERATOR_ACTOR, 'target-1', { name: 'N' }, META),
      () => svc.update(OPERATOR_ACTOR, 'target-1', { isActive: true }, META),
      () => svc.deactivate(OPERATOR_ACTOR, 'target-1', META),
    ]) {
      await expect(act()).rejects.toBeInstanceOf(ForbiddenException);
    }
    expect(tokens.issue).not.toHaveBeenCalled();
    expect(prisma.user.update).not.toHaveBeenCalled();
    expect(prisma.session.updateMany).not.toHaveBeenCalled();
    expect(prisma.apiKey.updateMany).not.toHaveBeenCalled();
    expect(prisma.userMfaBackupCode.deleteMany).not.toHaveBeenCalled();
  });

  it('lets an actor act on a peer with equal authority, and on their own account', async () => {
    const { svc } = build(userRow({ role: 'OPERATOR', globalAccess: 'READONLY', platformCapabilities: ['USER_MANAGE'] }));
    await expect(svc.resetMfa(OPERATOR_ACTOR, 'target-1', META)).resolves.toEqual({ ok: true });
    await expect(svc.update(OPERATOR_ACTOR, 'target-1', { name: 'N' }, META)).resolves.toBeDefined();
    const self = build(
      userRow({ id: 'actor-1', role: 'OPERATOR', globalAccess: 'READONLY', platformCapabilities: ['USER_MANAGE'] }),
    );
    await expect(self.svc.update(OPERATOR_ACTOR, 'actor-1', { name: 'N' }, META)).resolves.toBeDefined();
    await expect(self.svc.reissueInvite(OPERATOR_ACTOR, 'actor-1', META)).resolves.toBeDefined();
  });
});

describe('raising an account voids the setup links someone else issued for it', () => {
  // A link sets a password and clears MFA. Its issuer may have had authority
  // over the old account but not over the raised one.
  function withTokens(row: Record<string, unknown>) {
    const built = build(row);
    const userSetupToken = { updateMany: jest.fn().mockResolvedValue({ count: 1 }) };
    built.prisma.userSetupToken = userSetupToken;
    return { ...built, userSetupToken };
  }
  const LOW = userRow({ role: 'OPERATOR', globalAccess: 'NONE', platformCapabilities: ['AUDIT_READ'] });

  it.each<[string, Record<string, unknown>]>([
    ['a new capability', { platformCapabilities: ['AUDIT_READ', 'SETTINGS_MANAGE'] }],
    ['a higher globalAccess', { globalAccess: 'FULL' }],
  ])('on %s', async (_label, input) => {
    const { svc, userSetupToken } = withTokens(LOW);
    await svc.update(SUPER_ACTOR, 'target-1', input as never, META);
    expect(userSetupToken.updateMany).toHaveBeenCalledTimes(1);
    // The raising admin's own links stay: they may grant what they granted.
    // `NOT created_by = actor` alone would skip a NULL issuer.
    expect(userSetupToken.updateMany).toHaveBeenCalledWith({
      where: {
        userId: 'target-1',
        consumedAt: null,
        OR: [{ createdBy: null }, { createdBy: { not: SUPER_ACTOR.id } }],
      },
      data: { consumedAt: expect.any(Date) },
    });
  });

  it('when a user becomes an operator with access', async () => {
    const { svc, userSetupToken } = withTokens(userRow({ role: 'CONTRACTOR' }));
    await svc.update(SUPER_ACTOR, 'target-1', { role: 'OPERATOR', globalAccess: 'READONLY' }, META);
    expect(userSetupToken.updateMany).toHaveBeenCalledTimes(1);
  });

  it.each<[string, Record<string, unknown>]>([
    ['CONTRACTOR', { role: 'CONTRACTOR' }],
    ['OPERATOR with no access of its own', { role: 'OPERATOR', globalAccess: 'NONE' }],
  ])('when a client user becomes a %s: the client limits no longer apply', async (_label, input) => {
    const { svc, userSetupToken } = withTokens(userRow({ role: 'CLIENT_USER' }));
    await svc.update(SUPER_ACTOR, 'target-1', input as never, META);
    expect(userSetupToken.updateMany).toHaveBeenCalledTimes(1);
    expect(userSetupToken.updateMany).toHaveBeenCalledWith({
      where: {
        userId: 'target-1',
        consumedAt: null,
        OR: [{ createdBy: null }, { createdBy: { not: SUPER_ACTOR.id } }],
      },
      data: { consumedAt: expect.any(Date) },
    });
  });

  it('not when a client user keeps the role', async () => {
    const { svc, userSetupToken } = withTokens(userRow({ role: 'CLIENT_USER' }));
    await svc.update(SUPER_ACTOR, 'target-1', { role: 'CLIENT_USER', name: 'N' }, META);
    expect(userSetupToken.updateMany).not.toHaveBeenCalled();
  });

  it('not when authority is unchanged or lowered', async () => {
    const { svc, userSetupToken } = withTokens(
      userRow({ role: 'OPERATOR', globalAccess: 'FULL', platformCapabilities: ['AUDIT_READ'] }),
    );
    await svc.update(SUPER_ACTOR, 'target-1', { globalAccess: 'READONLY' }, META);
    await svc.update(SUPER_ACTOR, 'target-1', { platformCapabilities: [] }, META);
    await svc.update(SUPER_ACTOR, 'target-1', { name: 'N' }, META);
    expect(userSetupToken.updateMany).not.toHaveBeenCalled();
  });
});

describe('a non-SUPER_ADMIN must cover what an account can open before resetting it', () => {
  const HELD = {
    companyId: '00000000-0000-4000-8000-0000000000c1',
    role: 'FULL',
    expiresAt: null,
    revokedAt: null,
    passwordAccess: 'inherit',
  };
  const member = userRow({ role: 'CONTRACTOR' });
  /** A later read of the client user sees the role just written, as in a transaction. */
  function readsItsWrites(prisma: ReturnType<typeof build>['prisma']) {
    let row = userRow({ role: 'CLIENT_USER' });
    prisma.user.update.mockImplementation(async ({ data }: { data: Record<string, unknown> }) => (row = { ...row, ...data }));
    const before = prisma.user.findUnique.getMockImplementation()!;
    prisma.user.findUnique.mockImplementation(async (a: { where: { id: string } }) =>
      a.where.id === 'target-1' ? row : before(a),
    );
  }

  it.each<[string, ActorInDb]>([
    ['a membership the actor does not match', { targetMemberships: [HELD] }],
    ['an entry list the actor is not on, MEMBERSHIP_MANAGE or not', {
      targetMemberships: [HELD],
      memberships: [HELD],
      capabilities: ['USER_MANAGE', 'MEMBERSHIP_MANAGE'],
      listedEntries: [{ found: 1 }],
    }],
  ])('refuses re-invite and MFA reset, and writes nothing: %s', async (_label, db) => {
    const { svc, prisma, tokens, audit } = build(member, 1, db);
    const refusal = 'Cannot act on an account that holds access you do not hold';
    await expect(svc.reissueInvite(OPERATOR_ACTOR, 'target-1', META)).rejects.toThrow(refusal);
    await expect(svc.resetMfa(OPERATOR_ACTOR, 'target-1', META)).rejects.toThrow(refusal);
    expect(tokens.issue).not.toHaveBeenCalled();
    expect(prisma.user.update).not.toHaveBeenCalled();
    expect(prisma.session.updateMany).not.toHaveBeenCalled();
    expect(prisma.apiKey.updateMany).not.toHaveBeenCalled();
    expect(audit.log).not.toHaveBeenCalled();
  });

  it.each<[string, string, ActorInDb, boolean]>([
    ['a client user', 'CLIENT_USER', { shownEntries: [{ found: 1 }] }, false],
    ['a client user', 'CLIENT_USER', { listedEntries: [{ found: 1 }] }, true],
    ['a contractor', 'CONTRACTOR', { listedEntries: [{ found: 1 }] }, false],
    ['a contractor', 'CONTRACTOR', { shownEntries: [{ found: 1 }] }, true],
  ])('asks the password question that applies to %s (%s, %j)', async (_label, role, entries, ok) => {
    const { svc } = build(userRow({ role }), 1, { targetMemberships: [HELD], memberships: [HELD], ...entries });
    const act = svc.reissueInvite(OPERATOR_ACTOR, 'target-1', META);
    if (ok) await expect(act).resolves.toBeDefined();
    else await expect(act).rejects.toBeInstanceOf(ForbiddenException);
  });

  describe('create', () => {
    // The new row is read back as the account the actor must cover.
    function creating(role: string, globalAccess: string | null, db: ActorInDb = {}) {
      const built = build(userRow({ role, globalAccess }), 1, db);
      const byId = built.prisma.user.findUnique.getMockImplementation()!;
      built.prisma.user.findUnique.mockImplementation(async (a: { where: { id?: string } }) =>
        a.where.id ? byId(a) : null,
      );
      built.prisma.user.create.mockResolvedValue({ id: 'target-1', email: 'n@example.com', name: 'N', role, globalAccess, platformCapabilities: [] });
      const company = { findUnique: jest.fn().mockResolvedValue({ id: HELD.companyId, archivedAt: null }) };
      const insert = jest.fn().mockResolvedValue({ id: 'm-1', role: 'READONLY', expiresAt: null });
      Object.assign(built.prisma, { company });
      Object.assign(built.prisma.membership, { create: insert });
      return { ...built, insert };
    }
    const input = (over: Record<string, unknown>) => ({ email: 'n@example.com', name: 'N', ...over }) as never;
    const inCompany = { membership: { companyId: HELD.companyId, role: 'READONLY' } };

    it('refuses an account its creator could never hand a working link for, issuing none', async () => {
      const { svc, tokens, audit, insert, prisma } = creating('CLIENT_USER', null, {
        targetMemberships: [HELD],
        capabilities: ['USER_MANAGE', 'MEMBERSHIP_MANAGE'],
        shownEntries: [{ found: 1 }],
      });
      await expect(svc.create(OPERATOR_ACTOR, input({ role: 'CLIENT_USER', ...inCompany }), META)).rejects.toThrow(
        'Cannot act on an account that holds access you do not hold',
      );
      expect(insert).toHaveBeenCalledTimes(1);
      expect(insert.mock.invocationCallOrder[0]!).toBeLessThan(prisma.membership.findMany.mock.invocationCallOrder[0]!);
      expect(tokens.issue).not.toHaveBeenCalled();
      expect(audit.log).not.toHaveBeenCalled();
    });

    it('is unchanged for an account without a membership', async () => {
      for (const [role, access] of [['CLIENT_USER', null], ['CONTRACTOR', null], ['OPERATOR', 'READONLY']] as const) {
        const { svc, tokens } = creating(role, access);
        const body = input({ role, ...(access ? { globalAccess: access } : {}) });
        await expect(svc.create(OPERATOR_ACTOR, body, META)).resolves.toBeDefined();
        expect(tokens.issue).toHaveBeenCalledTimes(1);
      }
    });

    it('is unchanged for a SUPER_ADMIN, with no extra read', async () => {
      const { svc, tokens, prisma } = creating('CLIENT_USER', null, {
        targetMemberships: [HELD],
        shownEntries: [{ found: 1 }],
      });
      await expect(svc.create(SUPER_ACTOR, input({ role: 'CLIENT_USER', ...inCompany }), META)).resolves.toBeDefined();
      expect(tokens.issue).toHaveBeenCalledTimes(1);
      expect(prisma.membership.findMany).not.toHaveBeenCalled();
      expect(prisma.$queryRaw).not.toHaveBeenCalled();
    });
  });

  it('judges after locking the target row', async () => {
    const { svc, prisma } = build(member, 1, { targetMemberships: [HELD], memberships: [HELD] });
    await svc.reissueInvite(OPERATOR_ACTOR, 'target-1', META);
    expect(prisma.membership.findMany.mock.invocationCallOrder[0]!).toBeGreaterThan(
      prisma.$queryRaw.mock.invocationCallOrder[0]!,
    );
  });

  it('allows both with a matching membership, with MEMBERSHIP_MANAGE, and for a SUPER_ADMIN', async () => {
    const attempts: Array<[ActorInDb, AuthedUser]> = [
      [{ targetMemberships: [HELD], memberships: [HELD] }, OPERATOR_ACTOR],
      [{ targetMemberships: [HELD], capabilities: ['USER_MANAGE', 'MEMBERSHIP_MANAGE'] }, OPERATOR_ACTOR],
      [{ targetMemberships: [HELD], listedEntries: [{ found: 1 }] }, SUPER_ACTOR],
    ];
    for (const [db, actor] of attempts) {
      const { svc } = build(member, 1, db);
      await expect(svc.reissueInvite(actor, 'target-1', META)).resolves.toBeDefined();
      await expect(svc.resetMfa(actor, 'target-1', META)).resolves.toEqual({ ok: true });
    }
  });

  it('refuses moving a client user to a staff role, with nothing audited', async () => {
    const { svc, audit, cache, prisma } = build(userRow({ role: 'CLIENT_USER' }), 1, { targetMemberships: [HELD] });
    readsItsWrites(prisma);
    await expect(svc.update(OPERATOR_ACTOR, 'target-1', { role: 'CONTRACTOR' }, META)).rejects.toThrow(
      'Cannot act on an account that holds access you do not hold',
    );
    // Thrown inside the transaction, after the role write: it rolls back.
    await expect(prisma.$transaction.mock.results[0]!.value).rejects.toBeInstanceOf(ForbiddenException);
    expect(audit.log).not.toHaveBeenCalled();
    expect(cache.invalidate).not.toHaveBeenCalled();
  });

  it('judges a client user leaving the role as the staff account it becomes', async () => {
    // Listed on an entry: nothing to a client user, access to a contractor.
    const db = { targetMemberships: [HELD], memberships: [HELD], listedEntries: [{ found: 1 }] };
    const { svc, prisma } = build(userRow({ role: 'CLIENT_USER' }), 1, db);
    readsItsWrites(prisma);
    await expect(svc.update(OPERATOR_ACTOR, 'target-1', { role: 'CONTRACTOR' }, META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    const asked = prisma.$queryRaw.mock.calls.map((c) => (c[0] as { strings: string[] }).strings.join('?'));
    expect(asked.some((q) => /= ANY\(p\.restricted_to_user_ids\)\s+AND NOT/.test(q))).toBe(true);
  });

  it('leaves what only removes access, and name edits, as they were', async () => {
    const { svc } = build(member, 1, { targetMemberships: [HELD], listedEntries: [{ found: 1 }] });
    await expect(svc.update(OPERATOR_ACTOR, 'target-1', { name: 'N' }, META)).resolves.toBeDefined();
    await expect(svc.deactivate(OPERATOR_ACTOR, 'target-1', META)).resolves.toBeDefined();
    await expect(svc.update(OPERATOR_ACTOR, 'target-1', { role: 'CLIENT_USER' }, META)).resolves.toBeDefined();
  });
});

describe('GET /users/:id names only companies the viewer can open', () => {
  const SHOWN = { companyId: 'c-own' };

  async function ask(viewer: AuthedUser, targetId = 'target-1') {
    const { svc, prisma } = build(userRow({ id: targetId, role: 'CONTRACTOR' }), 1, { memberships: [SHOWN] });
    prisma.membership.count.mockResolvedValue(2);
    const out = await svc.get(viewer, targetId);
    const where = prisma.user.findUnique.mock.calls.at(-1)![0].select.memberships.where;
    return { hidden: out.hiddenMembershipCount, where, prisma };
  }

  it('filters in the query and counts the rest', async () => {
    const { hidden, where, prisma } = await ask(actorOf({ globalAccess: 'NONE' }));
    expect(where).toEqual({ revokedAt: null, companyId: { in: ['c-own'] } });
    expect(prisma.membership.count).toHaveBeenCalledWith({
      where: { userId: 'target-1', revokedAt: null, companyId: { notIn: ['c-own'] } },
    });
    expect(hidden).toBe(2);
  });

  it.each<[string, AuthedUser, string]>([
    ['a SUPER_ADMIN', SUPER_ACTOR, 'target-1'],
    ['a MEMBERSHIP_MANAGE holder', actorOf({ globalAccess: 'NONE', platformCapabilities: ['USER_MANAGE', 'MEMBERSHIP_MANAGE'] }), 'target-1'],
    ['an operator who can read every company', OPERATOR_ACTOR, 'target-1'],
    ['the user themselves', actorOf({ globalAccess: 'NONE' }), 'actor-1'],
  ])('shows everything to %s', async (_label, viewer, id) => {
    const { hidden, where, prisma } = await ask(viewer, id);
    expect(where).toEqual({ revokedAt: null });
    expect(hidden).toBe(0);
    expect(prisma.membership.count).not.toHaveBeenCalled();
  });
});

describe('POST /users with a membership', () => {
  const COMPANY = '00000000-0000-4000-8000-0000000000c1';
  const DTO = {
    email: 'n@example.com',
    name: 'N',
    role: 'CLIENT_USER' as const,
    membership: { companyId: COMPANY, role: 'READONLY' as const },
  };
  const REQ = { headers: {}, ip: '127.0.0.1', socket: {} } as never;

  function controllerOf(allowed: boolean) {
    const users = { create: jest.fn().mockResolvedValue({ user: { id: 'u-1' } }) };
    const permissions = {
      can: jest.fn().mockResolvedValue(allowed ? { allowed: true } : { allowed: false, reason: 'missing capability' }),
    };
    return { users, permissions, controller: new UsersController(users as never, permissions as never) };
  }

  it('is refused without membership.manage for that company, before anything is written', async () => {
    const { controller, users, permissions } = controllerOf(false);
    await expect(controller.create(OPERATOR_ACTOR, DTO, REQ)).rejects.toBeInstanceOf(ForbiddenException);
    expect(permissions.can).toHaveBeenCalledWith(OPERATOR_ACTOR, 'membership.manage', { companyId: COMPANY });
    expect(users.create).not.toHaveBeenCalled();
  });

  it('is accepted with it', async () => {
    const { controller, users } = controllerOf(true);
    await controller.create(OPERATOR_ACTOR, DTO, REQ);
    expect(users.create).toHaveBeenCalledTimes(1);
  });

  it('needs only user.manage when no membership is supplied', async () => {
    const { controller, users, permissions } = controllerOf(false);
    await controller.create(OPERATOR_ACTOR, { email: 'n@example.com', name: 'N', role: 'CLIENT_USER' }, REQ);
    expect(users.create).toHaveBeenCalledTimes(1);
    expect(permissions.can).not.toHaveBeenCalled();
  });

  it('asks for a step-up when a membership is supplied, whatever the role', () => {
    const { when } = Reflect.getMetadata(REQUIRE_STEP_UP_KEY, UsersController.prototype.create) as {
      when: (req: unknown) => boolean;
    };
    expect(when({ body: DTO })).toBe(true);
    expect(when({ body: { ...DTO, role: 'CONTRACTOR' } })).toBe(true);
    expect(when({ body: { email: 'n@example.com', name: 'N', role: 'CLIENT_USER' } })).toBe(false);
    expect(when({ body: undefined })).toBe(false);
  });
});

describe('H1: promoting a user to SUPER_ADMIN voids their open setup links', () => {
  function withTokens(target: Record<string, unknown>) {
    const built = build(target);
    const userSetupToken = { updateMany: jest.fn().mockResolvedValue({ count: 1 }) };
    built.prisma.userSetupToken = userSetupToken;
    return { ...built, userSetupToken };
  }

  it('consumes unconsumed tokens in the promotion transaction, before the write', async () => {
    const { svc, prisma, userSetupToken } = withTokens(userRow({ role: 'CLIENT_USER' }));
    await svc.update(SUPER_ACTOR, 'target-1', { role: 'SUPER_ADMIN' }, META);
    expect(userSetupToken.updateMany).toHaveBeenCalledWith({
      where: { userId: 'target-1', consumedAt: null },
      data: { consumedAt: expect.any(Date) },
    });
    expect(prisma.$transaction).toHaveBeenCalledTimes(1);
    expect(userSetupToken.updateMany.mock.invocationCallOrder[0]!).toBeLessThan(
      prisma.user.update.mock.invocationCallOrder[0]!,
    );
  });

  it('leaves tokens alone on edits that are not a promotion', async () => {
    const { svc, userSetupToken } = withTokens(userRow({ role: 'CONTRACTOR' }));
    await svc.update(SUPER_ACTOR, 'target-1', { name: 'N' }, META);
    await svc.update(SUPER_ACTOR, 'target-1', { role: 'CLIENT_USER' }, META);
    expect(userSetupToken.updateMany).not.toHaveBeenCalled();
  });
});

describe('H1: re-issue and MFA reset judge the target under its row lock', () => {
  it('reissueInvite locks, reads, revokes and issues inside one transaction', async () => {
    const { svc, prisma, tokens } = build(userRow({ role: 'CLIENT_USER' }));
    await svc.reissueInvite(OPERATOR_ACTOR, 'target-1', META);

    expect(prisma.$transaction).toHaveBeenCalledTimes(1);
    const lock = prisma.$queryRaw.mock.calls[0]![0] as { strings: string[] };
    expect(lock.strings.join('?')).toMatch(/FROM users WHERE id = \?::uuid FOR NO KEY UPDATE/);
    // The token is written through the transaction's client.
    expect(tokens.issue).toHaveBeenCalledWith('target-1', OPERATOR_ACTOR.id, prisma);
    const order = [
      prisma.$transaction.mock.invocationCallOrder[0]!,
      prisma.$queryRaw.mock.invocationCallOrder[0]!,
      prisma.user.findUnique.mock.invocationCallOrder[0]!,
      prisma.apiKey.updateMany.mock.invocationCallOrder[0]!,
      tokens.issue.mock.invocationCallOrder[0]!,
    ];
    expect([...order].sort((a, b) => a - b)).toEqual(order);
  });

  it('reissueInvite revokes the user\'s sessions with their keys, before issuing the link', async () => {
    const { svc, prisma, tokens, audit } = build(userRow({ role: 'CLIENT_USER' }));
    prisma.session.updateMany.mockResolvedValue({ count: 3 });
    await svc.reissueInvite(OPERATOR_ACTOR, 'target-1', META);
    expect(prisma.session.updateMany).toHaveBeenCalledWith({
      where: { userId: 'target-1', revokedAt: null },
      data: { revokedAt: expect.any(Date) },
    });
    expect(prisma.session.updateMany.mock.invocationCallOrder[0]!).toBeLessThan(
      tokens.issue.mock.invocationCallOrder[0]!,
    );
    expect(audit.log).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'user.invite.created',
        after: expect.objectContaining({ sessionsRevoked: 3 }),
      }),
    );
  });

  it('reissueInvite on someone else revokes every session of theirs (the actor session is not spared)', async () => {
    const { svc, prisma } = build(userRow({ role: 'CLIENT_USER' }));
    await svc.reissueInvite(OPERATOR_ACTOR, 'target-1', META);
    expect(prisma.session.updateMany).toHaveBeenCalledWith({
      where: { userId: 'target-1', revokedAt: null },
      data: { revokedAt: expect.any(Date) },
    });
  });

  it('reissueInvite on yourself keeps the session you are using, like me.service does', async () => {
    const { svc, prisma, audit } = build(userRow({ id: 'actor-1', role: 'CLIENT_USER' }));
    prisma.session.updateMany.mockResolvedValue({ count: 2 });
    await svc.reissueInvite(OPERATOR_ACTOR, 'actor-1', META);
    expect(prisma.session.updateMany).toHaveBeenCalledWith({
      where: { userId: 'actor-1', revokedAt: null, id: { not: OPERATOR_ACTOR.sessionId } },
      data: { revokedAt: expect.any(Date) },
    });
    expect(audit.log).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'user.invite.created',
        after: expect.objectContaining({ sessionsRevoked: 2 }),
      }),
    );
  });

  it('reissueInvite 404s without issuing when the locked row is gone', async () => {
    const { svc, prisma, tokens } = build(userRow({ role: 'CLIENT_USER' }));
    prisma.$queryRaw.mockResolvedValue([]);
    await expect(svc.reissueInvite(OPERATOR_ACTOR, 'target-1', META)).rejects.toThrow('Not Found');
    expect(tokens.issue).not.toHaveBeenCalled();
  });

  it('reissueInvite still refuses a deactivated user, issuing nothing', async () => {
    const { svc, tokens } = build(userRow({ role: 'CLIENT_USER', isActive: false }));
    await expect(svc.reissueInvite(OPERATOR_ACTOR, 'target-1', META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(tokens.issue).not.toHaveBeenCalled();
  });

  it('reissueInvite audits with the revoked counts, outside the transaction', async () => {
    const built = build(userRow({ role: 'CLIENT_USER' }));
    built.prisma.apiKey.updateMany.mockResolvedValue({ count: 2 });
    await built.svc.reissueInvite(OPERATOR_ACTOR, 'target-1', META);
    expect(built.audit.log).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'user.invite.created',
        entityId: 'target-1',
        after: expect.objectContaining({ apiKeysRevoked: 2, mcpConnectionsRevoked: 0 }),
      }),
    );
  });

  it('resetMfa locks the row, then reads it, inside the transaction', async () => {
    const { svc, prisma } = build(userRow({ role: 'CLIENT_USER' }));
    await svc.resetMfa(OPERATOR_ACTOR, 'target-1', META);
    const lock = prisma.$queryRaw.mock.calls[0]![0] as { strings: string[] };
    expect(lock.strings.join('?')).toMatch(/FROM users WHERE id = \?::uuid FOR NO KEY UPDATE/);
    const order = [
      prisma.$transaction.mock.invocationCallOrder[0]!,
      prisma.$queryRaw.mock.invocationCallOrder[0]!,
      prisma.user.findUnique.mock.invocationCallOrder[0]!,
      prisma.user.update.mock.invocationCallOrder[0]!,
    ];
    expect([...order].sort((a, b) => a - b)).toEqual(order);
  });

  it('resetMfa 404s without writing when the locked row is gone', async () => {
    const { svc, prisma } = build(userRow({ role: 'CLIENT_USER' }));
    prisma.$queryRaw.mockResolvedValue([]);
    await expect(svc.resetMfa(OPERATOR_ACTOR, 'target-1', META)).rejects.toThrow('Not Found');
    expect(prisma.user.update).not.toHaveBeenCalled();
  });
});

describe('L9: a CLIENT_USER never keeps a FULL membership', () => {
  // CLIENT_USER memberships are READONLY by product rule: MembershipsService
  // and UsersService.create both refuse FULL for a client user, because FULL
  // satisfies every write permission (asset.write, article.write, ...).
  const OPERATOR_ROW = userRow({ role: 'OPERATOR', globalAccess: 'FULL' });

  it('downgrades every FULL membership to READONLY when the role becomes CLIENT_USER', async () => {
    const { svc, prisma, audit } = build(OPERATOR_ROW);
    prisma.membership.updateMany.mockResolvedValue({ count: 2 });
    await svc.update(SUPER_ACTOR, 'target-1', { role: 'CLIENT_USER' }, META);

    expect(prisma.membership.updateMany).toHaveBeenCalledTimes(1);
    expect(prisma.membership.updateMany).toHaveBeenCalledWith({
      where: { userId: 'target-1', role: 'FULL' },
      data: { role: 'READONLY' },
    });
    // Inside the transaction, under the user-row lock, with the role write.
    const lockAt = prisma.$queryRaw.mock.invocationCallOrder.at(-1)!;
    expect(prisma.membership.updateMany.mock.invocationCallOrder[0]!).toBeGreaterThan(lockAt);
    expect(prisma.membership.updateMany.mock.invocationCallOrder[0]!).toBeGreaterThan(
      prisma.user.update.mock.invocationCallOrder[0]!,
    );
    expect(audit.log).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'user.role.change',
        before: { role: 'OPERATOR' },
        after: { role: 'CLIENT_USER', membershipsDowngraded: 2 },
      }),
    );
  });

  it('downgrades them too when the edit form sends an empty capability list', async () => {
    const { svc, prisma } = build(OPERATOR_ROW);
    prisma.membership.updateMany.mockResolvedValue({ count: 1 });
    await svc.update(
      SUPER_ACTOR,
      'target-1',
      { role: 'CLIENT_USER', platformCapabilities: [] },
      META,
    );
    expect(prisma.membership.updateMany).toHaveBeenCalledWith({
      where: { userId: 'target-1', role: 'FULL' },
      data: { role: 'READONLY' },
    });
  });

  it('leaves memberships alone for a role change to anything other than CLIENT_USER', async () => {
    const { svc, prisma } = build(userRow({ role: 'CLIENT_USER' }));
    await svc.update(SUPER_ACTOR, 'target-1', { role: 'CONTRACTOR' }, META);
    expect(prisma.membership.updateMany).not.toHaveBeenCalled();
  });

  it('does not touch memberships when the role is unchanged', async () => {
    const { svc, prisma } = build(userRow({ role: 'CLIENT_USER' }));
    await svc.update(SUPER_ACTOR, 'target-1', { role: 'CLIENT_USER', name: 'N' }, META);
    await svc.update(SUPER_ACTOR, 'target-1', { name: 'N2' }, META);
    expect(prisma.membership.updateMany).not.toHaveBeenCalled();
  });

  it('the downgrade busts the membership cache like any authority change', async () => {
    const built = build(OPERATOR_ROW);
    await built.svc.update(SUPER_ACTOR, 'target-1', { role: 'CLIENT_USER' }, META);
    expect(built.prisma.membership.updateMany).toHaveBeenCalled();
    expect(built.cache.invalidate).toHaveBeenCalledWith('target-1');
  });
});
