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

function build(target: Record<string, unknown>, otherActiveSuperAdmins = 1) {
  const prisma: {
    user: {
      findUnique: jest.Mock;
      create: jest.Mock;
      update: jest.Mock;
      count: jest.Mock;
    };
    session: { updateMany: jest.Mock };
    userMfaBackupCode: { deleteMany: jest.Mock };
    apiKey: { updateMany: jest.Mock };
    mcpConnection: { findMany: jest.Mock; updateMany: jest.Mock };
    oAuthArtifact: { deleteMany: jest.Mock };
    userSetupToken?: { updateMany: jest.Mock };
    $queryRaw: jest.Mock;
    $transaction: jest.Mock;
  } = {
    user: {
      findUnique: jest.fn().mockResolvedValue(target),
      create: jest.fn(),
      update: jest.fn().mockImplementation(async ({ data }: { data: Record<string, unknown> }) => ({
        ...target,
        ...data,
      })),
      count: jest.fn().mockResolvedValue(otherActiveSuperAdmins),
    },
    session: { updateMany: jest.fn().mockResolvedValue({ count: 0 }) },
    userMfaBackupCode: { deleteMany: jest.fn().mockResolvedValue({ count: 0 }) },
    apiKey: { updateMany: jest.fn().mockResolvedValue({ count: 0 }) },
    mcpConnection: {
      findMany: jest.fn().mockResolvedValue([]),
      updateMany: jest.fn().mockResolvedValue({ count: 0 }),
    },
    oAuthArtifact: { deleteMany: jest.fn().mockResolvedValue({ count: 0 }) },
    $queryRaw: jest.fn().mockResolvedValue([{ id: 'locked' }]),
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
  return { svc, prisma, tokens, audit };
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
  const OPERATOR_TARGET = userRow({
    role: 'OPERATOR',
    globalAccess: 'NONE',
    platformCapabilities: ['TAG_MANAGE'],
  });

  it('update refuses a new capability the actor lacks', async () => {
    const { svc, prisma } = build(OPERATOR_TARGET);
    await expect(
      svc.update(OPERATOR_ACTOR, 'target-1', { platformCapabilities: ['TAG_MANAGE', 'AUDIT_READ'] }, META),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(prisma.user.update).not.toHaveBeenCalled();
  });

  it('update keeps an already-held capability the actor lacks', async () => {
    const { svc } = build(OPERATOR_TARGET);
    await expect(
      svc.update(OPERATOR_ACTOR, 'target-1', { platformCapabilities: ['TAG_MANAGE'] }, META),
    ).resolves.toBeDefined();
  });

  it('update refuses raising globalAccess above the actor', async () => {
    const { svc } = build(OPERATOR_TARGET);
    await expect(
      svc.update(OPERATOR_ACTOR, 'target-1', { globalAccess: 'FULL' }, META),
    ).rejects.toBeInstanceOf(ForbiddenException);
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
    const { svc, userSetupToken } = withTokens(userRow({ role: 'CLIENT_USER' }));
    await svc.update(SUPER_ACTOR, 'target-1', { name: 'N' }, META);
    await svc.update(SUPER_ACTOR, 'target-1', { role: 'CONTRACTOR' }, META);
    expect(userSetupToken.updateMany).not.toHaveBeenCalled();
  });
});

describe('H1: re-issue and MFA reset judge the target under its row lock', () => {
  it('reissueInvite locks, reads, revokes and issues inside one transaction', async () => {
    const { svc, prisma, tokens } = build(userRow({ role: 'CLIENT_USER' }));
    await svc.reissueInvite(OPERATOR_ACTOR, 'target-1', META);

    expect(prisma.$transaction).toHaveBeenCalledTimes(1);
    const lock = prisma.$queryRaw.mock.calls[0]![0] as { strings: string[] };
    expect(lock.strings.join('?')).toMatch(/FROM users WHERE id = \?::uuid FOR UPDATE/);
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
    expect(lock.strings.join('?')).toMatch(/FROM users WHERE id = \?::uuid FOR UPDATE/);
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
