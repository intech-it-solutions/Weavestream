import { ForbiddenException } from '@nestjs/common';
import { SecurityService } from './security.service.js';
import type { AuthedUser } from '../common/current-user.decorator.js';
import { FULL_PASSWORD_ACCESS } from '../passwords/password-access-policy.js';

const META = { ip: '127.0.0.1', userAgent: 'jest' };

function actorOf(role: AuthedUser['role']): AuthedUser {
  return {
    id: 'actor-1',
    email: 'actor@example.com',
    role,
    globalAccess: role === 'OPERATOR' ? 'READONLY' : null,
    platformCapabilities: role === 'OPERATOR' ? ['USER_MANAGE'] : [],
    sessionId: 's-actor',
    mfaEnforcementCompletedAt: new Date(),
    mfaPending: false,
    passwordAccess: FULL_PASSWORD_ACCESS,
  };
}

function build(ownerRole: string, authority: Record<string, unknown> = {}) {
  const owner = { role: ownerRole, globalAccess: null, platformCapabilities: [], ...authority };
  const prisma: {
    session: { findUnique: jest.Mock; update: jest.Mock };
    apiKey: { findFirst: jest.Mock; updateMany: jest.Mock };
    user: { findUnique: jest.Mock };
    $queryRaw: jest.Mock;
    $transaction: jest.Mock;
  } = {
    session: {
      findUnique: jest.fn().mockResolvedValue({
        id: 's-1',
        userId: 'u-9',
        revokedAt: null,
      }),
      update: jest.fn().mockResolvedValue(undefined),
    },
    apiKey: {
      findFirst: jest
        .fn()
        .mockResolvedValue({ id: 'k-1', userId: 'u-9', name: 'key' }),
      updateMany: jest.fn().mockResolvedValue({ count: 1 }),
    },
    user: { findUnique: jest.fn().mockResolvedValue(owner) },
    $queryRaw: jest.fn().mockResolvedValue([{ id: 'u-9' }]),
    $transaction: jest.fn(async (fn: (tx: unknown) => unknown) => fn(prisma)),
  };
  const audit = { log: jest.fn(), logWithClient: jest.fn().mockResolvedValue(undefined) };
  const stepUp = { clear: jest.fn().mockResolvedValue(undefined) };
  const service = new SecurityService(
    prisma as never,
    {} as never,
    {} as never,
    audit as never,
    stepUp as never,
  );
  return { service, prisma, audit };
}

describe('H1: security center revokes on a SUPER_ADMIN owner', () => {
  it('refuses a non-SUPER_ADMIN revoking a SUPER_ADMIN session', async () => {
    const { service, prisma, audit } = build('SUPER_ADMIN');
    await expect(service.revokeSession(actorOf('OPERATOR'), 's-1', META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(prisma.session.update).not.toHaveBeenCalled();
    expect(audit.logWithClient).not.toHaveBeenCalled();
  });

  it('refuses a non-SUPER_ADMIN revoking a SUPER_ADMIN API key', async () => {
    const { service, prisma } = build('SUPER_ADMIN');
    await expect(service.revokeApiKey(actorOf('OPERATOR'), 'k-1', META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(prisma.apiKey.updateMany).not.toHaveBeenCalled();
  });

  it('lets a non-SUPER_ADMIN revoke an ordinary user session and key', async () => {
    const { service } = build('CLIENT_USER');
    await expect(service.revokeSession(actorOf('OPERATOR'), 's-1', META)).resolves.toEqual({ revoked: 1 });
    await expect(service.revokeApiKey(actorOf('OPERATOR'), 'k-1', META)).resolves.toEqual({ revoked: 1 });
  });

  it('lets a SUPER_ADMIN revoke a SUPER_ADMIN session and key', async () => {
    const { service } = build('SUPER_ADMIN');
    await expect(service.revokeSession(actorOf('SUPER_ADMIN'), 's-1', META)).resolves.toEqual({ revoked: 1 });
    await expect(service.revokeApiKey(actorOf('SUPER_ADMIN'), 'k-1', META)).resolves.toEqual({ revoked: 1 });
  });
});

describe('security center revokes on an owner with more authority than the actor', () => {
  it.each<[string, Record<string, unknown>]>([
    ['a capability the actor lacks', { platformCapabilities: ['SETTINGS_MANAGE'] }],
    ['a higher globalAccess', { globalAccess: 'FULL' }],
  ])('refuses the session and the API key: %s', async (_label, authority) => {
    const { service, prisma, audit } = build('OPERATOR', authority);
    await expect(service.revokeSession(actorOf('OPERATOR'), 's-1', META)).rejects.toBeInstanceOf(ForbiddenException);
    await expect(service.revokeApiKey(actorOf('OPERATOR'), 'k-1', META)).rejects.toBeInstanceOf(ForbiddenException);
    expect(prisma.session.update).not.toHaveBeenCalled();
    expect(prisma.apiKey.updateMany).not.toHaveBeenCalled();
    expect(audit.logWithClient).not.toHaveBeenCalled();
  });

  it('allows an owner with equal authority', async () => {
    const { service } = build('OPERATOR', { globalAccess: 'READONLY', platformCapabilities: ['USER_MANAGE'] });
    await expect(service.revokeSession(actorOf('OPERATOR'), 's-1', META)).resolves.toEqual({ revoked: 1 });
    await expect(service.revokeApiKey(actorOf('OPERATOR'), 'k-1', META)).resolves.toEqual({ revoked: 1 });
  });

  it('judges the owner under a share lock on their row, then revokes', async () => {
    for (const run of ['revokeSession', 'revokeApiKey'] as const) {
      const { service, prisma } = build('OPERATOR');
      await service[run](actorOf('OPERATOR'), 'x-1', META);
      const lock = prisma.$queryRaw.mock.calls[0]![0] as { strings: string[]; values: unknown[] };
      expect(lock.strings.join('?')).toMatch(/FROM users WHERE id = \?::uuid FOR SHARE/);
      expect(lock.values).toEqual(['u-9']);
      expect(prisma.user.findUnique).toHaveBeenCalledWith({
        where: { id: 'u-9' },
        select: { role: true, globalAccess: true, platformCapabilities: true },
      });
      const write = run === 'revokeSession' ? prisma.session.update : prisma.apiKey.updateMany;
      const order = [prisma.$queryRaw, prisma.user.findUnique, write].map((m) => m.mock.invocationCallOrder[0]!);
      expect([...order].sort((x, y) => x - y)).toEqual(order);
    }
  });

  it('locks nothing for a SUPER_ADMIN actor, who is never refused', async () => {
    const { service, prisma } = build('OPERATOR');
    await service.revokeSession(actorOf('SUPER_ADMIN'), 's-1', META);
    expect(prisma.$queryRaw).not.toHaveBeenCalled();
  });
});
