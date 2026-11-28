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

function build(ownerRole: string) {
  const prisma: {
    session: { findUnique: jest.Mock; update: jest.Mock };
    apiKey: { findFirst: jest.Mock; updateMany: jest.Mock };
    $transaction: jest.Mock;
  } = {
    session: {
      findUnique: jest.fn().mockResolvedValue({
        id: 's-1',
        userId: 'u-9',
        revokedAt: null,
        user: { role: ownerRole },
      }),
      update: jest.fn().mockResolvedValue(undefined),
    },
    apiKey: {
      findFirst: jest
        .fn()
        .mockResolvedValue({ id: 'k-1', userId: 'u-9', name: 'key', user: { role: ownerRole } }),
      updateMany: jest.fn().mockResolvedValue({ count: 1 }),
    },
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
