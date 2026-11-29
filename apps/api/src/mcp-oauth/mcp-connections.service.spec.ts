import { ForbiddenException } from '@nestjs/common';
import { McpConnectionsService } from './mcp-connections.service.js';
import type { AuthedUser } from '../common/current-user.decorator.js';
import { FULL_PASSWORD_ACCESS } from '../passwords/password-access-policy.js';

const META = { ip: '127.0.0.1', userAgent: 'jest' };
const CONN_ID = '33333333-3333-4333-8333-333333333333';

function actorOf(role: AuthedUser['role']): AuthedUser {
  return {
    id: 'actor-1',
    email: 'actor@example.com',
    role,
    globalAccess: null,
    platformCapabilities: [],
    sessionId: 's-1',
    mfaEnforcementCompletedAt: new Date(),
    mfaPending: false,
    passwordAccess: FULL_PASSWORD_ACCESS,
  };
}

function build(ownerRole: string, authority: Record<string, unknown> = {}) {
  const owner = { role: ownerRole, globalAccess: null, platformCapabilities: [], ...authority };
  const prisma: {
    mcpConnection: { findFirst: jest.Mock; updateMany: jest.Mock };
    oAuthArtifact: { deleteMany: jest.Mock };
    user: { findUnique: jest.Mock };
    $queryRaw: jest.Mock;
    $transaction: jest.Mock;
  } = {
    mcpConnection: {
      findFirst: jest.fn().mockResolvedValue({
        id: CONN_ID,
        userId: 'u-9',
        grantId: 'g-1',
        clientId: 'https://client.example.com/meta.json',
      }),
      updateMany: jest.fn().mockResolvedValue({ count: 1 }),
    },
    oAuthArtifact: { deleteMany: jest.fn().mockResolvedValue({ count: 1 }) },
    user: { findUnique: jest.fn().mockResolvedValue(owner) },
    $queryRaw: jest.fn().mockResolvedValue([{ id: 'u-9' }]),
    $transaction: jest.fn(async (fn: (tx: unknown) => unknown) => fn(prisma)),
  };
  const audit = { logWithClient: jest.fn().mockResolvedValue(undefined) };
  const service = new McpConnectionsService(prisma as never, audit as never);
  return { service, prisma, audit };
}

describe('McpConnectionsService.revokeAny: SUPER_ADMIN owner', () => {
  it('refuses a non-SUPER_ADMIN and revokes nothing', async () => {
    const { service, prisma, audit } = build('SUPER_ADMIN');
    await expect(service.revokeAny(actorOf('OPERATOR'), CONN_ID, META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(prisma.mcpConnection.updateMany).not.toHaveBeenCalled();
    expect(prisma.oAuthArtifact.deleteMany).not.toHaveBeenCalled();
    expect(audit.logWithClient).not.toHaveBeenCalled();
  });

  it('lets a non-SUPER_ADMIN revoke an ordinary user connection', async () => {
    const { service } = build('CLIENT_USER');
    await expect(service.revokeAny(actorOf('OPERATOR'), CONN_ID, META)).resolves.toEqual({ revoked: 1 });
  });

  it('lets a SUPER_ADMIN revoke a SUPER_ADMIN connection', async () => {
    const { service } = build('SUPER_ADMIN');
    await expect(service.revokeAny(actorOf('SUPER_ADMIN'), CONN_ID, META)).resolves.toEqual({ revoked: 1 });
  });
});

describe('McpConnectionsService.revokeAny: owner with more authority than the actor', () => {
  it.each<[string, Record<string, unknown>]>([
    ['a capability the actor lacks', { platformCapabilities: ['SETTINGS_MANAGE'] }],
    ['a higher globalAccess', { globalAccess: 'READONLY' }],
  ])('refuses: %s', async (_label, authority) => {
    const { service, prisma, audit } = build('OPERATOR', authority);
    await expect(service.revokeAny(actorOf('OPERATOR'), CONN_ID, META)).rejects.toBeInstanceOf(ForbiddenException);
    expect(prisma.mcpConnection.updateMany).not.toHaveBeenCalled();
    expect(audit.logWithClient).not.toHaveBeenCalled();
    const lock = prisma.$queryRaw.mock.calls[0]![0] as { strings: string[]; values: unknown[] };
    expect(lock.strings.join('?')).toMatch(/FROM users WHERE id = \?::uuid FOR SHARE/);
    expect(lock.values).toEqual(['u-9']);
    expect(prisma.user.findUnique).toHaveBeenCalledWith({
      where: { id: 'u-9' },
      select: { role: true, globalAccess: true, platformCapabilities: true },
    });
  });
});

describe('McpConnectionsService.revokeOwn is unchanged', () => {
  it('does not apply the SUPER_ADMIN-target rule to a user revoking their own connection', async () => {
    const { service, prisma } = build('SUPER_ADMIN');
    // A non-SUPER_ADMIN actor can only reach revokeOwn for their own row; the
    // fixture's owner role is irrelevant there and must not be consulted.
    await expect(service.revokeOwn(actorOf('OPERATOR'), CONN_ID, META)).resolves.toBeUndefined();
    expect(prisma.mcpConnection.findFirst).toHaveBeenCalledWith(
      expect.objectContaining({ where: expect.objectContaining({ id: CONN_ID, userId: 'actor-1' }) }),
    );
    expect(prisma.mcpConnection.updateMany).toHaveBeenCalled();
  });
});

describe('McpConnectionsService.create', () => {
  const input = {
    clientId: 'https://claude.ai/oauth/mcp-client-metadata',
    clientName: 'App',
    redirectHost: 'claude.ai',
    grantId: 'g-1',
    allowWrite: false,
    expiresAt: new Date(),
  };
  it.each(['CLIENT_USER', 'PARTNER', undefined])('creates nothing for the role %p', async (role) => {
    const { service, prisma } = build('OPERATOR');
    await expect(
      service.create({ id: 'actor-1', role } as never, input, META),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(prisma.$transaction).not.toHaveBeenCalled();
  });
});
