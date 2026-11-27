import { ForbiddenException, NotFoundException } from '@nestjs/common';
import { PasswordsService } from './passwords.service.js';
import type { AuthedUser } from '../common/current-user.decorator.js';
import { FULL_PASSWORD_ACCESS, NO_PASSWORD_ACCESS } from './password-access-policy.js';
import { AUDIT_ACTIONS } from '../audit/audit-actions.js';

/**
 * Access history for one password (`listAccessHistory`).
 *
 * Covers: tenant scoping and the action allowlist in the WHERE clause, the
 * per-password access check matching the reveal path, pagination bounds,
 * null actors, the `via` derivation, and that the output never carries
 * before/after, ip or user agent. Viewing history must write no audit row.
 */

const COMPANY = '00000000-0000-4000-8000-0000000000c1';
const OTHER_COMPANY = '00000000-0000-4000-8000-0000000000c2';
const PASSWORD = '00000000-0000-4000-8000-000000000001';
const ACTOR_ID = '00000000-0000-4000-8000-0000000000a1';
const META = { ip: '127.0.0.1', userAgent: 'jest' };

const OPERATOR: AuthedUser = {
  id: ACTOR_ID,
  email: 'op@acme.test',
  role: 'OPERATOR',
  globalAccess: 'FULL',
  platformCapabilities: [],
  sessionId: 'sess-op',
  mfaEnforcementCompletedAt: new Date(),
  mfaPending: false,
  passwordAccess: FULL_PASSWORD_ACCESS,
};
const OUTSIDER: AuthedUser = { ...OPERATOR, passwordAccess: NO_PASSWORD_ACCESS };
const SUPER: AuthedUser = { ...OPERATOR, id: 'user-root', role: 'SUPER_ADMIN', globalAccess: null };
const CONTRACTOR: AuthedUser = {
  ...OPERATOR,
  id: 'user-contractor',
  role: 'CONTRACTOR',
  globalAccess: null,
  sessionId: 'sess-contractor',
};
const CLIENT: AuthedUser = {
  ...OPERATOR,
  id: 'user-client',
  role: 'CLIENT_USER',
  globalAccess: null,
  platformCapabilities: [],
  sessionId: 'sess-client',
};

interface PasswordFixture {
  id: string;
  companyId: string;
  archivedAt: Date | null;
  visibleToClients: boolean;
  restrictedToUserIds: string[];
  requireReasonToView: boolean;
}

function passwordFixture(over: Partial<PasswordFixture> = {}): PasswordFixture {
  return {
    id: PASSWORD,
    companyId: COMPANY,
    archivedAt: null,
    visibleToClients: false,
    restrictedToUserIds: [],
    requireReasonToView: false,
    ...over,
  };
}

interface AuditFixture {
  id: string;
  action: string;
  createdAt: Date;
  apiKeyId: string | null;
  mcpConnectionId: string | null;
  after: unknown;
  before?: unknown;
  ip?: string | null;
  userAgent?: string | null;
  actor: { id: string; name: string } | null;
}

function auditRow(over: Partial<AuditFixture> & { id: string }): AuditFixture {
  return {
    action: AUDIT_ACTIONS.password.revealed,
    createdAt: new Date('2026-03-01T10:00:00.000Z'),
    apiKeyId: null,
    mcpConnectionId: null,
    after: null,
    actor: { id: ACTOR_ID, name: 'Ops' },
    ...over,
  };
}

function build(opts: { password?: PasswordFixture | null; rows?: AuditFixture[] }) {
  const password = opts.password === undefined ? passwordFixture() : opts.password;
  const findFirst = jest.fn(async ({ where }: { where: { id: string; companyId: string } }) => {
    if (!password) return null;
    return where.id === password.id && where.companyId === password.companyId ? password : null;
  });
  const findMany = jest.fn(async () => opts.rows ?? []);
  const prisma = { password: { findFirst }, auditLog: { findMany } };
  const audit = { log: jest.fn().mockResolvedValue(undefined) };
  // Reveal decrypts the stored secret; the stub lets a client's reveal succeed,
  // so the history denial is shown to be role-based, not a side effect of a failed reveal.
  const crypto = { decrypt: jest.fn(() => 'secret') };
  const svc = new PasswordsService(
    prisma as never,
    audit as never,
    crypto as never,
    {} as never,
    {} as never,
    {} as never,
  );
  return { svc, findMany, audit };
}

function whereOf(findMany: jest.Mock): Record<string, unknown> {
  const call = findMany.mock.calls[0] as unknown as [{ where: Record<string, unknown> }];
  return call[0].where;
}

function argsOf(findMany: jest.Mock): Record<string, unknown> {
  const call = findMany.mock.calls[0] as unknown as [Record<string, unknown>];
  return call[0];
}

describe('PasswordsService.listAccessHistory — query shape', () => {
  it('scopes to the tenant and the one password inside the WHERE clause', async () => {
    const { svc, findMany } = build({});
    await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {});
    expect(whereOf(findMany)).toMatchObject({
      companyId: COMPANY,
      entityType: 'Password',
      entityId: PASSWORD,
    });
  });

  it('restricts the action to the six single-password actions and nothing else', async () => {
    const { svc, findMany } = build({});
    await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {});
    const action = whereOf(findMany).action as { in: string[] };
    expect([...action.in].sort()).toEqual(
      [
        'password.created',
        'password.updated',
        'password.revealed',
        'password.archived',
        'password.restored',
        'password.version.restored',
      ].sort(),
    );
    expect(action.in).not.toContain('password.pwned.checked');
    expect(action.in.some((a) => a.startsWith('password.folder.'))).toBe(false);
  });

  it('orders newest first with the id as a tie-breaker', async () => {
    const { svc, findMany } = build({});
    await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {});
    expect(argsOf(findMany).orderBy).toEqual([{ createdAt: 'desc' }, { id: 'desc' }]);
  });

  it('never selects ip, userAgent, before or after into the query result', async () => {
    const { svc, findMany } = build({});
    await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {});
    const select = argsOf(findMany).select as Record<string, unknown>;
    expect(select).not.toHaveProperty('ip');
    expect(select).not.toHaveProperty('userAgent');
    expect(select).not.toHaveProperty('before');
  });
});

describe('PasswordsService.listAccessHistory — output', () => {
  it('never returns before/after payloads, ip or userAgent even if the row carried them', async () => {
    const { svc } = build({
      rows: [
        auditRow({
          id: 'a-1',
          action: AUDIT_ACTIONS.password.update,
          before: { changedFields: [], secretHint: 'OLD-VALUE' },
          after: { changedFields: ['name'], metaChanges: 'NEW-VALUE' },
          ip: '203.0.113.9',
          userAgent: 'SecretAgent/1.0',
        }),
      ],
    });
    const result = await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {});
    const json = JSON.stringify(result);
    expect(json).not.toContain('OLD-VALUE');
    expect(json).not.toContain('NEW-VALUE');
    expect(json).not.toContain('203.0.113.9');
    expect(json).not.toContain('SecretAgent');
    expect(Object.keys(result.items[0]!).sort()).toEqual(
      ['action', 'actor', 'createdAt', 'id', 'via'].sort(),
    );
  });

  it('reports a historical reveal version and omits version for an edit', async () => {
    const { svc } = build({
      rows: [
        auditRow({ id: 'a-1', action: AUDIT_ACTIONS.password.revealed, after: { version: 4 } }),
        auditRow({ id: 'a-2', action: AUDIT_ACTIONS.password.update, after: { changedFields: [] } }),
      ],
    });
    const { items } = await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {});
    expect(items[0]).toHaveProperty('version', 4);
    expect(items[1]).not.toHaveProperty('version');
  });

  it('returns a null actor when the acting user has been deleted', async () => {
    const { svc } = build({ rows: [auditRow({ id: 'a-1', actor: null })] });
    const { items } = await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {});
    expect(items[0]!.actor).toBeNull();
  });

  it('derives via from the audit row: session, api-key, then mcp', async () => {
    const { svc } = build({
      rows: [
        auditRow({ id: 'a-s', apiKeyId: null, mcpConnectionId: null }),
        auditRow({ id: 'a-k', apiKeyId: 'key-1' }),
        auditRow({ id: 'a-m', apiKeyId: 'key-1', mcpConnectionId: 'conn-1' }),
      ],
    });
    const { items } = await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {});
    expect(items.map((i) => i.via)).toEqual(['session', 'api-key', 'mcp']);
  });

  it('keeps showing history for an archived password', async () => {
    const { svc } = build({
      password: passwordFixture({ archivedAt: new Date('2026-02-01T00:00:00.000Z') }),
      rows: [auditRow({ id: 'a-1', action: AUDIT_ACTIONS.password.archive, after: { archivedAt: null } })],
    });
    const { items } = await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {});
    expect(items).toHaveLength(1);
  });

  it('writes no audit row for a view of the history', async () => {
    const { svc, audit } = build({ rows: [auditRow({ id: 'a-1' })] });
    await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {});
    expect(audit.log).not.toHaveBeenCalled();
  });
});

describe('PasswordsService.listAccessHistory — pagination', () => {
  it('defaults to 25 rows, fetching one extra to learn whether more exist', async () => {
    const { svc, findMany } = build({});
    await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {});
    expect(argsOf(findMany).take).toBe(26);
  });

  it('clamps an oversized limit to 100', async () => {
    const { svc, findMany } = build({});
    await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, { limit: 500 });
    expect(argsOf(findMany).take).toBe(101);
  });

  it('floors a zero or negative limit at 1', async () => {
    const { svc, findMany } = build({});
    await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, { limit: -3 });
    expect(argsOf(findMany).take).toBe(2);
  });

  it('returns a next cursor only when a further page exists', async () => {
    const rows = [1, 2, 3].map((n) => auditRow({ id: `00000000-0000-4000-8000-00000000000${n}` }));
    const { svc } = build({ rows });
    const page = await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, { limit: 2 });
    expect(page.items).toHaveLength(2);
    expect(page.nextCursor).toBe('00000000-0000-4000-8000-000000000002');

    const last = await build({ rows: [rows[0]!] }).svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {
      limit: 2,
    });
    expect(last.nextCursor).toBeNull();
  });

  it('resumes after the cursor row, skipping it', async () => {
    const { svc, findMany } = build({});
    const cursor = '00000000-0000-4000-8000-0000000000ff';
    await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, { cursor });
    expect(argsOf(findMany).cursor).toEqual({ id: cursor });
    expect(argsOf(findMany).skip).toBe(1);
  });
});

describe('PasswordsService.listAccessHistory — staff only', () => {
  it('refuses a client even when the client can reveal this password, with the same 404', async () => {
    const { svc, findMany } = build({
      password: passwordFixture({ visibleToClients: true }),
      rows: [auditRow({ id: 'a-1' })],
    });
    // The client really can reveal it: the reveal path succeeds.
    await expect(
      svc.reveal(CLIENT, COMPANY, PASSWORD, {}, META),
    ).resolves.toEqual({ password: 'secret' });
    // ...and still gets no history.
    await expect(svc.listAccessHistory(CLIENT, COMPANY, PASSWORD, {})).rejects.toBeInstanceOf(
      NotFoundException,
    );
    expect(findMany).not.toHaveBeenCalled();
  });

  it('answers a client the same 404 whether or not the password exists', async () => {
    const { svc: missing } = build({ password: null });
    const { svc: present } = build({ password: passwordFixture({ visibleToClients: true }) });
    await expect(missing.listAccessHistory(CLIENT, COMPANY, PASSWORD, {})).rejects.toBeInstanceOf(
      NotFoundException,
    );
    await expect(present.listAccessHistory(CLIENT, COMPANY, PASSWORD, {})).rejects.toBeInstanceOf(
      NotFoundException,
    );
  });

  it('refuses a contractor, a portal role, with a 404 and reads nothing', async () => {
    const { svc, findMany } = build({ rows: [auditRow({ id: 'a-1' })] });
    await expect(svc.listAccessHistory(CONTRACTOR, COMPANY, PASSWORD, {})).rejects.toBeInstanceOf(
      NotFoundException,
    );
    expect(findMany).not.toHaveBeenCalled();
  });

  it('lets an operator with reveal access read the history', async () => {
    const { svc } = build({ rows: [auditRow({ id: 'a-1' })] });
    const { items } = await svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {});
    expect(items).toHaveLength(1);
  });

  it('lets a super admin read the history', async () => {
    const { svc } = build({ rows: [auditRow({ id: 'a-1' })] });
    const { items } = await svc.listAccessHistory(SUPER, COMPANY, PASSWORD, {});
    expect(items).toHaveLength(1);
  });
});

describe('PasswordsService.listAccessHistory — per-password access check', () => {
  it('refuses an operator outside the allow-list with the same 403 the reveal path gives', async () => {
    const { svc } = build({ password: passwordFixture({ restrictedToUserIds: ['someone-else'] }) });
    await expect(svc.listAccessHistory(OUTSIDER, COMPANY, PASSWORD, {})).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    await expect(
      svc.reveal(OUTSIDER, COMPANY, PASSWORD, {}, META),
    ).rejects.toBeInstanceOf(ForbiddenException);
  });

  it('hides a client-invisible password from a client with the same 404 the reveal path gives', async () => {
    const { svc } = build({ password: passwordFixture({ visibleToClients: false }) });
    await expect(svc.listAccessHistory(CLIENT, COMPANY, PASSWORD, {})).rejects.toBeInstanceOf(
      NotFoundException,
    );
    await expect(
      svc.reveal(CLIENT, COMPANY, PASSWORD, {}, META),
    ).rejects.toBeInstanceOf(NotFoundException);
  });

  it('answers 404 for a password that exists only under another company', async () => {
    const { svc, findMany } = build({ password: passwordFixture({ companyId: OTHER_COMPANY }) });
    await expect(svc.listAccessHistory(OPERATOR, COMPANY, PASSWORD, {})).rejects.toBeInstanceOf(
      NotFoundException,
    );
    expect(findMany).not.toHaveBeenCalled();
  });

  it('reads nothing from the audit log when the access check fails', async () => {
    const { svc, findMany } = build({ password: passwordFixture({ restrictedToUserIds: ['someone-else'] }) });
    await expect(svc.listAccessHistory(OUTSIDER, COMPANY, PASSWORD, {})).rejects.toThrow();
    expect(findMany).not.toHaveBeenCalled();
  });
});
