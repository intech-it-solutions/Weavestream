import { NotFoundException } from '@nestjs/common';
import { createPasswordLinkSchema } from '@weavestream/shared';
import { PasswordLinksService } from './password-links.service.js';
import { PasswordSubmissionsService } from './password-submissions.service.js';
import { PasswordsService } from './passwords.service.js';
import { SettingsService } from '../settings/settings.service.js';
import { PermissionService } from '../rbac/permission.service.js';
import { FULL_PASSWORD_ACCESS } from './password-access-policy.js';
import type { AuthedUser } from '../common/current-user.decorator.js';

/**
 * Test harness for the share-link and review-queue specs. The services under
 * test run against a real `PasswordsService` (so the decrypt and update paths
 * are the real ones) over hand-rolled in-memory fakes of Prisma, crypto,
 * audit, settings, RBAC and email. DB-backed specs are opt-in and not used
 * here. Not a spec itself (no `.spec.ts` suffix), so jest does not run it, and it is
 * excluded from the build (`tsconfig.build.json`).
 *
 * Sentinel secrets in the specs are obviously fictional test values.
 */

export const META = { ip: '203.0.113.9', userAgent: 'jest' };
export const PW_ID = '11111111-1111-4111-8111-111111111111';
export const CO_ID = '22222222-2222-4222-8222-222222222222';
export const CREATOR_ID = '33333333-3333-4333-8333-333333333333';
export const REVIEWER_ID = '66666666-6666-4666-8666-666666666666';
export const TOTP_SECRET = 'JBSWY3DPEHPK3PXP'; // RFC example secret, not a real credential

export const OPERATOR: AuthedUser = {
  id: CREATOR_ID,
  email: 'op@acme.test',
  role: 'OPERATOR',
  globalAccess: 'FULL',
  platformCapabilities: [],
  sessionId: 'sess-op',
  mfaEnforcementCompletedAt: new Date(),
  mfaPending: false,
  passwordAccess: FULL_PASSWORD_ACCESS,
};

/** A different staff member: the one who reviews, so attribution is visible. */
export const REVIEWER: AuthedUser = {
  ...OPERATOR,
  id: REVIEWER_ID,
  email: 'rev@acme.test',
  sessionId: 'sess-rev',
};

export type Row = Record<string, unknown>;

function matches(row: Row, where: Row): boolean {
  return Object.entries(where).every(([key, cond]) => {
    if (key === 'OR') return (cond as Row[]).some((w) => matches(row, w));
    const value = row[key];
    if (cond === undefined) return true;
    if (cond === null) return value === null || value === undefined;
    if (cond instanceof Date) return value instanceof Date && value.getTime() === cond.getTime();
    if (Array.isArray(cond)) return false;
    if (typeof cond === 'object') {
      const c = cond as { gt?: unknown; lt?: unknown; in?: unknown[]; not?: unknown };
      let ok = true;
      if ('gt' in c) ok = ok && (value as number) > (c.gt as number);
      if ('lt' in c) ok = ok && (value as number) < (c.lt as number);
      if ('in' in c) ok = ok && (c.in as unknown[]).includes(value);
      if ('not' in c) ok = ok && (value ?? null) !== c.not;
      return ok;
    }
    return value === cond;
  });
}

function applyData(row: Row, data: Row): void {
  for (const [k, v] of Object.entries(data)) {
    if (v && typeof v === 'object' && !(v instanceof Date) && 'increment' in v) {
      row[k] = (row[k] as number) + (v as { increment: number }).increment;
    } else {
      row[k] = v;
    }
  }
}

export interface HarnessOptions {
  switchOn?: boolean;
  password?: Row;
  creatorActive?: boolean;
  creatorRole?: string;
  /**
   * Pool-starvation guard. The services get the REAL SettingsService and
   * PermissionService over an outer client that throws while any transaction
   * is open, and the transaction gets its own client (`tx`). A service that
   * reads the outer client inside a transaction fails here, as it would
   * hold a second pooled connection in production.
   */
  outerGuard?: boolean;
}

/** A full system-settings row, as the settings cache reads it. */
function settingsRow(switchOn: boolean) {
  return {
    id: 'singleton',
    workspaceName: 'Weavestream',
    workspaceSubtitle: null,
    tenantTermSingular: 'Company',
    tenantTermPlural: 'Companies',
    tenantTermPossessive: "Company's",
    passwordGeneratorDefaults: null,
    articleAutosaveEnabled: true,
    articleDefaultEditorMode: 'tiptap',
    apiKeysEnabled: true,
    mcpRemoteEnabled: true,
    passwordShareLinksEnabled: switchOn,
    mcpClientPolicy: null,
    passwordAccessMode: 'all_users',
    passwordAccessUserIds: [],
    updatedAt: new Date('2026-01-01T00:00:00Z'),
  };
}

export function harness(opts: HarnessOptions = {}) {
  const created = new Date('2026-01-01T00:00:00Z');
  const passwords: Row[] = [
    {
      id: PW_ID,
      companyId: CO_ID,
      folderId: null,
      assetId: null,
      name: 'Acme VPN',
      username: 'ops@acme.test',
      url: 'https://vpn.acme.test',
      color: null,
      tags: [],
      notesCiphertext: 'ENC(door code 0000)',
      passwordCiphertext: 'ENC(sentinel-pass-1)',
      totpSecretCiphertext: `ENC(${TOTP_SECRET})`,
      totpAlgorithm: 'SHA1',
      totpDigits: 6,
      totpPeriod: 30,
      passwordStrength: 3,
      pwnedCount: null,
      lastRotatedAt: created,
      rotationReminderDays: null,
      expiresAt: null,
      requireReasonToView: false,
      restrictedToUserIds: [],
      visibleToClients: false,
      archivedAt: null,
      createdBy: CREATOR_ID,
      updatedBy: CREATOR_ID,
      createdAt: created,
      updatedAt: created,
      ...opts.password,
    },
  ];
  const links: Row[] = [];
  const submissions: Row[] = [];
  const versions: Row[] = [];
  let seq = 0;
  const creator: Row = {
    id: CREATOR_ID,
    name: 'Olive Operator',
    isActive: opts.creatorActive ?? true,
    role: opts.creatorRole ?? 'OPERATOR',
    globalAccess: 'FULL',
    platformCapabilities: [],
  };
  const reviewer: Row = { id: REVIEWER_ID, name: 'Rae Reviewer' };

  const withRels = (l: Row) => ({
    ...l,
    creator,
    password: {
      name: passwords[0]?.name,
      archivedAt: passwords[0]?.archivedAt,
      requireReasonToView: passwords[0]?.requireReasonToView,
      visibleToClients: passwords[0]?.visibleToClients,
      restrictedToUserIds: passwords[0]?.restrictedToUserIds,
    },
  });
  const subWithRels = (s: Row) => ({
    ...s,
    decider: s.decidedById === REVIEWER_ID ? reviewer : s.decidedById === CREATOR_ID ? creator : null,
  });

  const prisma: Record<string, unknown> = {
    membership: {
      findMany: async () => state.memberships,
    },
    company: {
      findFirst: async () => ({ id: CO_ID }),
    },
    systemSetting: {
      findUnique: async () => settingsRow(state.switchOn),
      upsert: async () => settingsRow(state.switchOn),
    },
    password: {
      findFirst: async (a: { where: Row }) => passwords.find((p) => matches(p, a.where)) ?? null,
      findFirstOrThrow: async (a: { where: Row }) => {
        const r = passwords.find((p) => matches(p, a.where));
        if (!r) throw new Error('nf');
        return r;
      },
      updateMany: async (a: { where: Row; data: Row }) => {
        let count = 0;
        for (const r of passwords) {
          if (matches(r, a.where)) {
            applyData(r, a.data);
            r.updatedAt = new Date(Date.now() + 1000 * ++seq);
            count += 1;
          }
        }
        return { count };
      },
    },
    passwordVersion: {
      aggregate: async () => ({
        _max: { version: versions.length ? Math.max(...versions.map((v) => v.version as number)) : null },
      }),
      create: async (a: { data: Row }) => {
        versions.push({ ...a.data });
        return a.data;
      },
    },
    passwordShareLink: {
      create: async (a: { data: Row }) => {
        const row: Row = {
          id: `44444444-4444-4444-8444-44444444444${++seq}`,
          viewCount: 0,
          createdAt: new Date(),
          revokedAt: null,
          revokedById: null,
          consumedAt: null,
          ...a.data,
        };
        links.push(row);
        return withRels(row);
      },
      findMany: async (a: { where: Row }) => links.filter((l) => matches(l, a.where)).map(withRels),
      findFirst: async (a: { where: Row }) => links.find((l) => matches(l, a.where)) ?? null,
      findUnique: async (a: { where: { tokenHash?: string; id?: string } }) => {
        const l = links.find((x) =>
          a.where.tokenHash ? x.tokenHash === a.where.tokenHash : x.id === a.where.id,
        );
        return l ? withRels(l) : null;
      },
      findUniqueOrThrow: async (a: { where: { id: string } }) => {
        const l = links.find((x) => x.id === a.where.id);
        if (!l) throw new Error('nf');
        return l;
      },
      updateMany: async (a: { where: Row; data: Row }) => {
        let count = 0;
        for (const l of links) {
          if (matches(l, a.where)) {
            applyData(l, a.data);
            count += 1;
          }
        }
        return { count };
      },
      deleteMany: async (a: { where: Row }) => {
        const keep = links.filter((l) => !matches(l, a.where));
        const count = links.length - keep.length;
        links.length = 0;
        links.push(...keep);
        return { count };
      },
    },
    passwordLinkSubmission: {
      create: async (a: { data: Row }) => {
        const row: Row = {
          submittedAt: new Date(),
          status: 'PENDING',
          decidedById: null,
          decidedAt: null,
          passwordCiphertext: null,
          usernameCiphertext: null,
          urlCiphertext: null,
          notesCiphertext: null,
          totpSecretCiphertext: null,
          totpAlgorithm: null,
          totpDigits: null,
          totpPeriod: null,
          ...a.data,
        };
        submissions.push(row);
        return row;
      },
      findFirst: async (a: { where: Row }) => submissions.find((s) => matches(s, a.where)) ?? null,
      findMany: async (a: { where: Row }) =>
        submissions
          .filter((s) => matches(s, a.where))
          .sort((x, y) => (y.submittedAt as Date).getTime() - (x.submittedAt as Date).getTime())
          .map(subWithRels),
      updateMany: async (a: { where: Row; data: Row }) => {
        let count = 0;
        for (const s of submissions) {
          if (matches(s, a.where)) {
            applyData(s, a.data);
            count += 1;
          }
        }
        return { count };
      },
      deleteMany: async (a: { where: Row }) => {
        const keep = submissions.filter((s) => !matches(s, a.where));
        const count = submissions.length - keep.length;
        submissions.length = 0;
        submissions.push(...keep);
        return { count };
      },
    },
    user: {
      findUnique: async () => ({ email: 'op@acme.test', isActive: true }),
    },
  };

  // Transactions run one at a time (a stand-in for the row lock the real
  // conditional updates take) and roll back on a throw, so a failure
  // mid-transaction leaves no half-written state, like the real database.
  let chain: Promise<unknown> = Promise.resolve();
  let txOpen = 0;
  const hooks: { beforeTx?: () => void } = {};
  prisma.$transaction = (fn: (tx: unknown) => Promise<unknown>) => {
    const run = async () => {
      hooks.beforeTx?.();
      const snap = {
        passwords: passwords.map((r) => ({ ...r })),
        links: links.map((r) => ({ ...r })),
        submissions: submissions.map((r) => ({ ...r })),
        versions: versions.map((r) => ({ ...r })),
      };
      txOpen += 1;
      try {
        return await fn(prisma);
      } catch (err) {
        passwords.splice(0, passwords.length, ...snap.passwords);
        links.splice(0, links.length, ...snap.links);
        submissions.splice(0, submissions.length, ...snap.submissions);
        versions.splice(0, versions.length, ...snap.versions);
        throw err;
      } finally {
        txOpen -= 1;
      }
    };
    const result = chain.then(run, run);
    chain = result.catch(() => undefined);
    return result;
  };

  // The outer client: every delegate throws while a transaction is open.
  // `$transaction` itself stays callable. The transaction client is `prisma`.
  const outer: Record<string, unknown> = { $transaction: prisma.$transaction };
  for (const [key, delegate] of Object.entries(prisma)) {
    if (key === '$transaction') continue;
    const guarded: Record<string, unknown> = {};
    for (const [method, fn] of Object.entries(delegate as Record<string, (...a: unknown[]) => unknown>)) {
      guarded[method] = (...args: unknown[]) => {
        if (txOpen > 0) {
          throw new Error(`outer client ${key}.${method} used while a transaction is open`);
        }
        return fn(...args);
      };
    }
    outer[key] = guarded;
  }
  const dbForServices = opts.outerGuard ? outer : prisma;

  const audit = { log: jest.fn().mockResolvedValue(undefined) };
  const crypto = {
    // The AAD is carried in the blob so a test can see what a value was bound to
    // and so decrypting under the wrong AAD fails, like the real thing.
    encrypt: jest.fn((v: string, aad: string) => `ENC(${v})@${aad}`),
    decrypt: jest.fn((blob: string, aad: string) => {
      const m = /^ENC\(([\s\S]*)\)(?:@([\s\S]*))?$/.exec(blob);
      if (!m) return blob;
      if (m[2] !== undefined && m[2] !== aad) throw new Error('aad mismatch');
      return m[1] as string;
    }),
  };
  const queues = { enqueuePwnedCheck: jest.fn().mockResolvedValue('job') };
  const passwordsSvc = new PasswordsService(
    dbForServices as never,
    audit as never,
    crypto as never,
    { values: { HIBP_ENABLED: false } } as never,
    queues as never,
    { isStarred: jest.fn().mockResolvedValue(false) } as never,
  );
  const submissionsSvc = new PasswordSubmissionsService(
    dbForServices as never,
    audit as never,
    crypto as never,
    passwordsSvc,
  );
  const state = {
    switchOn: opts.switchOn ?? true,
    policy: { mode: 'all_users' as 'all_users' | 'selected_users', userIds: [] as string[] },
    memberships: [] as Array<Record<string, unknown>>,
  };
  const settings = {
    passwordShareLinksEnabled: jest.fn(async () => state.switchOn),
    passwordAccessPolicy: jest.fn(async () => state.policy),
  };
  const denied = new Set<string>();
  const mockPermissions = {
    can: jest.fn(async (_u: unknown, action: string) => ({ allowed: !denied.has(action) })),
    loadMemberships: jest.fn(async () => state.memberships),
  };
  // Real services over the guarded outer client. The membership cache is
  // bypassed (every read goes to the database), which is the case under test.
  const passthroughCache = { readThrough: async (_u: unknown, _k: unknown, load: () => unknown) => load() };
  const realSettings = opts.outerGuard ? new SettingsService(outer as never, audit as never) : null;
  const realPermissions = opts.outerGuard
    ? new PermissionService(outer as never, passthroughCache as never)
    : null;
  const settingsForLinks = realSettings ?? settings;
  const permissionsForLinks = realPermissions ?? mockPermissions;
  const email = { send: jest.fn().mockResolvedValue(undefined) };
  const svc = new PasswordLinksService(
    dbForServices as never,
    audit as never,
    { values: { APP_URL: 'https://ws.example.test/' } } as never,
    settingsForLinks as never,
    passwordsSvc,
    permissionsForLinks as never,
    email as never,
    submissionsSvc,
  );
  return {
    svc,
    submissionsSvc,
    passwordsSvc,
    passwords,
    links,
    submissions,
    versions,
    audit,
    crypto,
    state,
    denied,
    permissions: mockPermissions,
    email,
    queues,
    hooks,
    creator,
  };
}

export type Harness = ReturnType<typeof harness>;

/** The token is the URL fragment: `https://host/s#<token>`. */
export const tokenOf = (url: string): string => url.split('#')[1] as string;

export const shareInput = (extra: Record<string, unknown> = {}) =>
  createPasswordLinkSchema.parse({ kind: 'share', ...extra });
export const requestInput = (extra: Record<string, unknown> = {}) =>
  createPasswordLinkSchema.parse({ kind: 'request', fields: ['password'], ...extra });

export async function expectUnavailable(p: Promise<unknown>): Promise<void> {
  const err = await p.then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(NotFoundException);
  expect((err as NotFoundException).getResponse()).toEqual({
    error: 'LinkUnavailable',
    message: 'This link is not available.',
  });
}
