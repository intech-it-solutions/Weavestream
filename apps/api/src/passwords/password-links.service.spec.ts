import { BadRequestException, ForbiddenException, NotFoundException } from '@nestjs/common';
import { authenticator } from 'otplib';
import { createPasswordLinkSchema, submitPasswordLinkSchema } from '@weavestream/shared';
import { PasswordLinksService, linkStatus } from './password-links.service.js';
import { PasswordsService } from './passwords.service.js';
import { FULL_PASSWORD_ACCESS, NO_PASSWORD_ACCESS } from './password-access-policy.js';
import type { AuthedUser } from '../common/current-user.decorator.js';

/**
 * Share links and request links. The service under test runs against a real
 * `PasswordsService` (so the decrypt and write paths are the real ones) over
 * hand-rolled in-memory fakes of Prisma, crypto, audit, settings, RBAC and
 * email. DB-backed specs are opt-in and not used here.
 *
 * Sentinel secrets below are obviously fictional test values.
 */

const META = { ip: '203.0.113.9', userAgent: 'jest' };
const PW_ID = '11111111-1111-4111-8111-111111111111';
const CO_ID = '22222222-2222-4222-8222-222222222222';
const CREATOR_ID = '33333333-3333-4333-8333-333333333333';
const TOTP_SECRET = 'JBSWY3DPEHPK3PXP'; // RFC example secret, not a real credential

const OPERATOR: AuthedUser = {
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

type Row = Record<string, unknown>;

function matches(row: Row, where: Row): boolean {
  return Object.entries(where).every(([key, cond]) => {
    const value = row[key];
    if (cond === undefined) return true;
    if (cond === null) return value === null || value === undefined;
    if (cond instanceof Date) return value instanceof Date && value.getTime() === cond.getTime();
    if (typeof cond === 'object') {
      const c = cond as { gt?: Date | number; lt?: Date | number };
      if (c.gt !== undefined) return (value as Date | number) > c.gt;
      if (c.lt !== undefined) return (value as Date | number) < c.lt;
      return true;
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

function harness(opts: { switchOn?: boolean; password?: Row; creatorActive?: boolean } = {}) {
  const created = new Date('2026-01-01T00:00:00Z');
  const passwords: Row[] = [
    {
      id: PW_ID,
      companyId: CO_ID,
      name: 'Acme VPN',
      username: 'ops@acme.test',
      url: 'https://vpn.acme.test',
      notesCiphertext: 'ENC(door code 0000)',
      passwordCiphertext: 'ENC(sentinel-pass-1)',
      totpSecretCiphertext: `ENC(${TOTP_SECRET})`,
      totpAlgorithm: 'SHA1',
      totpDigits: 6,
      totpPeriod: 30,
      passwordStrength: 3,
      lastRotatedAt: created,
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
  const versions: Row[] = [];
  let seq = 0;
  const creator = { id: CREATOR_ID, name: 'Olive Operator', isActive: opts.creatorActive ?? true };

  const withRels = (l: Row) => ({
    ...l,
    creator,
    password: { name: passwords[0]?.name, archivedAt: passwords[0]?.archivedAt },
  });

  const prisma: Record<string, unknown> = {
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
    },
    user: {
      findUnique: async () => ({ email: 'op@acme.test', isActive: true }),
    },
    $transaction: async (fn: (tx: unknown) => Promise<unknown>) => fn(prisma),
  };

  const audit = { log: jest.fn().mockResolvedValue(undefined) };
  const crypto = {
    encrypt: jest.fn((v: string) => `ENC(${v})`),
    decrypt: jest.fn((blob: string) => (blob.startsWith('ENC(') ? blob.slice(4, -1) : blob)),
  };
  const queues = { enqueuePwnedCheck: jest.fn().mockResolvedValue('job') };
  const passwordsSvc = new PasswordsService(
    prisma as never,
    audit as never,
    crypto as never,
    { values: { HIBP_ENABLED: false } } as never,
    queues as never,
    { isStarred: jest.fn() } as never,
  );
  const state = { switchOn: opts.switchOn ?? true };
  const settings = { passwordShareLinksEnabled: jest.fn(async () => state.switchOn) };
  const denied = new Set<string>();
  const permissions = {
    can: jest.fn(async (_u: unknown, action: string) => ({ allowed: !denied.has(action) })),
  };
  const email = { send: jest.fn().mockResolvedValue(undefined) };
  const svc = new PasswordLinksService(
    prisma as never,
    audit as never,
    { values: { APP_URL: 'https://ws.example.test/' } } as never,
    settings as never,
    passwordsSvc,
    permissions as never,
    email as never,
  );
  return { svc, passwords, links, versions, audit, state, denied, permissions, email, queues };
}

const tokenOf = (url: string): string => url.split('/').pop() as string;
const shareInput = (extra: Record<string, unknown> = {}) =>
  createPasswordLinkSchema.parse({ kind: 'share', ...extra });
const requestInput = (extra: Record<string, unknown> = {}) =>
  createPasswordLinkSchema.parse({ kind: 'request', fields: ['password'], ...extra });

async function expectUnavailable(p: Promise<unknown>): Promise<void> {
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

describe('PasswordLinksService: tokens', () => {
  it('hashes with SHA-256 hex and never stores or audits the token', async () => {
    const h = harness();
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    const token = tokenOf(url);
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/); // 32 random bytes, base64url
    const hash = PasswordLinksService.hashToken(token);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(h.links[0]?.tokenHash).toBe(hash);
    expect(JSON.stringify(h.links)).not.toContain(token);
    expect(JSON.stringify(h.audit.log.mock.calls)).not.toContain(token);
    expect(PasswordLinksService.hashToken(token + 'x')).not.toBe(hash);
  });

  it('answers an unknown or malformed token with the single LinkUnavailable 404', async () => {
    const h = harness();
    await expectUnavailable(h.svc.publicMeta('A'.repeat(43)));
    await expectUnavailable(h.svc.publicMeta('short'));
    await expectUnavailable(h.svc.publicMeta('x'.repeat(500)));
    await expectUnavailable(h.svc.publicReveal('A'.repeat(43), META));
    await expectUnavailable(h.svc.publicSubmit('A'.repeat(43), { password: 'x' }, META));
  });
});

describe('PasswordLinksService: create', () => {
  it('is refused with 403 ShareLinksDisabled when the switch is off', async () => {
    const h = harness({ switchOn: false });
    const err = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ForbiddenException);
    expect((err as ForbiddenException).getResponse()).toMatchObject({ error: 'ShareLinksDisabled' });
    expect(h.links).toHaveLength(0);
  });

  it('refuses an archived password', async () => {
    const h = harness({ password: { archivedAt: new Date() } });
    await expect(h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META)).rejects.toBeInstanceOf(
      BadRequestException,
    );
    expect(h.links).toHaveLength(0);
  });

  it('share needs password.reveal; request needs password.write', async () => {
    const h = harness();
    h.denied.add('password.reveal');
    await expect(h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    // write alone is enough for a request link
    await expect(h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput(), META)).resolves.toBeDefined();
    h.denied.clear();
    h.denied.add('password.write');
    await expect(h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput(), META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    await expect(h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META)).resolves.toBeDefined();
    expect(h.permissions.can).toHaveBeenCalledWith(OPERATOR, 'password.reveal', { companyId: CO_ID });
    expect(h.permissions.can).toHaveBeenCalledWith(OPERATOR, 'password.write', { companyId: CO_ID });
  });

  it('honours restrictedToUserIds and refuses client-portal users', async () => {
    const h = harness({ password: { restrictedToUserIds: ['someone-else'] } });
    await expect(h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    const noAccess = { ...OPERATOR, passwordAccess: NO_PASSWORD_ACCESS };
    const h2 = harness();
    await expect(h2.svc.create(noAccess, CO_ID, PW_ID, shareInput(), META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    const client = { ...OPERATOR, role: 'CLIENT_USER' as const };
    await expect(h2.svc.create(client, CO_ID, PW_ID, shareInput(), META)).rejects.toBeInstanceOf(
      NotFoundException,
    );
    expect(h.links).toHaveLength(0);
    expect(h2.links).toHaveLength(0);
  });

  it('honours requireReasonToView and stores the reason in the audit row', async () => {
    const h = harness({ password: { requireReasonToView: true } });
    await expect(h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META)).rejects.toMatchObject({
      response: { error: 'ReasonRequired' },
    });
    await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput({ reason: 'Customer onboarding' }), META);
    expect(h.audit.log.mock.calls[0]?.[0]).toMatchObject({
      action: 'password.share_link.created',
      after: { reason: 'Customer onboarding' },
    });
  });

  it('applies the documented defaults and URL shapes', async () => {
    const h = harness();
    const before = Date.now();
    const share = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    expect(share.url.startsWith('https://ws.example.test/s/')).toBe(true);
    expect(share.link).toMatchObject({ kind: 'SHARE', maxViews: 1, viewCount: 0, status: 'active', fields: [] });
    const exp = new Date(share.link.expiresAt).getTime() - before;
    expect(exp).toBeGreaterThan(23.9 * 3600_000);
    expect(exp).toBeLessThan(24.1 * 3600_000);

    const req = await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput(), META);
    expect(req.url.startsWith('https://ws.example.test/r/')).toBe(true);
    const exp2 = new Date(req.link.expiresAt).getTime() - before;
    expect(exp2).toBeGreaterThan(71.9 * 3600_000);
    expect(exp2).toBeLessThan(72.1 * 3600_000);
    expect(JSON.stringify(share.link)).not.toContain('tokenHash');
  });

  it('writes a created audit row with ids and limits only', async () => {
    const h = harness();
    await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput({ fields: ['totp', 'notes'], maxViews: 3 }), META);
    expect(h.audit.log).toHaveBeenCalledTimes(1);
    expect(h.audit.log.mock.calls[0]?.[0]).toMatchObject({
      actorId: CREATOR_ID,
      action: 'password.share_link.created',
      entityType: 'Password',
      entityId: PW_ID,
      companyId: CO_ID,
      ip: META.ip,
      after: { kind: 'SHARE', fields: ['totp', 'notes'], maxViews: 3 },
    });
  });
});

describe('PasswordLinksService: shared schemas', () => {
  it('rejects out-of-range limits, unknown kinds and a share link asking for the password field', () => {
    expect(createPasswordLinkSchema.safeParse({ kind: 'share', expiresInHours: 721 }).success).toBe(false);
    expect(createPasswordLinkSchema.safeParse({ kind: 'share', expiresInHours: 0 }).success).toBe(false);
    expect(createPasswordLinkSchema.safeParse({ kind: 'share', maxViews: 11 }).success).toBe(false);
    expect(createPasswordLinkSchema.safeParse({ kind: 'share', fields: ['password'] }).success).toBe(false);
    expect(createPasswordLinkSchema.safeParse({ kind: 'request', fields: [] }).success).toBe(false);
    expect(createPasswordLinkSchema.safeParse({ kind: 'request', fields: ['bogus'] }).success).toBe(false);
    expect(createPasswordLinkSchema.safeParse({ kind: 'other' }).success).toBe(false);
    expect(createPasswordLinkSchema.safeParse({ kind: 'share', message: 'x'.repeat(501) }).success).toBe(false);
    expect(createPasswordLinkSchema.safeParse({ kind: 'share', maxViews: 10, expiresInHours: 720 }).success).toBe(true);
  });

  it('submit schema rejects unknown keys, empty values and a bad TOTP secret', () => {
    expect(submitPasswordLinkSchema.safeParse({ password: 'p', admin: true }).success).toBe(false);
    expect(submitPasswordLinkSchema.safeParse({ password: '' }).success).toBe(false);
    expect(submitPasswordLinkSchema.safeParse({ password: 'x'.repeat(1025) }).success).toBe(false);
    expect(submitPasswordLinkSchema.safeParse({ totp: { secret: 'not base32!' } }).success).toBe(false);
    expect(submitPasswordLinkSchema.safeParse({ url: 'javascript:alert(1)' }).success).toBe(false);
    expect(submitPasswordLinkSchema.safeParse({ totp: { secret: TOTP_SECRET } }).success).toBe(true);
  });
});

describe('PasswordLinksService: public share', () => {
  async function shareLink(h: ReturnType<typeof harness>, extra: Record<string, unknown> = {}) {
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(extra), META);
    h.audit.log.mockClear();
    return tokenOf(url);
  }

  it('GET returns metadata only and never consumes a view', async () => {
    const h = harness();
    const token = await shareLink(h, { fields: ['username'], message: 'Hi there' });
    for (let i = 0; i < 3; i += 1) {
      await expect(h.svc.publicMeta(token)).resolves.toMatchObject({
        kind: 'share',
        title: 'Acme VPN',
        fields: ['username'],
        message: 'Hi there',
        viewsLeft: 1,
      });
    }
    expect(h.links[0]?.viewCount).toBe(0);
    expect(JSON.stringify(await h.svc.publicMeta(token))).not.toContain('sentinel-pass-1');
  });

  it('reveal returns the password plus only the chosen fields', async () => {
    const h = harness();
    const token = await shareLink(h, { fields: ['username'] });
    const out = await h.svc.publicReveal(token, META);
    expect(out).toEqual({ password: 'sentinel-pass-1', username: 'ops@acme.test', viewsLeft: 0 });
    expect(out).not.toHaveProperty('notes');
    expect(out).not.toHaveProperty('url');
    expect(out).not.toHaveProperty('totp');
  });

  it('reveal of TOTP returns the current code and period, never the secret', async () => {
    const h = harness();
    const token = await shareLink(h, { fields: ['totp', 'notes', 'url'] });
    const out = await h.svc.publicReveal(token, META);
    expect(out.totp?.code).toBe(authenticator.generate(TOTP_SECRET));
    expect(out.totp).toMatchObject({ digits: 6, period: 30 });
    expect(out.notes).toBe('door code 0000');
    expect(out.url).toBe('https://vpn.acme.test');
    expect(JSON.stringify(out)).not.toContain(TOTP_SECRET);
  });

  it('consumes atomically: the last view works, a repeat is 404, consumedAt is set', async () => {
    const h = harness();
    const token = await shareLink(h, { maxViews: 2 });
    expect((await h.svc.publicReveal(token, META)).viewsLeft).toBe(1);
    expect(h.links[0]?.consumedAt).toBeNull();
    expect((await h.svc.publicReveal(token, META)).viewsLeft).toBe(0);
    expect(h.links[0]?.consumedAt).toBeInstanceOf(Date);
    await expectUnavailable(h.svc.publicReveal(token, META));
    await expectUnavailable(h.svc.publicMeta(token));
    expect(h.links[0]?.viewCount).toBe(2);
  });

  it('two concurrent reveals of the last view: exactly one wins', async () => {
    const h = harness();
    const token = await shareLink(h);
    const results = await Promise.allSettled([
      h.svc.publicReveal(token, META),
      h.svc.publicReveal(token, META),
    ]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(h.links[0]?.viewCount).toBe(1);
  });

  it('audits each view with a null actor, the ip and the view number, without values', async () => {
    const h = harness();
    const token = await shareLink(h, { maxViews: 2 });
    await h.svc.publicReveal(token, META);
    await h.svc.publicReveal(token, META);
    const rows = h.audit.log.mock.calls.map((c) => c[0] as Record<string, unknown>);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({
      actorId: null,
      action: 'password.share_link.viewed',
      entityId: PW_ID,
      companyId: CO_ID,
      ip: META.ip,
      after: { ip: META.ip, viewNumber: 1 },
    });
    expect(rows[1]).toMatchObject({ after: { viewNumber: 2 } });
    expect(JSON.stringify(rows)).not.toContain('sentinel-pass-1');
  });

  it.each([
    ['expired', (h: ReturnType<typeof harness>) => void (h.links[0]!.expiresAt = new Date(Date.now() - 1000))],
    ['revoked', (h: ReturnType<typeof harness>) => void (h.links[0]!.revokedAt = new Date())],
    ['switch off', (h: ReturnType<typeof harness>) => void (h.state.switchOn = false)],
    ['archived password', (h: ReturnType<typeof harness>) => void (h.passwords[0]!.archivedAt = new Date())],
  ])('a %s link answers every public call with the same 404', async (_name, kill) => {
    const h = harness();
    const token = await shareLink(h);
    kill(h);
    await expectUnavailable(h.svc.publicMeta(token));
    await expectUnavailable(h.svc.publicReveal(token, META));
    expect(h.links[0]?.viewCount).toBe(0);
    expect(h.audit.log).not.toHaveBeenCalled();
  });

  it('a link whose creator was deactivated is unavailable', async () => {
    const h = harness({ creatorActive: false });
    const token = await shareLink(h);
    await expectUnavailable(h.svc.publicReveal(token, META));
  });

  it('a share token cannot be used on the submit endpoint', async () => {
    const h = harness();
    const token = await shareLink(h);
    await expectUnavailable(h.svc.publicSubmit(token, { password: 'x' }, META));
    expect(h.passwords[0]?.passwordCiphertext).toBe('ENC(sentinel-pass-1)');
  });
});

describe('PasswordLinksService: public request', () => {
  async function requestLink(h: ReturnType<typeof harness>, fields: string[], extra: Record<string, unknown> = {}) {
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput({ fields, ...extra }), META);
    h.audit.log.mockClear();
    return tokenOf(url);
  }

  it('GET returns the fields and message but no name and no existing data', async () => {
    const h = harness();
    const token = await requestLink(h, ['password', 'username'], { message: 'Please fill in' });
    const meta = await h.svc.publicMeta(token);
    expect(meta).toMatchObject({ kind: 'request', fields: ['password', 'username'], message: 'Please fill in' });
    const text = JSON.stringify(meta);
    for (const leak of ['Acme VPN', 'ops@acme.test', 'vpn.acme.test', 'sentinel-pass-1', 'title']) {
      expect(text).not.toContain(leak);
    }
  });

  it('reveal is not available on a request link', async () => {
    const h = harness();
    const token = await requestLink(h, ['password']);
    await expectUnavailable(h.svc.publicReveal(token, META));
    expect(h.links[0]?.viewCount).toBe(0);
  });

  it('rejects unrequested and missing fields with 400 and does not consume the link', async () => {
    const h = harness();
    const token = await requestLink(h, ['username']);
    await expect(h.svc.publicSubmit(token, { username: 'new', password: 'sneaky' }, META)).rejects.toMatchObject({
      response: { error: 'FieldsMismatch', unexpected: ['password'] },
    });
    await expect(h.svc.publicSubmit(token, {}, META)).rejects.toMatchObject({
      response: { error: 'FieldsMismatch', missing: ['username'] },
    });
    expect(h.links[0]?.viewCount).toBe(0);
    expect(h.passwords[0]?.passwordCiphertext).toBe('ENC(sentinel-pass-1)');
    expect(h.versions).toHaveLength(0);
  });

  it('writes the values, appends a PasswordVersion and never echoes input', async () => {
    const h = harness();
    const token = await requestLink(h, ['password', 'username', 'totp', 'notes']);
    const input = {
      password: 'sentinel-new-pass',
      username: 'customer@acme.test',
      notes: 'sentinel notes',
      totp: submitPasswordLinkSchema.parse({ totp: { secret: TOTP_SECRET } }).totp!,
    };
    const out = await h.svc.publicSubmit(token, input, META);

    expect(out).toEqual({ ok: true });
    expect(JSON.stringify(out)).not.toContain('sentinel');

    const row = h.passwords[0]!;
    expect(row.passwordCiphertext).toBe('ENC(sentinel-new-pass)');
    expect(row.username).toBe('customer@acme.test');
    expect(row.notesCiphertext).toBe('ENC(sentinel notes)');
    expect(row.updatedBy).toBe(CREATOR_ID);

    expect(h.versions).toHaveLength(1);
    expect(h.versions[0]).toMatchObject({
      version: 1,
      changedBy: CREATOR_ID,
      changeReason: 'Submitted by customer via request link',
      changedFields: expect.arrayContaining(['password', 'username', 'notes', 'totpSecret']),
      passwordCiphertext: 'ENC(sentinel-new-pass)',
    });
    // the audit rows carry no values
    expect(JSON.stringify(h.audit.log.mock.calls)).not.toContain('sentinel');
    expect(h.queues.enqueuePwnedCheck).not.toHaveBeenCalled(); // HIBP off in this harness
  });

  it('is single use: a second submit is 404 and changes nothing', async () => {
    const h = harness();
    const token = await requestLink(h, ['password']);
    await h.svc.publicSubmit(token, { password: 'first-sentinel' }, META);
    await expectUnavailable(h.svc.publicSubmit(token, { password: 'second-sentinel' }, META));
    expect(h.passwords[0]?.passwordCiphertext).toBe('ENC(first-sentinel)');
    expect(h.versions).toHaveLength(1);
    expect(h.links[0]?.consumedAt).toBeInstanceOf(Date);
    await expectUnavailable(h.svc.publicMeta(token));
  });

  it('two concurrent submits: exactly one wins', async () => {
    const h = harness();
    const token = await requestLink(h, ['password']);
    const results = await Promise.allSettled([
      h.svc.publicSubmit(token, { password: 'a-sentinel' }, META),
      h.svc.publicSubmit(token, { password: 'b-sentinel' }, META),
    ]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(h.versions).toHaveLength(1);
  });

  it('audits the submission with a null actor and the normal password.updated row', async () => {
    const h = harness();
    const token = await requestLink(h, ['password']);
    await h.svc.publicSubmit(token, { password: 'audited-sentinel' }, META);
    const rows = h.audit.log.mock.calls.map((c) => c[0] as Record<string, unknown>);
    const actions = rows.map((r) => r.action);
    expect(actions).toEqual(['password.updated', 'password.share_link.submitted']);
    expect(rows[0]).toMatchObject({ actorId: null, entityId: PW_ID, companyId: CO_ID });
    expect(rows[1]).toMatchObject({
      actorId: null,
      ip: META.ip,
      after: { changedFields: ['password'], ip: META.ip },
    });
  });

  it('emails the creator text-only, and stays quiet when SMTP is not configured', async () => {
    const h = harness();
    const token = await requestLink(h, ['password']);
    await h.svc.publicSubmit(token, { password: 'mail-sentinel' }, META);
    expect(h.email.send).toHaveBeenCalledTimes(1);
    const sent = h.email.send.mock.calls[0]?.[0] as { to: string; text: string; html?: string };
    expect(sent.to).toBe('op@acme.test');
    expect(sent.html).toBeUndefined();
    expect(sent.text).not.toContain('mail-sentinel');

    const { EmailNotConfiguredError } = await import('../email/email-settings.service.js');
    const h2 = harness();
    h2.email.send.mockRejectedValueOnce(new EmailNotConfiguredError('off'));
    const t2 = await requestLink(h2, ['password']);
    await expect(h2.svc.publicSubmit(t2, { password: 'x-sentinel' }, META)).resolves.toEqual({ ok: true });
  });

  it.each([
    ['expired', (h: ReturnType<typeof harness>) => void (h.links[0]!.expiresAt = new Date(Date.now() - 1000))],
    ['revoked', (h: ReturnType<typeof harness>) => void (h.links[0]!.revokedAt = new Date())],
    ['switch off', (h: ReturnType<typeof harness>) => void (h.state.switchOn = false)],
    ['archived password', (h: ReturnType<typeof harness>) => void (h.passwords[0]!.archivedAt = new Date())],
  ])('a %s request link is 404 and writes nothing', async (_name, kill) => {
    const h = harness();
    const token = await requestLink(h, ['password']);
    kill(h);
    await expectUnavailable(h.svc.publicMeta(token));
    await expectUnavailable(h.svc.publicSubmit(token, { password: 'dead-sentinel' }, META));
    expect(h.passwords[0]?.passwordCiphertext).toBe('ENC(sentinel-pass-1)');
    expect(h.versions).toHaveLength(0);
  });
});

describe('PasswordLinksService: list and revoke', () => {
  it('lists summaries without tokens and derives status', async () => {
    const h = harness();
    await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    const out = await h.svc.list(OPERATOR, CO_ID, PW_ID);
    expect(out.items).toHaveLength(1);
    expect(out.items[0]).toMatchObject({
      kind: 'SHARE',
      status: 'active',
      createdBy: { id: CREATOR_ID, name: 'Olive Operator' },
    });
    expect(JSON.stringify(out)).not.toMatch(/tokenHash|token_hash/);
    h.state.switchOn = false;
    expect((await h.svc.list(OPERATOR, CO_ID, PW_ID)).items[0]?.status).toBe('disabled');
  });

  it('linkStatus precedence: revoked, used, expired, disabled, active', () => {
    const base = {
      revokedAt: null,
      consumedAt: null,
      expiresAt: new Date(Date.now() + 60_000),
      viewCount: 0,
      maxViews: 1,
    };
    const on = { switchOn: true, passwordArchived: false };
    expect(linkStatus(base, on)).toBe('active');
    expect(linkStatus({ ...base, revokedAt: new Date(), consumedAt: new Date() }, on)).toBe('revoked');
    expect(linkStatus({ ...base, viewCount: 1 }, on)).toBe('used');
    expect(linkStatus({ ...base, expiresAt: new Date(Date.now() - 1) }, on)).toBe('expired');
    expect(linkStatus(base, { switchOn: false, passwordArchived: false })).toBe('disabled');
    expect(linkStatus(base, { switchOn: true, passwordArchived: true })).toBe('disabled');
  });

  it('revoke needs the kind permission, kills the link and audits it', async () => {
    const h = harness();
    const { url, link } = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    h.audit.log.mockClear();

    h.denied.add('password.reveal');
    await expect(h.svc.revoke(OPERATOR, CO_ID, PW_ID, link.id, META)).rejects.toBeInstanceOf(ForbiddenException);
    expect(h.links[0]?.revokedAt).toBeNull();
    h.denied.clear();

    await expect(h.svc.revoke(OPERATOR, CO_ID, PW_ID, link.id, META)).resolves.toEqual({ ok: true });
    expect(h.links[0]?.revokedAt).toBeInstanceOf(Date);
    expect(h.links[0]?.revokedById).toBe(CREATOR_ID);
    expect(h.audit.log.mock.calls[0]?.[0]).toMatchObject({
      actorId: CREATOR_ID,
      action: 'password.share_link.revoked',
      after: { linkId: link.id },
    });
    await expectUnavailable(h.svc.publicMeta(tokenOf(url)));
  });

  it('revoke of a request link needs password.write, and an unknown link is 404', async () => {
    const h = harness();
    const { link } = await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput(), META);
    h.denied.add('password.write');
    await expect(h.svc.revoke(OPERATOR, CO_ID, PW_ID, link.id, META)).rejects.toBeInstanceOf(ForbiddenException);
    h.denied.clear();
    await expect(
      h.svc.revoke(OPERATOR, CO_ID, PW_ID, '99999999-9999-4999-8999-999999999999', META),
    ).rejects.toBeInstanceOf(NotFoundException);
  });

  it('cannot list or revoke through another company id', async () => {
    const h = harness();
    const { link } = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    const OTHER = '55555555-5555-4555-8555-555555555555';
    await expect(h.svc.list(OPERATOR, OTHER, PW_ID)).rejects.toBeInstanceOf(NotFoundException);
    await expect(h.svc.revoke(OPERATOR, OTHER, PW_ID, link.id, META)).rejects.toBeInstanceOf(NotFoundException);
  });
});
