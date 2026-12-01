import { BadRequestException, ForbiddenException, Logger, NotFoundException } from '@nestjs/common';
import { authenticator } from 'otplib';
import { createPasswordLinkSchema, submitPasswordLinkSchema } from '@weavestream/shared';
import { PasswordLinksService, linkStatus } from './password-links.service.js';
import { NO_PASSWORD_ACCESS } from './password-access-policy.js';
import {
  CO_ID,
  CREATOR_ID,
  META,
  OPERATOR,
  PW_ID,
  TOTP_SECRET,
  expectUnavailable,
  harness,
  requestInput,
  shareInput,
  tokenOf,
  type Harness,
} from './password-links.testing.js';

/**
 * Share links and request links: tokens, creation, the anonymous endpoints,
 * and the creator-authority re-check. The review queue has its own spec
 * (`password-submissions.service.spec.ts`). The in-memory fakes live in
 * `password-links.testing.ts`.
 */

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
    await expectUnavailable(h.svc.publicSubmit({ token: 'A'.repeat(43), password: 'x' }, META));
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
    expect(share.url.startsWith('https://ws.example.test/s#')).toBe(true);
    expect(share.link).toMatchObject({ kind: 'SHARE', maxViews: 1, viewCount: 0, status: 'active', fields: [] });
    const exp = new Date(share.link.expiresAt).getTime() - before;
    expect(exp).toBeGreaterThan(23.9 * 3600_000);
    expect(exp).toBeLessThan(24.1 * 3600_000);

    const req = await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput(), META);
    expect(req.url.startsWith('https://ws.example.test/r#')).toBe(true);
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
  async function shareLink(h: Harness, extra: Record<string, unknown> = {}) {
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
    ['expired', (h: Harness) => void (h.links[0]!.expiresAt = new Date(Date.now() - 1000))],
    ['revoked', (h: Harness) => void (h.links[0]!.revokedAt = new Date())],
    ['switch off', (h: Harness) => void (h.state.switchOn = false)],
    ['archived password', (h: Harness) => void (h.passwords[0]!.archivedAt = new Date())],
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
    await expectUnavailable(h.svc.publicSubmit({ token, password: 'x' }, META));
    expect(h.passwords[0]?.passwordCiphertext).toBe('ENC(sentinel-pass-1)');
  });
});

describe('PasswordLinksService: public request (review queue)', () => {
  async function requestLink(h: Harness, fields: string[], extra: Record<string, unknown> = {}) {
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput({ fields, ...extra }), META);
    h.audit.log.mockClear();
    return tokenOf(url);
  }

  it('lookup returns the fields and message but no name and no existing data', async () => {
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
    await expect(
      h.svc.publicSubmit({ token, username: 'new', password: 'sneaky' }, META),
    ).rejects.toMatchObject({
      response: { error: 'FieldsMismatch', unexpected: ['password'] },
    });
    await expect(h.svc.publicSubmit({ token }, META)).rejects.toMatchObject({
      response: { error: 'FieldsMismatch', missing: ['username'] },
    });
    expect(h.links[0]?.viewCount).toBe(0);
    expect(h.submissions).toHaveLength(0);
    expect(h.passwords[0]?.passwordCiphertext).toBe('ENC(sentinel-pass-1)');
  });

  it('creates a PENDING submission and never touches the password', async () => {
    const h = harness();
    const token = await requestLink(h, ['password', 'username', 'totp', 'notes', 'url']);
    const before = JSON.stringify(h.passwords[0]);
    const totp = submitPasswordLinkSchema.parse({ totp: { secret: TOTP_SECRET } }).totp!;
    const out = await h.svc.publicSubmit(
      {
        token,
        password: 'sentinel-new-pass',
        username: 'customer@acme.test',
        notes: 'sentinel notes',
        url: 'https://new.acme.test',
        totp,
      },
      META,
    );

    expect(out).toEqual({ ok: true });
    expect(JSON.stringify(out)).not.toContain('sentinel');

    // The password row, its history and its audit trail are untouched.
    expect(JSON.stringify(h.passwords[0])).toBe(before);
    expect(h.versions).toHaveLength(0);
    expect(h.queues.enqueuePwnedCheck).not.toHaveBeenCalled();

    expect(h.submissions).toHaveLength(1);
    const sub = h.submissions[0]!;
    expect(sub).toMatchObject({
      companyId: CO_ID,
      passwordId: PW_ID,
      linkId: h.links[0]?.id,
      status: 'PENDING',
      submitterIp: META.ip,
      totpAlgorithm: 'SHA1',
      totpDigits: 6,
      totpPeriod: 30,
    });
    expect([...(sub.fields as string[])].sort()).toEqual(['notes', 'password', 'totp', 'url', 'username']);

    // Every value is ciphertext bound to (company, submission, field).
    const aad = (f: string) => `password-submission:${CO_ID}:${sub.id as string}:${f}`;
    expect(sub.passwordCiphertext).toBe(`ENC(sentinel-new-pass)@${aad('password')}`);
    expect(sub.usernameCiphertext).toBe(`ENC(customer@acme.test)@${aad('username')}`);
    expect(sub.urlCiphertext).toBe(`ENC(https://new.acme.test)@${aad('url')}`);
    expect(sub.notesCiphertext).toBe(`ENC(sentinel notes)@${aad('notes')}`);
    expect(sub.totpSecretCiphertext).toBe(`ENC(${TOTP_SECRET})@${aad('totp')}`);
    // A different AAD (another submission, tenant or field) cannot decrypt it.
    expect(() =>
      h.crypto.decrypt(sub.passwordCiphertext as string, `password-submission:${CO_ID}:other:password`),
    ).toThrow();
  });

  it('is single use: a second submit is 404 and adds nothing', async () => {
    const h = harness();
    const token = await requestLink(h, ['password']);
    await h.svc.publicSubmit({ token, password: 'first-sentinel' }, META);
    await expectUnavailable(h.svc.publicSubmit({ token, password: 'second-sentinel' }, META));
    expect(h.submissions).toHaveLength(1);
    expect(h.links[0]?.consumedAt).toBeInstanceOf(Date);
    await expectUnavailable(h.svc.publicMeta(token));
  });

  it('two concurrent submits: exactly one wins', async () => {
    const h = harness();
    const token = await requestLink(h, ['password']);
    const results = await Promise.allSettled([
      h.svc.publicSubmit({ token, password: 'a-sentinel' }, META),
      h.svc.publicSubmit({ token, password: 'b-sentinel' }, META),
    ]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(h.submissions).toHaveLength(1);
  });

  it('re-checks availability inside the submit transaction (L2): a link revoked at that moment lands nothing', async () => {
    const h = harness();
    const token = await requestLink(h, ['password']);
    h.hooks.beforeTx = () => {
      h.links[0]!.revokedAt = new Date();
    };
    await expectUnavailable(h.svc.publicSubmit({ token, password: 'race-sentinel' }, META));
    expect(h.submissions).toHaveLength(0);
    expect(h.links[0]?.consumedAt).toBeNull();
    expect(h.audit.log).not.toHaveBeenCalled();
  });

  it('a failed insert rolls the consume back, so the customer can retry', async () => {
    const h = harness();
    const token = await requestLink(h, ['password']);
    h.crypto.encrypt.mockImplementationOnce(() => {
      throw new Error('kms down');
    });
    await expect(h.svc.publicSubmit({ token, password: 'retry-sentinel' }, META)).rejects.toThrow('kms down');
    expect(h.links[0]?.viewCount).toBe(0);
    expect(h.links[0]?.consumedAt).toBeNull();
    await expect(h.svc.publicSubmit({ token, password: 'retry-sentinel' }, META)).resolves.toEqual({ ok: true });
    expect(h.submissions).toHaveLength(1);
  });

  it('audits the submission with a null actor, field names and the ip: no values, no password.updated', async () => {
    const h = harness();
    const token = await requestLink(h, ['password', 'notes']);
    await h.svc.publicSubmit({ token, password: 'audited-sentinel', notes: 'note-sentinel' }, META);
    const rows = h.audit.log.mock.calls.map((c) => c[0] as Record<string, unknown>);
    expect(rows.map((r) => r.action)).toEqual(['password.share_link.submitted']);
    expect(rows[0]).toMatchObject({
      actorId: null,
      entityId: PW_ID,
      companyId: CO_ID,
      ip: META.ip,
      after: { linkId: h.links[0]?.id, submissionId: h.submissions[0]?.id, ip: META.ip },
    });
    expect((rows[0]!.after as { fields: string[] }).fields.sort()).toEqual(['notes', 'password']);
    expect(JSON.stringify(rows)).not.toContain('sentinel');
  });

  it('emails the creator text-only, and stays quiet when SMTP is not configured', async () => {
    const h = harness();
    const token = await requestLink(h, ['password']);
    await h.svc.publicSubmit({ token, password: 'mail-sentinel' }, META);
    expect(h.email.send).toHaveBeenCalledTimes(1);
    const sent = h.email.send.mock.calls[0]?.[0] as { to: string; text: string; html?: string };
    expect(sent.to).toBe('op@acme.test');
    expect(sent.html).toBeUndefined();
    expect(sent.text).toContain('Acme VPN');
    expect(sent.text).not.toContain('mail-sentinel');

    const { EmailNotConfiguredError } = await import('../email/email-settings.service.js');
    const h2 = harness();
    h2.email.send.mockRejectedValueOnce(new EmailNotConfiguredError('off'));
    const t2 = await requestLink(h2, ['password']);
    await expect(h2.svc.publicSubmit({ token: t2, password: 'x-sentinel' }, META)).resolves.toEqual({ ok: true });
  });

  it.each([
    ['expired', (h: Harness) => void (h.links[0]!.expiresAt = new Date(Date.now() - 1000))],
    ['revoked', (h: Harness) => void (h.links[0]!.revokedAt = new Date())],
    ['switch off', (h: Harness) => void (h.state.switchOn = false)],
    ['archived password', (h: Harness) => void (h.passwords[0]!.archivedAt = new Date())],
  ])('a %s request link is 404 and records nothing', async (_name, kill) => {
    const h = harness();
    const token = await requestLink(h, ['password']);
    kill(h);
    await expectUnavailable(h.svc.publicMeta(token));
    await expectUnavailable(h.svc.publicSubmit({ token, password: 'dead-sentinel' }, META));
    expect(h.submissions).toHaveLength(0);
  });
});

describe('PasswordLinksService: creator authority is re-checked on every use (M1)', () => {
  type Setup = (h: Harness) => void;
  const kills: Array<[string, 'share' | 'request' | 'both', Setup]> = [
    ['the creator was deactivated', 'both', (h) => void (h.creator.isActive = false)],
    ['the creator lost password.reveal', 'share', (h) => void h.denied.add('password.reveal')],
    ['the creator lost password.write', 'request', (h) => void h.denied.add('password.write')],
    [
      'the creator is no longer on the password allow-list',
      'both',
      (h) => void (h.passwords[0]!.restrictedToUserIds = ['someone-else']),
    ],
    ['the creator became a client-portal user', 'both', (h) => void (h.creator.role = 'CLIENT_USER')],
    [
      'the password now requires a reason to view',
      'share',
      (h) => void (h.passwords[0]!.requireReasonToView = true),
    ],
  ];

  it.each(kills.filter(([, k]) => k !== 'request'))(
    'share link: dead when %s',
    async (_name, _kind, kill) => {
      const h = harness();
      const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput({ fields: ['username'] }), META);
      const token = tokenOf(url);
      await expect(h.svc.publicMeta(token)).resolves.toMatchObject({ kind: 'share' });
      kill(h);
      h.audit.log.mockClear();
      await expectUnavailable(h.svc.publicMeta(token));
      await expectUnavailable(h.svc.publicReveal(token, META));
      expect(h.links[0]?.viewCount).toBe(0);
      expect(h.audit.log).not.toHaveBeenCalled();
    },
  );

  it.each(kills.filter(([, k]) => k !== 'share'))(
    'request link: dead when %s',
    async (_name, kind, kill) => {
      const h = harness();
      const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput(), META);
      const token = tokenOf(url);
      kill(h);
      await expectUnavailable(h.svc.publicMeta(token));
      await expectUnavailable(h.svc.publicSubmit({ token, password: 'x-sentinel' }, META));
      expect(kind).toBeDefined();
      expect(h.submissions).toHaveLength(0);
      expect(h.links[0]?.viewCount).toBe(0);
    },
  );

  it('a request link survives the password becoming requireReasonToView (it only submits for review)', async () => {
    const h = harness();
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput(), META);
    h.passwords[0]!.requireReasonToView = true;
    await expect(h.svc.publicSubmit({ token: tokenOf(url), password: 'ok-sentinel' }, META)).resolves.toEqual({
      ok: true,
    });
  });

  it('records on the link that a reason was given at creation', async () => {
    const h = harness({ password: { requireReasonToView: true } });
    await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput({ reason: 'Customer onboarding' }), META);
    expect(h.links[0]?.reasonGiven).toBe(true);
    const plain = harness();
    await plain.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    expect(plain.links[0]?.reasonGiven).toBe(false);
  });

  it('a share link made WITH a reason on a requireReasonToView password is alive and reveals', async () => {
    const h = harness({ password: { requireReasonToView: true } });
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput({ reason: 'Customer onboarding' }), META);
    const token = tokenOf(url);
    await expect(h.svc.publicMeta(token)).resolves.toMatchObject({ kind: 'share' });
    await expect(h.svc.publicReveal(token, META)).resolves.toMatchObject({ password: 'sentinel-pass-1' });
  });

  it('a share link made WITH a reason is still dead if the creator lost authority', async () => {
    const h = harness({ password: { requireReasonToView: true } });
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput({ reason: 'Customer onboarding' }), META);
    h.denied.add('password.reveal');
    await expectUnavailable(h.svc.publicMeta(tokenOf(url)));
  });

  it('a share link made WITHOUT a reason dies when the password later requires one', async () => {
    const h = harness();
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    h.passwords[0]!.requireReasonToView = true;
    await expectUnavailable(h.svc.publicMeta(tokenOf(url)));
    await expectUnavailable(h.svc.publicReveal(tokenOf(url), META));
    expect(h.links[0]?.viewCount).toBe(0);
  });

  it('checks the kind-specific permission for the creator', async () => {
    const h = harness();
    const share = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    const request = await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput(), META);
    h.permissions.can.mockClear();
    await h.svc.publicMeta(tokenOf(share.url));
    expect(h.permissions.can).toHaveBeenCalledWith(
      expect.objectContaining({ id: CREATOR_ID }),
      'password.reveal',
      { companyId: CO_ID },
      { db: expect.anything() },
    );
    h.permissions.can.mockClear();
    await h.svc.publicMeta(tokenOf(request.url));
    expect(h.permissions.can).toHaveBeenCalledWith(
      expect.objectContaining({ id: CREATOR_ID }),
      'password.write',
      { companyId: CO_ID },
      { db: expect.anything() },
    );
  });

  it('honours the workspace password policy and a contractor membership that has expired', async () => {
    const h = harness();
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    const token = tokenOf(url);

    // Only selected users may open entries without their own list, and the creator is not one.
    h.state.policy = { mode: 'selected_users', userIds: [] };
    await expectUnavailable(h.svc.publicMeta(token));

    // An active `allow` membership override restores access...
    h.state.memberships = [
      { companyId: CO_ID, revokedAt: null, expiresAt: new Date(Date.now() + 3600_000), passwordAccess: 'allow' },
    ];
    await expect(h.svc.publicMeta(token)).resolves.toMatchObject({ kind: 'share' });

    // ...until the membership expires (a contractor's access ends with it) or is revoked.
    h.state.memberships = [
      { companyId: CO_ID, revokedAt: null, expiresAt: new Date(Date.now() - 1000), passwordAccess: 'allow' },
    ];
    await expectUnavailable(h.svc.publicMeta(token));
    h.state.memberships = [
      { companyId: CO_ID, revokedAt: new Date(), expiresAt: null, passwordAccess: 'allow' },
    ];
    await expectUnavailable(h.svc.publicReveal(token, META));
  });
});

describe('PasswordLinksService: reveal is atomic (L1)', () => {
  it('a decrypt failure rolls the view back: no view is spent, nothing is audited', async () => {
    const h = harness();
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput({ maxViews: 2 }), META);
    const token = tokenOf(url);
    h.audit.log.mockClear();
    h.crypto.decrypt.mockImplementationOnce(() => {
      throw new Error('key unavailable');
    });
    await expect(h.svc.publicReveal(token, META)).rejects.toThrow('key unavailable');
    expect(h.links[0]?.viewCount).toBe(0);
    expect(h.links[0]?.consumedAt).toBeNull();
    expect(h.audit.log).not.toHaveBeenCalled();
    // and the link still works afterwards
    expect((await h.svc.publicReveal(token, META)).viewsLeft).toBe(1);
  });

  it('a link killed as the reveal starts spends no view', async () => {
    const h = harness();
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    h.hooks.beforeTx = () => {
      h.passwords[0]!.archivedAt = new Date();
    };
    await expectUnavailable(h.svc.publicReveal(tokenOf(url), META));
    expect(h.links[0]?.viewCount).toBe(0);
  });
});

describe('PasswordLinksService: the token never reaches an audit row, a log call or a response', () => {
  it('through create, lookup, reveal, a failed email and a rejected submit', async () => {
    const h = harness();
    const logs = (['log', 'warn', 'error', 'debug', 'verbose'] as const).map((m) =>
      jest.spyOn(Logger.prototype, m).mockImplementation(() => undefined),
    );
    try {
      const share = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput({ fields: ['username'] }), META);
      const request = await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput(), META);
      const shareToken = tokenOf(share.url);
      const requestToken = tokenOf(request.url);

      const outputs: unknown[] = [];
      outputs.push(await h.svc.publicMeta(shareToken));
      outputs.push(await h.svc.publicReveal(shareToken, META));
      outputs.push(await h.svc.publicMeta(requestToken));
      outputs.push(await h.svc.list(OPERATOR, CO_ID, PW_ID));
      await h.svc.publicSubmit({ token: requestToken, password: 'p-sentinel' }, META).catch((e: unknown) => e);
      const err = await h.svc.publicSubmit({ token: requestToken, password: 'p-sentinel' }, META).catch((e: unknown) => e);
      outputs.push((err as NotFoundException).getResponse());
      h.email.send.mockRejectedValueOnce(new Error(`smtp refused ${requestToken}`));
      const t3 = tokenOf((await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput(), META)).url);
      await h.svc.publicSubmit({ token: t3, password: 'p2-sentinel' }, META);

      const everything = JSON.stringify([
        h.audit.log.mock.calls,
        logs.map((l) => l.mock.calls),
        outputs,
        h.links.map((l) => ({ ...l })),
        h.submissions,
      ]);
      for (const t of [shareToken, requestToken, t3]) expect(everything).not.toContain(t);
    } finally {
      logs.forEach((l) => l.mockRestore());
    }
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

describe('PasswordLinksService: staff list is filtered per kind (L5)', () => {
  async function both(h: Harness) {
    await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput(), META);
  }
  const kindsOf = async (h: Harness) =>
    (await h.svc.list(OPERATOR, CO_ID, PW_ID)).items.map((i) => i.kind).sort();

  it('shows both kinds to someone who can reveal and write', async () => {
    const h = harness();
    await both(h);
    expect(await kindsOf(h)).toEqual(['REQUEST', 'SHARE']);
  });

  it('hides share links from someone without password.reveal', async () => {
    const h = harness();
    await both(h);
    h.denied.add('password.reveal');
    expect(await kindsOf(h)).toEqual(['REQUEST']);
  });

  it('hides request links from someone without password.write', async () => {
    const h = harness();
    await both(h);
    h.denied.add('password.write');
    expect(await kindsOf(h)).toEqual(['SHARE']);
  });

  it('shows nothing to someone with neither', async () => {
    const h = harness();
    await both(h);
    h.denied.add('password.reveal');
    h.denied.add('password.write');
    await expect(h.svc.list(OPERATOR, CO_ID, PW_ID)).resolves.toEqual({ items: [] });
  });
});

describe('PasswordLinksService: housekeeping', () => {
  it('creating a link prunes this company\'s links expired for over 30 days and stale unreviewed submissions', async () => {
    const h = harness();
    const old = new Date(Date.now() - 31 * 24 * 3600_000);
    h.links.push({ id: 'old-link', companyId: CO_ID, passwordId: PW_ID, kind: 'SHARE', expiresAt: old });
    h.links.push({
      id: 'recent-link',
      companyId: CO_ID,
      passwordId: PW_ID,
      kind: 'SHARE',
      expiresAt: new Date(Date.now() - 24 * 3600_000),
    });
    h.submissions.push({ id: 'old-sub', companyId: CO_ID, passwordId: PW_ID, status: 'PENDING', submittedAt: old });
    h.submissions.push({ id: 'new-sub', companyId: CO_ID, passwordId: PW_ID, status: 'PENDING', submittedAt: new Date() });
    await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    await new Promise((r) => setImmediate(r));
    expect(h.links.map((l) => l.id)).not.toContain('old-link');
    expect(h.links.map((l) => l.id)).toContain('recent-link');
    expect(h.submissions.map((s) => s.id)).toEqual(['new-sub']);
  });

  it('the sweep nulls ciphertext and submitter IP on any non-PENDING row, and leaves PENDING ones', async () => {
    const h = harness();
    const base = { companyId: CO_ID, passwordId: PW_ID, submittedAt: new Date() };
    h.submissions.push(
      { ...base, id: 'leaky-rejected', status: 'REJECTED', passwordCiphertext: 'ENC(x)', submitterIp: '198.51.100.1' },
      { ...base, id: 'leaky-accepted', status: 'ACCEPTED', notesCiphertext: 'ENC(x)', submitterIp: '198.51.100.2' },
      { ...base, id: 'leaky-superseded', status: 'SUPERSEDED', totpSecretCiphertext: 'ENC(x)', submitterIp: null },
      { ...base, id: 'pending', status: 'PENDING', passwordCiphertext: 'ENC(keep)', submitterIp: '198.51.100.3' },
    );
    await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    await new Promise((r) => setImmediate(r));
    const byId = (id: string) => h.submissions.find((s) => s.id === id)!;
    for (const id of ['leaky-rejected', 'leaky-accepted', 'leaky-superseded']) {
      expect(byId(id)).toMatchObject({
        passwordCiphertext: null,
        notesCiphertext: null,
        totpSecretCiphertext: null,
        submitterIp: null,
      });
    }
    expect(byId('pending')).toMatchObject({ passwordCiphertext: 'ENC(keep)', submitterIp: '198.51.100.3' });
  });
});

describe('PasswordLinksService: no outer-client read inside a transaction', () => {
  // The outer client throws while a transaction is open (harness `outerGuard`).
  // A submit or reveal must finish on its transaction client alone. Otherwise
  // every call holds one pooled connection and waits for a second, and with a
  // full pool the calls queue until the transaction timeout.

  /** Make the 5 s settings cache miss on the next read, so the read really happens. */
  function expireSettingsCache(): () => void {
    const spy = jest.spyOn(Date, 'now').mockReturnValue(Date.now() + 60_000);
    return () => spy.mockRestore();
  }

  it('submit succeeds with the outer client forbidden inside its transaction', async () => {
    const h = harness({ outerGuard: true });
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput(), META);
    const token = tokenOf(url);
    const restore = expireSettingsCache();
    try {
      await expect(
        h.svc.publicSubmit({ token, password: 'sentinel-submit' }, META),
      ).resolves.toEqual({ ok: true });
    } finally {
      restore();
    }
    expect(h.submissions).toHaveLength(1);
    expect(h.links[0]?.viewCount).toBe(1);
  });

  it('reveal succeeds with the outer client forbidden inside its transaction', async () => {
    const h = harness({ outerGuard: true });
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, shareInput(), META);
    const token = tokenOf(url);
    const restore = expireSettingsCache();
    try {
      await expect(h.svc.publicReveal(token, META)).resolves.toMatchObject({
        password: 'sentinel-pass-1',
        viewsLeft: 0,
      });
    } finally {
      restore();
    }
    expect(h.links[0]?.viewCount).toBe(1);
  });

  it('a deactivated creator is still refused under the guard (the re-check reads on the transaction)', async () => {
    const h = harness({ outerGuard: true });
    const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput(), META);
    const token = tokenOf(url);
    h.creator.isActive = false;
    const restore = expireSettingsCache();
    try {
      await expectUnavailable(h.svc.publicSubmit({ token, password: 'sentinel-submit' }, META));
    } finally {
      restore();
    }
    expect(h.submissions).toHaveLength(0);
  });
});
