import { BadRequestException, ConflictException, ForbiddenException, NotFoundException } from '@nestjs/common';
import { submitPasswordLinkSchema } from '@weavestream/shared';
import { NO_PASSWORD_ACCESS } from './password-access-policy.js';
import {
  CO_ID,
  CREATOR_ID,
  META,
  OPERATOR,
  PW_ID,
  REVIEWER,
  REVIEWER_ID,
  TOTP_SECRET,
  harness,
  requestInput,
  tokenOf,
  type Harness,
} from './password-links.testing.js';

/**
 * The review queue: a customer's submission waits as PENDING, and only a
 * signed-in staff member can reveal, accept or reject it. Accepting goes
 * through the normal `PasswordsService.update` as the accepting user.
 */

// A different RFC-style example secret from the one stored on the password.
const NEW_TOTP_SECRET = 'GEZDGNBVGY3TQOJQ';
const OTHER_PW = '99999999-9999-4999-8999-999999999999';

async function submit(
  h: Harness,
  input: Record<string, unknown>,
  fields: string[] = Object.keys(input),
): Promise<string> {
  const { url } = await h.svc.create(OPERATOR, CO_ID, PW_ID, requestInput({ fields }), META);
  const token = tokenOf(url);
  await h.svc.publicSubmit({ token, ...submitPasswordLinkSchema.parse(input) }, META);
  h.audit.log.mockClear();
  return h.submissions[h.submissions.length - 1]!.id as string;
}

describe('PasswordSubmissionsService: list', () => {
  it('names the fields and never carries a value or ciphertext', async () => {
    const h = harness();
    const id = await submit(h, { password: 'list-sentinel', username: 'cust@acme.test' });
    const out = await h.submissionsSvc.list(OPERATOR, CO_ID, PW_ID);
    expect(out.items).toHaveLength(1);
    expect(out.items[0]).toMatchObject({
      id,
      status: 'PENDING',
      submitterIp: META.ip,
      decidedAt: null,
      decidedBy: null,
      passwordChangedSinceSubmission: false,
    });
    expect([...(out.items[0]!.fields as string[])].sort()).toEqual(['password', 'username']);
    const text = JSON.stringify(out);
    expect(text).not.toContain('list-sentinel');
    expect(text).not.toContain('cust@acme.test');
    expect(text).not.toMatch(/Ciphertext|ENC\(/);
  });

  it('flags a password that was edited after the submission', async () => {
    const h = harness();
    await submit(h, { password: 'conflict-sentinel' });
    h.passwords[0]!.updatedAt = new Date(Date.now() + 60_000);
    const out = await h.submissionsSvc.list(OPERATOR, CO_ID, PW_ID);
    expect(out.items[0]?.passwordChangedSinceSubmission).toBe(true);
  });

  it('applies the password allow-list and refuses client-portal users and other companies', async () => {
    const h = harness();
    await submit(h, { password: 'acl-sentinel' });
    const noAccess = { ...OPERATOR, passwordAccess: NO_PASSWORD_ACCESS };
    await expect(h.submissionsSvc.list(noAccess, CO_ID, PW_ID)).rejects.toBeInstanceOf(ForbiddenException);
    await expect(
      h.submissionsSvc.list({ ...OPERATOR, role: 'CLIENT_USER' as const }, CO_ID, PW_ID),
    ).rejects.toBeInstanceOf(NotFoundException);
    await expect(
      h.submissionsSvc.list(OPERATOR, '55555555-5555-4555-8555-555555555555', PW_ID),
    ).rejects.toBeInstanceOf(NotFoundException);
  });
});

describe('PasswordSubmissionsService: reveal', () => {
  it('returns what was submitted and audits the reveal by id and field names only', async () => {
    const h = harness();
    const id = await submit(h, {
      password: 'reveal-sentinel',
      username: 'cust@acme.test',
      url: 'https://cust.acme.test',
      notes: 'note-sentinel',
      totp: { secret: TOTP_SECRET },
    });
    const out = await h.submissionsSvc.reveal(REVIEWER, CO_ID, PW_ID, id, META);
    expect(out).toEqual({
      password: 'reveal-sentinel',
      username: 'cust@acme.test',
      url: 'https://cust.acme.test',
      notes: 'note-sentinel',
      totp: { secret: TOTP_SECRET, algorithm: 'SHA1', digits: 6, period: 30 },
    });
    expect(h.audit.log).toHaveBeenCalledTimes(1);
    const row = h.audit.log.mock.calls[0]![0] as Record<string, unknown>;
    expect(row).toMatchObject({
      actorId: REVIEWER_ID,
      action: 'password.submission.revealed',
      entityId: PW_ID,
      companyId: CO_ID,
      ip: META.ip,
      after: { submissionId: id },
    });
    expect(JSON.stringify(row)).not.toContain('sentinel');
    expect(JSON.stringify(row)).not.toContain(TOTP_SECRET);
  });

  it('only returns the submitted keys', async () => {
    const h = harness();
    const id = await submit(h, { username: 'only@acme.test' });
    const out = await h.submissionsSvc.reveal(REVIEWER, CO_ID, PW_ID, id, META);
    expect(out).toEqual({ username: 'only@acme.test' });
  });

  it('applies the allow-list: no reveal for someone who cannot read the password', async () => {
    const h = harness();
    const id = await submit(h, { password: 'acl-sentinel' });
    h.passwords[0]!.restrictedToUserIds = ['someone-else'];
    await expect(h.submissionsSvc.reveal(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(h.audit.log).not.toHaveBeenCalled();
  });

  it('is 404 for an unknown id or another password, and 409 once decided (values are gone)', async () => {
    const h = harness();
    const id = await submit(h, { password: 'gone-sentinel' });
    await expect(
      h.submissionsSvc.reveal(REVIEWER, CO_ID, PW_ID, '77777777-7777-4777-8777-777777777777', META),
    ).rejects.toBeInstanceOf(NotFoundException);
    await expect(h.submissionsSvc.reveal(REVIEWER, CO_ID, OTHER_PW, id, META)).rejects.toBeInstanceOf(
      NotFoundException,
    );
    await h.submissionsSvc.reject(REVIEWER, CO_ID, PW_ID, id, META);
    await expect(h.submissionsSvc.reveal(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toBeInstanceOf(
      ConflictException,
    );
  });
});

describe('PasswordSubmissionsService: accept', () => {
  it('applies the values through the normal update path as the ACCEPTING user', async () => {
    const h = harness();
    const id = await submit(h, {
      password: 'accepted-sentinel',
      username: 'cust@acme.test',
      notes: 'accepted notes',
      totp: { secret: NEW_TOTP_SECRET, digits: 8, period: 60 },
    });
    const out = await h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META);
    expect(out).toEqual({ ok: true, passwordChangedSinceSubmission: false });

    const row = h.passwords[0]!;
    expect((row.passwordCiphertext as string).startsWith('ENC(accepted-sentinel)')).toBe(true);
    expect(row.username).toBe('cust@acme.test');
    expect((row.notesCiphertext as string).startsWith('ENC(accepted notes)')).toBe(true);
    expect(row.totpDigits).toBe(8);
    expect(row.totpPeriod).toBe(60);
    // attributed to the staff member who accepted, never the link creator
    expect(row.updatedBy).toBe(REVIEWER_ID);
    expect(row.updatedBy).not.toBe(CREATOR_ID);

    expect(h.versions).toHaveLength(1);
    expect(h.versions[0]).toMatchObject({
      changedBy: REVIEWER_ID,
      changeReason: 'Accepted customer submission via request link',
      changedFields: expect.arrayContaining(['password', 'username', 'notes', 'totpSecret']),
    });

    const actions = h.audit.log.mock.calls.map((c) => (c[0] as { action: string; actorId: string }));
    expect(actions.map((a) => a.action)).toEqual(['password.updated', 'password.submission.accepted']);
    expect(actions.every((a) => a.actorId === REVIEWER_ID)).toBe(true);
    expect(JSON.stringify(h.audit.log.mock.calls)).not.toContain('sentinel');
  });

  it('marks the submission ACCEPTED and wipes every ciphertext', async () => {
    const h = harness();
    const id = await submit(h, { password: 'wipe-sentinel', notes: 'n', totp: { secret: TOTP_SECRET } });
    await h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META);
    const sub = h.submissions.find((s) => s.id === id)!;
    expect(sub).toMatchObject({ status: 'ACCEPTED', decidedById: REVIEWER_ID });
    expect(sub.decidedAt).toBeInstanceOf(Date);
    for (const col of [
      'passwordCiphertext',
      'usernameCiphertext',
      'urlCiphertext',
      'notesCiphertext',
      'totpSecretCiphertext',
    ]) {
      expect(sub[col]).toBeNull();
    }
    const listed = await h.submissionsSvc.list(REVIEWER, CO_ID, PW_ID);
    expect(listed.items[0]).toMatchObject({ status: 'ACCEPTED', decidedBy: { id: REVIEWER_ID, name: 'Rae Reviewer' } });
  });

  it('still allows accepting when the password changed since, and says so', async () => {
    const h = harness();
    const id = await submit(h, { username: 'late@acme.test' });
    h.passwords[0]!.updatedAt = new Date(Date.now() + 60_000);
    const out = await h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META);
    expect(out).toEqual({ ok: true, passwordChangedSinceSubmission: true });
    expect(h.passwords[0]?.username).toBe('late@acme.test');
    const audited = h.audit.log.mock.calls.find((c) => (c[0] as { action: string }).action === 'password.submission.accepted');
    expect((audited![0] as { after: Record<string, unknown> }).after).toMatchObject({
      passwordChangedSinceSubmission: true,
    });
  });

  it('marks OLDER pending submissions SUPERSEDED (and wipes them), but not newer ones', async () => {
    const h = harness();
    const older = await submit(h, { password: 'older-sentinel' });
    const middle = await submit(h, { password: 'middle-sentinel' });
    const newer = await submit(h, { password: 'newer-sentinel' });
    const at = (id: string, ms: number) => {
      h.submissions.find((s) => s.id === id)!.submittedAt = new Date(Date.now() - ms);
    };
    at(older, 3000);
    at(middle, 2000);
    at(newer, 1000);

    await h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, middle, META);

    const byId = (id: string) => h.submissions.find((s) => s.id === id)!;
    expect(byId(middle).status).toBe('ACCEPTED');
    expect(byId(older)).toMatchObject({ status: 'SUPERSEDED', decidedById: REVIEWER_ID, passwordCiphertext: null });
    expect(byId(newer)).toMatchObject({ status: 'PENDING' });
    expect(byId(newer).passwordCiphertext).not.toBeNull();
    const audited = h.audit.log.mock.calls.find((c) => (c[0] as { action: string }).action === 'password.submission.accepted');
    expect((audited![0] as { after: { supersededSubmissionIds: string[] } }).after.supersededSubmissionIds).toEqual([older]);
  });

  it('is decided once: a second accept, or a reject after it, is 409', async () => {
    const h = harness();
    const id = await submit(h, { password: 'once-sentinel' });
    await h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META);
    await expect(h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toBeInstanceOf(ConflictException);
    await expect(h.submissionsSvc.reject(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toBeInstanceOf(ConflictException);
    expect(h.versions).toHaveLength(1);
  });

  it('two concurrent accepts: exactly one writes', async () => {
    const h = harness();
    const id = await submit(h, { password: 'race-sentinel' });
    const results = await Promise.allSettled([
      h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META),
      h.submissionsSvc.accept(OPERATOR, CO_ID, PW_ID, id, META),
    ]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(h.versions).toHaveLength(1);
  });

  it('puts the submission back in the queue, values intact, when the update fails', async () => {
    const h = harness();
    const id = await submit(h, { password: 'retry-sentinel' });
    const spy = jest.spyOn(h.passwordsSvc, 'update').mockRejectedValueOnce(new ConflictException('changed'));
    await expect(h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toBeInstanceOf(ConflictException);
    const sub = h.submissions.find((s) => s.id === id)!;
    expect(sub).toMatchObject({ status: 'PENDING', decidedById: null, decidedAt: null });
    expect(sub.passwordCiphertext).not.toBeNull();
    expect(h.audit.log).not.toHaveBeenCalled();
    spy.mockRestore();
    await expect(h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META)).resolves.toMatchObject({ ok: true });
  });

  it('is atomic: a failure AFTER the password was updated rolls the write back and leaves the row PENDING', async () => {
    const h = harness();
    const id = await submit(h, { password: 'atomic-sentinel' });
    const before = String(h.passwords[0]!.passwordCiphertext);
    const real = h.passwordsSvc.update.bind(h.passwordsSvc);
    const spy = jest.spyOn(h.passwordsSvc, 'update').mockImplementationOnce(async (...args) => {
      await real(...args);
      throw new Error('boom after write');
    });
    await expect(h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toThrow('boom after write');
    spy.mockRestore();
    expect(h.passwords[0]!.passwordCiphertext).toBe(before);
    expect(h.versions).toHaveLength(0);
    expect(h.submissions[0]).toMatchObject({ status: 'PENDING', decidedById: null });
    expect(h.submissions[0]!.passwordCiphertext).not.toBeNull();
    expect(h.audit.log.mock.calls.some((c) => (c[0] as { action: string }).action === 'password.submission.accepted')).toBe(false);
  });

  it('applies the write on the claiming transaction (one transaction, not two)', async () => {
    const h = harness();
    const id = await submit(h, { password: 'tx-sentinel' });
    const spy = jest.spyOn(h.passwordsSvc, 'update');
    await h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META);
    expect(spy.mock.calls[0]![5]).toBeDefined();
    spy.mockRestore();
  });

  it('clears the submitter IP when decided (accept and reject)', async () => {
    const h = harness();
    const a = await submit(h, { password: 'ip-sentinel-a' });
    const b = await submit(h, { password: 'ip-sentinel-b' });
    expect(h.submissions.find((s) => s.id === a)!.submitterIp).toBe(META.ip);
    await h.submissionsSvc.reject(REVIEWER, CO_ID, PW_ID, b, META);
    await h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, a, META);
    expect(h.submissions.find((s) => s.id === a)!.submitterIp).toBeNull();
    expect(h.submissions.find((s) => s.id === b)!.submitterIp).toBeNull();
  });

  it('refuses an archived password and changes nothing', async () => {
    const h = harness();
    const id = await submit(h, { password: 'archived-sentinel' });
    h.passwords[0]!.archivedAt = new Date();
    await expect(h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toBeInstanceOf(BadRequestException);
    expect(h.submissions[0]?.status).toBe('PENDING');
    expect(h.versions).toHaveLength(0);
  });

  it('applies the allow-list: someone who cannot read the password cannot accept', async () => {
    const h = harness();
    const id = await submit(h, { password: 'acl-sentinel' });
    h.passwords[0]!.restrictedToUserIds = ['someone-else'];
    await expect(h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toBeInstanceOf(ForbiddenException);
    expect(h.submissions[0]?.status).toBe('PENDING');
    expect(h.versions).toHaveLength(0);
  });
});

describe('PasswordSubmissionsService: reject', () => {
  it('marks REJECTED, wipes the ciphertexts, leaves the password alone and audits', async () => {
    const h = harness();
    const id = await submit(h, { password: 'reject-sentinel', username: 'cust@acme.test' });
    const before = JSON.stringify(h.passwords[0]);
    await expect(h.submissionsSvc.reject(REVIEWER, CO_ID, PW_ID, id, META)).resolves.toEqual({ ok: true });

    const sub = h.submissions.find((s) => s.id === id)!;
    expect(sub).toMatchObject({
      status: 'REJECTED',
      decidedById: REVIEWER_ID,
      passwordCiphertext: null,
      usernameCiphertext: null,
    });
    expect(JSON.stringify(h.passwords[0])).toBe(before);
    expect(h.versions).toHaveLength(0);

    expect(h.audit.log).toHaveBeenCalledTimes(1);
    expect(h.audit.log.mock.calls[0]![0]).toMatchObject({
      actorId: REVIEWER_ID,
      action: 'password.submission.rejected',
      entityId: PW_ID,
      after: { submissionId: id },
    });
    expect(JSON.stringify(h.audit.log.mock.calls)).not.toContain('sentinel');
  });

  it('is 404 for an unknown submission and 409 when already rejected', async () => {
    const h = harness();
    const id = await submit(h, { password: 'twice-sentinel' });
    await expect(
      h.submissionsSvc.reject(REVIEWER, CO_ID, PW_ID, '77777777-7777-4777-8777-777777777777', META),
    ).rejects.toBeInstanceOf(NotFoundException);
    await h.submissionsSvc.reject(REVIEWER, CO_ID, PW_ID, id, META);
    await expect(h.submissionsSvc.reject(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toBeInstanceOf(ConflictException);
  });

  it('applies the allow-list', async () => {
    const h = harness();
    const id = await submit(h, { password: 'acl-sentinel' });
    h.passwords[0]!.restrictedToUserIds = ['someone-else'];
    await expect(h.submissionsSvc.reject(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toBeInstanceOf(ForbiddenException);
    expect(h.submissions[0]?.status).toBe('PENDING');
  });
});

describe('PasswordSubmissionsService: invariant, no decided row keeps ciphertext', () => {
  const CIPHER_COLS = [
    'passwordCiphertext',
    'usernameCiphertext',
    'urlCiphertext',
    'notesCiphertext',
    'totpSecretCiphertext',
  ];
  const assertInvariant = (h: Harness) => {
    for (const s of h.submissions) {
      if (s.status === 'PENDING') continue;
      for (const col of CIPHER_COLS) expect([s.id, col, s[col]]).toEqual([s.id, col, null]);
      expect([s.id, s.submitterIp]).toEqual([s.id, null]);
    }
  };
  const everything = { password: 'inv-sentinel', username: 'u@acme.test', url: 'https://x.test', notes: 'n', totp: { secret: TOTP_SECRET } };

  it('after accept, reject and supersede', async () => {
    const h = harness();
    const older = await submit(h, everything);
    const toReject = await submit(h, everything);
    const toAccept = await submit(h, everything);
    const at = (id: string, ms: number) => {
      h.submissions.find((s) => s.id === id)!.submittedAt = new Date(Date.now() - ms);
    };
    at(older, 3000);
    at(toReject, 2500);
    at(toAccept, 2000);
    await h.submissionsSvc.reject(REVIEWER, CO_ID, PW_ID, toReject, META);
    await h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, toAccept, META);
    expect(h.submissions.map((s) => s.status).sort()).toEqual(['ACCEPTED', 'REJECTED', 'SUPERSEDED']);
    assertInvariant(h);
  });

  it('after failure paths: update throws, throws after writing, archived, not-readable', async () => {
    const h = harness();
    const id = await submit(h, everything);
    const real = h.passwordsSvc.update.bind(h.passwordsSvc);
    jest.spyOn(h.passwordsSvc, 'update').mockRejectedValueOnce(new ConflictException('changed'));
    await expect(h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toBeInstanceOf(ConflictException);
    assertInvariant(h);
    jest.spyOn(h.passwordsSvc, 'update').mockImplementationOnce(async (...a) => {
      await real(...a);
      throw new Error('boom');
    });
    await expect(h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toThrow('boom');
    assertInvariant(h);
    // A failed accept leaves it PENDING (still decidable), never ACCEPTED-with-values.
    expect(h.submissions[0]!.status).toBe('PENDING');
    h.passwords[0]!.archivedAt = new Date();
    await expect(h.submissionsSvc.accept(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toBeInstanceOf(BadRequestException);
    h.passwords[0]!.archivedAt = null;
    h.passwords[0]!.restrictedToUserIds = ['someone-else'];
    await expect(h.submissionsSvc.reject(REVIEWER, CO_ID, PW_ID, id, META)).rejects.toBeInstanceOf(ForbiddenException);
    assertInvariant(h);
    expect(h.submissions[0]!.status).toBe('PENDING');
  });

  it('the staff list sweeps a leaky decided row (best-effort retention)', async () => {
    const h = harness();
    h.submissions.push({
      id: 'legacy', companyId: CO_ID, passwordId: PW_ID, status: 'ACCEPTED', submittedAt: new Date(),
      passwordCiphertext: 'ENC(legacy-sentinel)', submitterIp: '198.51.100.7',
    });
    await h.submissionsSvc.list(REVIEWER, CO_ID, PW_ID);
    assertInvariant(h);
  });
});
