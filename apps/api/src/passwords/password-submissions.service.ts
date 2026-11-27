import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import type { Prisma, PasswordLinkSubmission } from '@prisma/client';
import {
  PASSWORD_SUBMISSION_ACCEPT_CHANGE_REASON,
  type PasswordRequestField,
  type PasswordSubmissionAcceptResponse,
  type PasswordSubmissionListResponse,
  type PasswordSubmissionReveal,
  type PasswordSubmissionSummary,
  type SubmitPasswordLinkInput,
  type UpdatePasswordInput,
} from '@weavestream/shared';
import { randomUUID } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service.js';
import { AuditLogService } from '../audit/audit.service.js';
import { AUDIT_ACTIONS } from '../audit/audit-actions.js';
import {
  SecretEncryptionService,
  passwordSubmissionAad,
  type PasswordSubmissionField,
} from '../crypto/secret-encryption.service.js';
import type { AuthedUser } from '../common/current-user.decorator.js';
import { PasswordsService, type AuditMeta } from './passwords.service.js';

type SubmissionWithDecider = PasswordLinkSubmission & {
  decider: { id: string; name: string } | null;
};

/** Every ciphertext column, set to null when a submission is decided. */
const WIPED = {
  passwordCiphertext: null,
  usernameCiphertext: null,
  urlCiphertext: null,
  notesCiphertext: null,
  totpSecretCiphertext: null,
} as const;

/** The link row fields a submission needs. */
export interface SubmissionLinkTarget {
  id: string;
  companyId: string;
  passwordId: string;
}

/**
 * The review queue for what a customer sent through a request link.
 *
 * A submission NEVER touches the password. It sits here, encrypted, until a
 * signed-in staff member looks at it: they may reveal the values (audited),
 * accept them (applied through the NORMAL `PasswordsService.update`, as the
 * accepting user, so history and permissions are the usual ones) or reject
 * them. Once decided, the ciphertexts are wiped: only a PENDING row holds a
 * secret.
 */
@Injectable()
export class PasswordSubmissionsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditLogService,
    private readonly crypto: SecretEncryptionService,
    private readonly passwords: PasswordsService,
  ) {}

  // ------------------------------------------------------------------
  // Public side: called from the link service, inside its transaction
  // ------------------------------------------------------------------

  /**
   * Stores a customer's values as a PENDING submission. `db` is the
   * transaction that also consumes the link, so one cannot happen without the
   * other. Each value is encrypted under an AAD bound to the company, this
   * submission and the field. Returns the new id (never a value).
   */
  async record(
    db: Pick<Prisma.TransactionClient, 'passwordLinkSubmission'>,
    link: SubmissionLinkTarget,
    input: SubmitPasswordLinkInput,
    ip: string | null,
  ): Promise<{ id: string; fields: PasswordRequestField[] }> {
    const id = randomUUID();
    const enc = (field: PasswordSubmissionField, value: string) =>
      this.crypto.encrypt(value, passwordSubmissionAad(link.companyId, id, field));

    const fields: PasswordRequestField[] = [];
    const data: Prisma.PasswordLinkSubmissionUncheckedCreateInput = {
      id,
      companyId: link.companyId,
      passwordId: link.passwordId,
      linkId: link.id,
      submitterIp: ip,
    };
    if (input.username !== undefined) {
      data.usernameCiphertext = enc('username', input.username);
      fields.push('username');
    }
    if (input.password !== undefined) {
      data.passwordCiphertext = enc('password', input.password);
      fields.push('password');
    }
    if (input.url !== undefined) {
      data.urlCiphertext = enc('url', input.url);
      fields.push('url');
    }
    if (input.totp !== undefined) {
      data.totpSecretCiphertext = enc('totp', input.totp.secret);
      data.totpAlgorithm = input.totp.algorithm;
      data.totpDigits = input.totp.digits;
      data.totpPeriod = input.totp.period;
      fields.push('totp');
    }
    if (input.notes !== undefined) {
      data.notesCiphertext = enc('notes', input.notes);
      fields.push('notes');
    }
    data.fields = fields;
    await db.passwordLinkSubmission.create({ data });
    return { id, fields };
  }

  // ------------------------------------------------------------------
  // Staff side
  // ------------------------------------------------------------------

  /** Queue rows for one password, newest first. Names fields, never values. */
  async list(
    actor: AuthedUser,
    companyId: string,
    passwordId: string,
  ): Promise<PasswordSubmissionListResponse> {
    const target = await this.passwords.loadForShareLink(actor, companyId, passwordId);
    const rows = await this.prisma.passwordLinkSubmission.findMany({
      where: { companyId, passwordId },
      include: { decider: { select: { id: true, name: true } } },
      orderBy: { submittedAt: 'desc' },
      take: 100,
    });
    return {
      items: rows.map((r) => this.toSummary(r, target.updatedAt)),
    };
  }

  /**
   * Shows staff what was submitted, so they can check it before deciding.
   * Decrypts customer-supplied values for a principal who holds
   * `password.reveal` (the route enforces it) and may read this password, and
   * writes an audit row naming the submission and field names, never a value.
   */
  async reveal(
    actor: AuthedUser,
    companyId: string,
    passwordId: string,
    submissionId: string,
    meta: AuditMeta,
  ): Promise<PasswordSubmissionReveal> {
    await this.passwords.loadForShareLink(actor, companyId, passwordId);
    const row = await this.loadPending(companyId, passwordId, submissionId);

    const dec = (blob: string | null, field: PasswordSubmissionField): string | undefined =>
      blob === null
        ? undefined
        : this.crypto.decrypt(blob, passwordSubmissionAad(companyId, row.id, field));
    const out: PasswordSubmissionReveal = {};
    const username = dec(row.usernameCiphertext, 'username');
    const password = dec(row.passwordCiphertext, 'password');
    const url = dec(row.urlCiphertext, 'url');
    const notes = dec(row.notesCiphertext, 'notes');
    const secret = dec(row.totpSecretCiphertext, 'totp');
    if (username !== undefined) out.username = username;
    if (password !== undefined) out.password = password;
    if (url !== undefined) out.url = url;
    if (notes !== undefined) out.notes = notes;
    if (secret !== undefined) {
      out.totp = {
        secret,
        algorithm: row.totpAlgorithm ?? 'SHA1',
        digits: row.totpDigits ?? 6,
        period: row.totpPeriod ?? 30,
      };
    }

    await this.audit.log({
      actorId: actor.id,
      action: AUDIT_ACTIONS.password.submissionRevealed,
      entityType: 'Password',
      entityId: passwordId,
      companyId,
      ip: meta.ip,
      userAgent: meta.userAgent,
      before: null,
      after: { submissionId, fields: row.fields },
    });
    return out;
  }

  /**
   * Applies a PENDING submission through the normal password update path, as
   * the accepting user. If the password was edited after the submission,
   * accepting is still allowed (staff decide) and the response says so.
   */
  async accept(
    actor: AuthedUser,
    companyId: string,
    passwordId: string,
    submissionId: string,
    meta: AuditMeta,
  ): Promise<PasswordSubmissionAcceptResponse> {
    const target = await this.passwords.loadForShareLink(actor, companyId, passwordId);
    if (target.archivedAt) {
      throw new BadRequestException('Cannot accept into an archived password. Restore it first.');
    }
    const row = await this.loadPending(companyId, passwordId, submissionId);
    const changedSince = target.updatedAt.getTime() > row.submittedAt.getTime();
    const input = this.toUpdateInput(row);

    // Claim first, so two staff accepting at once cannot both write. The
    // ciphertexts stay until the write succeeds, so a failure can be undone.
    const now = new Date();
    const claimed = await this.prisma.passwordLinkSubmission.updateMany({
      where: { id: row.id, companyId, passwordId, status: 'PENDING' },
      data: { status: 'ACCEPTED', decidedById: actor.id, decidedAt: now },
    });
    if (claimed.count === 0) throw this.notPending();

    try {
      await this.passwords.update(actor, companyId, passwordId, input, meta);
    } catch (err) {
      // Nothing was written: put it back in the queue for another try.
      await this.prisma.passwordLinkSubmission.updateMany({
        where: { id: row.id, companyId, status: 'ACCEPTED', decidedById: actor.id },
        data: { status: 'PENDING', decidedById: null, decidedAt: null },
      });
      throw err;
    }

    // Older PENDING submissions for this password are now stale.
    const stale = await this.prisma.passwordLinkSubmission.findMany({
      where: {
        companyId,
        passwordId,
        status: 'PENDING',
        id: { not: row.id },
        submittedAt: { lt: row.submittedAt },
      },
      select: { id: true },
    });
    const supersededIds = stale.map((s) => s.id);
    await this.prisma.$transaction(async (tx) => {
      await tx.passwordLinkSubmission.updateMany({
        where: { id: row.id, companyId },
        data: { ...WIPED },
      });
      if (supersededIds.length > 0) {
        await tx.passwordLinkSubmission.updateMany({
          where: { id: { in: supersededIds }, companyId, status: 'PENDING' },
          data: { status: 'SUPERSEDED', decidedById: actor.id, decidedAt: now, ...WIPED },
        });
      }
    });

    await this.audit.log({
      actorId: actor.id,
      action: AUDIT_ACTIONS.password.submissionAccepted,
      entityType: 'Password',
      entityId: passwordId,
      companyId,
      ip: meta.ip,
      userAgent: meta.userAgent,
      before: null,
      after: {
        submissionId,
        fields: row.fields,
        supersededSubmissionIds: supersededIds,
        passwordChangedSinceSubmission: changedSince,
      },
    });
    return { ok: true, passwordChangedSinceSubmission: changedSince };
  }

  /** Refuses a PENDING submission and wipes its values. */
  async reject(
    actor: AuthedUser,
    companyId: string,
    passwordId: string,
    submissionId: string,
    meta: AuditMeta,
  ): Promise<{ ok: true }> {
    await this.passwords.loadForShareLink(actor, companyId, passwordId);
    const row = await this.loadPending(companyId, passwordId, submissionId);
    const { count } = await this.prisma.passwordLinkSubmission.updateMany({
      where: { id: row.id, companyId, passwordId, status: 'PENDING' },
      data: { status: 'REJECTED', decidedById: actor.id, decidedAt: new Date(), ...WIPED },
    });
    if (count === 0) throw this.notPending();

    await this.audit.log({
      actorId: actor.id,
      action: AUDIT_ACTIONS.password.submissionRejected,
      entityType: 'Password',
      entityId: passwordId,
      companyId,
      ip: meta.ip,
      userAgent: meta.userAgent,
      before: null,
      after: { submissionId, fields: row.fields },
    });
    return { ok: true };
  }

  // ------------------------------------------------------------------

  private async loadPending(
    companyId: string,
    passwordId: string,
    submissionId: string,
  ): Promise<PasswordLinkSubmission> {
    const row = await this.prisma.passwordLinkSubmission.findFirst({
      where: { id: submissionId, companyId, passwordId },
    });
    if (!row) throw new NotFoundException();
    if (row.status !== 'PENDING') throw this.notPending();
    return row;
  }

  private notPending(): ConflictException {
    return new ConflictException({
      error: 'SubmissionNotPending',
      message: 'This submission has already been decided.',
    });
  }

  /** Decrypts a PENDING row into the shape the normal update path takes. */
  private toUpdateInput(row: PasswordLinkSubmission): UpdatePasswordInput {
    const dec = (blob: string | null, field: PasswordSubmissionField): string | undefined =>
      blob === null
        ? undefined
        : this.crypto.decrypt(blob, passwordSubmissionAad(row.companyId, row.id, field));
    const username = dec(row.usernameCiphertext, 'username');
    const password = dec(row.passwordCiphertext, 'password');
    const url = dec(row.urlCiphertext, 'url');
    const notes = dec(row.notesCiphertext, 'notes');
    const secret = dec(row.totpSecretCiphertext, 'totp');
    return {
      ...(username !== undefined ? { username } : {}),
      ...(password !== undefined ? { password } : {}),
      ...(url !== undefined ? { url } : {}),
      ...(notes !== undefined ? { notes } : {}),
      ...(secret !== undefined
        ? {
            totp: {
              secret,
              algorithm: row.totpAlgorithm ?? 'SHA1',
              digits: row.totpDigits ?? 6,
              period: row.totpPeriod ?? 30,
            },
          }
        : {}),
      changeReason: PASSWORD_SUBMISSION_ACCEPT_CHANGE_REASON,
    };
  }

  private toSummary(row: SubmissionWithDecider, passwordUpdatedAt: Date): PasswordSubmissionSummary {
    return {
      id: row.id,
      status: row.status,
      fields: row.fields as PasswordRequestField[],
      submittedAt: row.submittedAt.toISOString(),
      submitterIp: row.submitterIp,
      decidedAt: row.decidedAt?.toISOString() ?? null,
      decidedBy: row.decider ? { id: row.decider.id, name: row.decider.name } : null,
      passwordChangedSinceSubmission:
        row.status === 'PENDING' && passwordUpdatedAt.getTime() > row.submittedAt.getTime(),
    };
  }
}
