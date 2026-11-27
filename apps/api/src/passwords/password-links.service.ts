import {
  BadRequestException,
  ForbiddenException,
  Injectable,
  Logger,
  NotFoundException,
} from '@nestjs/common';
import type { PasswordShareLink, PasswordShareLinkKind as DbKind, Prisma } from '@prisma/client';
import {
  PASSWORD_REQUEST_DEFAULT_EXPIRY_HOURS,
  PASSWORD_SHARE_DEFAULT_EXPIRY_HOURS,
  PASSWORD_SHARE_DEFAULT_MAX_VIEWS,
  type CreatePasswordLinkInput,
  type CreatePasswordLinkResponse,
  type PasswordLinkListResponse,
  type PasswordLinkStatus,
  type PasswordLinkSummary,
  type PasswordRequestField,
  type PasswordShareField,
  type PublicPasswordLinkMeta,
  type PublicPasswordLinkReveal,
  type SubmitPasswordLinkBody,
  type SubmitPasswordLinkResponse,
} from '@weavestream/shared';
import { createHash, randomBytes } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service.js';
import { AuditLogService } from '../audit/audit.service.js';
import { AUDIT_ACTIONS } from '../audit/audit-actions.js';
import { EnvService } from '../config/env.service.js';
import { SettingsService } from '../settings/settings.service.js';
import { EmailService } from '../email/email.service.js';
import { EmailNotConfiguredError } from '../email/email-settings.service.js';
import type { AuthedUser } from '../common/current-user.decorator.js';
import { PermissionService } from '../rbac/permission.service.js';
import { PasswordsService, type AuditMeta } from './passwords.service.js';
import { PasswordSubmissionsService } from './password-submissions.service.js';
import { canReadPassword, resolvePasswordAccessScope } from './password-access-policy.js';
import { linkUnavailable } from './password-link-errors.js';

const TOKEN_BYTES = 32;
const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
/** Dead links are kept this long (for the staff list), then pruned. */
const STALE_LINK_RETENTION_DAYS = 30;

/** Either the pooled client or an interactive transaction. */
type Db = Pick<Prisma.TransactionClient, 'passwordShareLink'>;

type LinkWithCreator = PasswordShareLink & { creator: { id: string; name: string } };

/**
 * Password share links and request links. See `docs/security` for the
 * documented exception to "a secret only goes to a signed-in principal":
 * a link is possession-based authority created by a user who holds
 * `password.reveal` (share) or `password.write` (request).
 *
 * Tokens are 32 random bytes (base64url). Only the SHA-256 hash is stored,
 * and lookup is by that hash, so the comparison is done by the database
 * index, not by a byte-wise string compare of a secret in this process.
 * The token is returned once, inside the URL, at creation. It is never
 * logged or audited.
 */
@Injectable()
export class PasswordLinksService {
  private readonly logger = new Logger(PasswordLinksService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditLogService,
    private readonly env: EnvService,
    private readonly settings: SettingsService,
    private readonly passwords: PasswordsService,
    private readonly permissions: PermissionService,
    private readonly email: EmailService,
    private readonly submissions: PasswordSubmissionsService,
  ) {}

  /** SHA-256 hex of a token: the only form that is ever stored or looked up. */
  static hashToken(token: string): string {
    return createHash('sha256').update(token).digest('hex');
  }

  // ------------------------------------------------------------------
  // Staff
  // ------------------------------------------------------------------

  async create(
    actor: AuthedUser,
    companyId: string,
    passwordId: string,
    input: CreatePasswordLinkInput,
    meta: AuditMeta,
  ): Promise<CreatePasswordLinkResponse> {
    // Kind-specific permission, checked here because it depends on the body.
    // The route itself only requires `password.read`.
    await this.assertKindPermission(actor, companyId, input.kind === 'share' ? 'SHARE' : 'REQUEST');

    if (!(await this.settings.passwordShareLinksEnabled())) {
      throw new ForbiddenException({
        error: 'ShareLinksDisabled',
        message: 'Password share and request links are turned off.',
      });
    }

    // Same company scope + allow-list as every other password read.
    const target = await this.passwords.loadForShareLink(actor, companyId, passwordId);
    if (target.archivedAt) {
      throw new BadRequestException('Cannot create a link for an archived password.');
    }

    let reason: string | null = null;
    if (input.kind === 'share') {
      if (target.requireReasonToView && !input.reason) {
        throw new BadRequestException({
          error: 'ReasonRequired',
          message: 'A reason is required to share this credential.',
        });
      }
      reason = input.reason ?? null;
    }

    const kind: DbKind = input.kind === 'share' ? 'SHARE' : 'REQUEST';
    const fields: string[] = input.fields ?? [];
    const expiresInHours =
      input.expiresInHours ??
      (kind === 'SHARE' ? PASSWORD_SHARE_DEFAULT_EXPIRY_HOURS : PASSWORD_REQUEST_DEFAULT_EXPIRY_HOURS);
    const maxViews =
      input.kind === 'share' ? (input.maxViews ?? PASSWORD_SHARE_DEFAULT_MAX_VIEWS) : 1;
    const expiresAt = new Date(Date.now() + expiresInHours * HOUR_MS);
    const message = input.message ? input.message : null;

    const token = randomBytes(TOKEN_BYTES).toString('base64url');
    const row = await this.prisma.passwordShareLink.create({
      data: {
        companyId,
        passwordId,
        kind,
        tokenHash: PasswordLinksService.hashToken(token),
        fields,
        message,
        maxViews,
        expiresAt,
        createdById: actor.id,
      },
      include: { creator: { select: { id: true, name: true } } },
    });

    await this.audit.log({
      actorId: actor.id,
      action: AUDIT_ACTIONS.password.shareLinkCreated,
      entityType: 'Password',
      entityId: passwordId,
      companyId,
      ip: meta.ip,
      userAgent: meta.userAgent,
      before: null,
      // Never the token, never a secret value: ids, field names, limits.
      after: {
        linkId: row.id,
        kind,
        fields,
        expiresAt: expiresAt.toISOString(),
        maxViews,
        ...(reason ? { reason } : {}),
      },
    });

    // The token rides in the URL FRAGMENT: a browser never sends it to any
    // server, so no access log, proxy or error report can record it.
    const base = this.env.values.APP_URL.replace(/\/$/, '');
    const prefix = kind === 'SHARE' ? 's' : 'r';
    void this.pruneStale(companyId);
    return {
      link: this.toSummary(row, { switchOn: true, passwordArchived: false }),
      url: `${base}/${prefix}#${token}`,
    };
  }

  /**
   * Housekeeping with no scheduler to hang it on: when someone makes a link,
   * drop this company's links that expired more than 30 days ago and any
   * submission nobody reviewed in that time (its values go with it). Best
   * effort: a failure is logged without content and never reaches the caller.
   */
  private async pruneStale(companyId: string): Promise<void> {
    try {
      const cutoff = new Date(Date.now() - STALE_LINK_RETENTION_DAYS * DAY_MS);
      await this.prisma.passwordShareLink.deleteMany({
        where: { companyId, expiresAt: { lt: cutoff } },
      });
      await this.prisma.passwordLinkSubmission.deleteMany({
        where: { companyId, status: 'PENDING', submittedAt: { lt: cutoff } },
      });
    } catch (err) {
      this.logger.warn(`Could not prune stale password links: ${(err as Error).name}`);
    }
  }

  async list(
    actor: AuthedUser,
    companyId: string,
    passwordId: string,
  ): Promise<PasswordLinkListResponse> {
    const target = await this.passwords.loadForShareLink(actor, companyId, passwordId);
    // A kind is listed only to someone who could make or revoke it: a share
    // link needs `password.reveal`, a request link needs `password.write`.
    const [mayReveal, mayWrite] = await Promise.all([
      this.permissions.can(actor, 'password.reveal', { companyId }),
      this.permissions.can(actor, 'password.write', { companyId }),
    ]);
    const kinds: DbKind[] = [];
    if (mayReveal.allowed) kinds.push('SHARE');
    if (mayWrite.allowed) kinds.push('REQUEST');
    if (kinds.length === 0) return { items: [] };
    const switchOn = await this.settings.passwordShareLinksEnabled();
    const rows = await this.prisma.passwordShareLink.findMany({
      where: { companyId, passwordId, kind: { in: kinds } },
      include: { creator: { select: { id: true, name: true } } },
      orderBy: { createdAt: 'desc' },
      take: 200,
    });
    return {
      items: rows.map((r) =>
        this.toSummary(r, { switchOn, passwordArchived: target.archivedAt !== null }),
      ),
    };
  }

  async revoke(
    actor: AuthedUser,
    companyId: string,
    passwordId: string,
    linkId: string,
    meta: AuditMeta,
  ): Promise<{ ok: true }> {
    await this.passwords.loadForShareLink(actor, companyId, passwordId);
    const link = await this.prisma.passwordShareLink.findFirst({
      where: { id: linkId, companyId, passwordId },
    });
    if (!link) throw new NotFoundException();
    await this.assertKindPermission(actor, companyId, link.kind);

    const { count } = await this.prisma.passwordShareLink.updateMany({
      where: { id: linkId, companyId, passwordId, revokedAt: null },
      data: { revokedAt: new Date(), revokedById: actor.id },
    });
    if (count > 0) {
      await this.audit.log({
        actorId: actor.id,
        action: AUDIT_ACTIONS.password.shareLinkRevoked,
        entityType: 'Password',
        entityId: passwordId,
        companyId,
        ip: meta.ip,
        userAgent: meta.userAgent,
        before: null,
        after: { linkId, kind: link.kind },
      });
    }
    return { ok: true };
  }

  private async assertKindPermission(
    actor: AuthedUser,
    companyId: string,
    kind: DbKind,
  ): Promise<void> {
    const action = kind === 'SHARE' ? 'password.reveal' : 'password.write';
    const decision = await this.permissions.can(actor, action, { companyId });
    if (!decision.allowed) throw new ForbiddenException();
  }

  // ------------------------------------------------------------------
  // Public (anonymous, possession of the token is the only credential)
  // ------------------------------------------------------------------
  // The token arrives in the JSON body, never in a path or query string.
  // These methods never log it, audit it or put it in an error.

  /** Metadata only. Never consumes a view and never returns a secret. */
  async publicMeta(token: string): Promise<PublicPasswordLinkMeta> {
    const link = await this.findUsable(token, this.prisma);
    if (link.kind === 'SHARE') {
      return {
        kind: 'share',
        title: link.password.name,
        fields: link.fields as PasswordShareField[],
        message: link.message,
        expiresAt: link.expiresAt.toISOString(),
        viewsLeft: Math.max(0, link.maxViews - link.viewCount),
      };
    }
    // A request link never returns the name or any existing data.
    return {
      kind: 'request',
      fields: link.fields as PasswordRequestField[],
      message: link.message,
      expiresAt: link.expiresAt.toISOString(),
    };
  }

  async publicReveal(token: string, meta: AuditMeta): Promise<PublicPasswordLinkReveal> {
    // Everything that decides whether this view may happen, the view itself
    // and the decryption share ONE transaction. A decrypt failure (or an
    // archived password) rolls the view back, so a view is never spent on
    // nothing, and two concurrent reveals of the last view cannot both win.
    const { link, viewNumber, revealed } = await this.prisma.$transaction(async (tx) => {
      const found = await this.findUsable(token, tx);
      if (found.kind !== 'SHARE') throw linkUnavailable();
      const n = await this.consumeView(tx, found.id, found.maxViews);
      if (n === null) throw linkUnavailable();
      const data = await this.passwords.revealForShareLink(
        tx,
        found.companyId,
        found.passwordId,
        found.fields as PasswordShareField[],
      );
      return { link: found, viewNumber: n, revealed: data };
    });

    await this.audit.log({
      actorId: null,
      action: AUDIT_ACTIONS.password.shareLinkViewed,
      entityType: 'Password',
      entityId: link.passwordId,
      companyId: link.companyId,
      ip: meta.ip,
      userAgent: meta.userAgent,
      before: null,
      after: { linkId: link.id, ip: meta.ip, viewNumber },
    });

    return {
      password: revealed.password,
      ...(revealed.username !== undefined ? { username: revealed.username } : {}),
      ...(revealed.url !== undefined ? { url: revealed.url } : {}),
      ...(revealed.notes !== undefined ? { notes: revealed.notes } : {}),
      ...(revealed.totp !== undefined
        ? {
            totp: revealed.totp
              ? {
                  code: revealed.totp.code,
                  algorithm: revealed.totp.algorithm,
                  digits: revealed.totp.digits,
                  period: revealed.totp.period,
                  validUntil: revealed.totp.validUntil.toISOString(),
                }
              : null,
          }
        : {}),
      viewsLeft: Math.max(0, link.maxViews - viewNumber),
    };
  }

  /**
   * Records what a customer sent as a PENDING submission for staff review.
   * It never writes the password. The availability checks, the single-use
   * consume and the submission insert are one transaction, so a link revoked
   * a moment ago cannot still land a submission, and a failed insert does
   * not spend the link.
   */
  async publicSubmit(
    body: SubmitPasswordLinkBody,
    meta: AuditMeta,
  ): Promise<SubmitPasswordLinkResponse> {
    const { token, ...input } = body;
    const { link, submissionId, fields } = await this.prisma.$transaction(async (tx) => {
      const found = await this.findUsable(token, tx);
      if (found.kind !== 'REQUEST') throw linkUnavailable();

      // The link grants exactly the fields staff chose: all of them, and no others.
      const supplied = (Object.keys(input) as PasswordRequestField[]).filter(
        (k) => input[k] !== undefined,
      );
      const requested = new Set<string>(found.fields);
      const unrequested = supplied.filter((k) => !requested.has(k));
      const missing = found.fields.filter((k) => !supplied.includes(k as PasswordRequestField));
      if (unrequested.length > 0 || missing.length > 0) {
        throw new BadRequestException({
          error: 'FieldsMismatch',
          message: 'Send exactly the requested fields.',
          ...(unrequested.length > 0 ? { unexpected: unrequested } : {}),
          ...(missing.length > 0 ? { missing } : {}),
        });
      }

      // Single use, decided by the database: only one concurrent submit can
      // flip this row. Throwing rolls the whole transaction back.
      const now = new Date();
      const consumed = await tx.passwordShareLink.updateMany({
        where: {
          id: found.id,
          companyId: found.companyId,
          passwordId: found.passwordId,
          kind: 'REQUEST',
          revokedAt: null,
          expiresAt: { gt: now },
          viewCount: 0,
        },
        data: { viewCount: 1, consumedAt: now },
      });
      if (consumed.count === 0) throw linkUnavailable();

      const recorded = await this.submissions.record(tx, found, input, meta.ip ?? null);
      return { link: found, submissionId: recorded.id, fields: recorded.fields };
    });

    await this.audit.log({
      actorId: null,
      action: AUDIT_ACTIONS.password.shareLinkSubmitted,
      entityType: 'Password',
      entityId: link.passwordId,
      companyId: link.companyId,
      ip: meta.ip,
      userAgent: meta.userAgent,
      before: null,
      // Field names only. Never a value.
      after: { linkId: link.id, submissionId, fields, ip: meta.ip },
    });

    await this.notifyCreator(link);
    // Never echo the input back.
    return { ok: true };
  }

  /**
   * Looks a token up by its hash and applies every availability rule, then
   * re-checks that the creator may STILL hand this out. All failures are the
   * same 404 so a caller learns nothing about why.
   */
  private async findUsable(token: string, db: Db) {
    // Bound the work for junk input; a real token is 43 base64url chars.
    if (typeof token !== 'string' || token.length < 20 || token.length > 128) {
      throw linkUnavailable();
    }
    const link = await db.passwordShareLink.findUnique({
      where: { tokenHash: PasswordLinksService.hashToken(token) },
      include: {
        password: {
          select: {
            name: true,
            archivedAt: true,
            requireReasonToView: true,
            visibleToClients: true,
            restrictedToUserIds: true,
          },
        },
        creator: {
          select: { id: true, isActive: true, role: true, globalAccess: true, platformCapabilities: true },
        },
      },
    });
    if (!link) throw linkUnavailable();
    if (link.revokedAt !== null) throw linkUnavailable();
    if (link.expiresAt.getTime() <= Date.now()) throw linkUnavailable();
    if (link.viewCount >= link.maxViews) throw linkUnavailable();
    if (link.password.archivedAt !== null) throw linkUnavailable();
    if (!(await this.settings.passwordShareLinksEnabled())) throw linkUnavailable();
    if (!(await this.creatorMayServe(link))) throw linkUnavailable();
    return link;
  }

  /**
   * A link is the creator's authority, lent to whoever holds it. It is only
   * as good as that authority is NOW: the creator must still be an active
   * staff member who holds `password.reveal` (share) or `password.write`
   * (request) for the company, and must still be able to read this password
   * (its allow-list, their membership and any contractor expiry). A share
   * link on a password that has since become `requireReasonToView` is dead:
   * the reason was given for a different policy.
   */
  private async creatorMayServe(link: {
    kind: DbKind;
    companyId: string;
    creator: {
      id: string;
      isActive: boolean;
      role: AuthedUser['role'];
      globalAccess: AuthedUser['globalAccess'];
      platformCapabilities: AuthedUser['platformCapabilities'];
    };
    password: { requireReasonToView: boolean; visibleToClients: boolean; restrictedToUserIds: string[] };
  }): Promise<boolean> {
    const { creator, password } = link;
    if (!creator.isActive || creator.role === 'CLIENT_USER') return false;
    if (link.kind === 'SHARE' && password.requireReasonToView) return false;

    const principal = {
      id: creator.id,
      role: creator.role,
      globalAccess: creator.globalAccess ?? null,
      platformCapabilities: creator.platformCapabilities ?? [],
    };
    const action = link.kind === 'SHARE' ? 'password.reveal' : 'password.write';
    const decision = await this.permissions.can(principal, action, { companyId: link.companyId });
    if (!decision.allowed) return false;

    const policy = await this.settings.passwordAccessPolicy();
    const memberships =
      creator.role === 'SUPER_ADMIN'
        ? []
        : await this.permissions.loadMemberships(creator.id, { fresh: true });
    const passwordAccess = resolvePasswordAccessScope(principal, policy, memberships);
    return canReadPassword(
      { id: creator.id, role: creator.role, passwordAccess },
      {
        companyId: link.companyId,
        visibleToClients: password.visibleToClients,
        restrictedToUserIds: password.restrictedToUserIds,
      },
    );
  }

  /**
   * Consumes one view and returns its number, or null when no view could be
   * taken. Runs on the caller's transaction. The conditional `updateMany`
   * holds the row lock until commit, so the read-back sees exactly this
   * call's count, and `consumedAt` is set when the last view is used.
   */
  private async consumeView(
    tx: Db,
    linkId: string,
    maxViews: number,
  ): Promise<number | null> {
    const now = new Date();
    const { count } = await tx.passwordShareLink.updateMany({
      where: {
        id: linkId,
        kind: 'SHARE',
        revokedAt: null,
        expiresAt: { gt: now },
        viewCount: { lt: maxViews },
      },
      data: { viewCount: { increment: 1 } },
    });
    if (count === 0) return null;
    const row = await tx.passwordShareLink.findUniqueOrThrow({
      where: { id: linkId },
      select: { viewCount: true },
    });
    if (row.viewCount >= maxViews) {
      await tx.passwordShareLink.updateMany({
        where: { id: linkId, consumedAt: null },
        data: { consumedAt: now },
      });
    }
    return row.viewCount;
  }

  /**
   * Tells the creator a customer submitted details. Text only, no values,
   * and only when SMTP is configured: any failure is logged without content
   * and never reaches the customer.
   */
  private async notifyCreator(link: {
    createdById: string;
    password: { name: string };
  }): Promise<void> {
    try {
      const creator = await this.prisma.user.findUnique({
        where: { id: link.createdById },
        select: { email: true, isActive: true },
      });
      if (!creator?.isActive) return;
      await this.email.send({
        to: creator.email,
        subject: 'Customer submitted details',
        text: `A customer submitted details for "${link.password.name}" through the request link you created. Nothing has been changed yet: open the password in Weavestream to review them, then accept or reject.`,
      });
    } catch (err) {
      if (err instanceof EmailNotConfiguredError) return;
      this.logger.warn(`Could not email the link creator: ${(err as Error).name}`);
    }
  }

  // ------------------------------------------------------------------

  private toSummary(
    row: LinkWithCreator,
    ctx: { switchOn: boolean; passwordArchived: boolean },
  ): PasswordLinkSummary {
    return {
      id: row.id,
      kind: row.kind,
      fields: row.fields as PasswordRequestField[],
      message: row.message,
      expiresAt: row.expiresAt.toISOString(),
      maxViews: row.maxViews,
      viewCount: row.viewCount,
      createdBy: { id: row.creator.id, name: row.creator.name },
      createdAt: row.createdAt.toISOString(),
      revokedAt: row.revokedAt?.toISOString() ?? null,
      consumedAt: row.consumedAt?.toISOString() ?? null,
      status: linkStatus(row, ctx),
    };
  }
}

/**
 * Derived state. Precedence: revoked, used, expired, then `disabled` (the
 * instance switch is off or the password is archived), else active.
 */
export function linkStatus(
  row: Pick<PasswordShareLink, 'revokedAt' | 'consumedAt' | 'expiresAt' | 'viewCount' | 'maxViews'>,
  ctx: { switchOn: boolean; passwordArchived: boolean },
  now: Date = new Date(),
): PasswordLinkStatus {
  if (row.revokedAt) return 'revoked';
  if (row.consumedAt || row.viewCount >= row.maxViews) return 'used';
  if (row.expiresAt.getTime() <= now.getTime()) return 'expired';
  if (!ctx.switchOn || ctx.passwordArchived) return 'disabled';
  return 'active';
}
