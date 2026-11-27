import {
  BadRequestException,
  ForbiddenException,
  Injectable,
  Logger,
  NotFoundException,
} from '@nestjs/common';
import type { PasswordShareLink, PasswordShareLinkKind as DbKind } from '@prisma/client';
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
  type SubmitPasswordLinkInput,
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
import { linkUnavailable } from './password-link-errors.js';

const TOKEN_BYTES = 32;
const HOUR_MS = 60 * 60 * 1000;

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

    const base = this.env.values.APP_URL.replace(/\/$/, '');
    const prefix = kind === 'SHARE' ? 's' : 'r';
    return {
      link: this.toSummary(row, { switchOn: true, passwordArchived: false }),
      url: `${base}/${prefix}/${token}`,
    };
  }

  async list(
    actor: AuthedUser,
    companyId: string,
    passwordId: string,
  ): Promise<PasswordLinkListResponse> {
    const target = await this.passwords.loadForShareLink(actor, companyId, passwordId);
    const switchOn = await this.settings.passwordShareLinksEnabled();
    const rows = await this.prisma.passwordShareLink.findMany({
      where: { companyId, passwordId },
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

  /** Metadata only. Never consumes a view and never returns a secret. */
  async publicMeta(token: string): Promise<PublicPasswordLinkMeta> {
    const link = await this.findUsable(token);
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
    const link = await this.findUsable(token);
    if (link.kind !== 'SHARE') throw linkUnavailable();

    // Consume one view atomically. Two concurrent reveals of the last view
    // cannot both win: the conditional update matches at most once.
    const viewNumber = await this.consumeView(link.id, link.maxViews);
    if (viewNumber === null) throw linkUnavailable();

    const revealed = await this.passwords.revealForShareLink(
      link.companyId,
      link.passwordId,
      link.fields as PasswordShareField[],
    );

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

  async publicSubmit(
    token: string,
    input: SubmitPasswordLinkInput,
    meta: AuditMeta,
  ): Promise<SubmitPasswordLinkResponse> {
    const link = await this.findUsable(token);
    if (link.kind !== 'REQUEST') throw linkUnavailable();

    // Consumes the link in the same transaction as the write.
    const { changedFields } = await this.passwords.applyLinkSubmission(link, input, meta);

    await this.audit.log({
      actorId: null,
      action: AUDIT_ACTIONS.password.shareLinkSubmitted,
      entityType: 'Password',
      entityId: link.passwordId,
      companyId: link.companyId,
      ip: meta.ip,
      userAgent: meta.userAgent,
      before: null,
      after: { linkId: link.id, changedFields, ip: meta.ip },
    });

    await this.notifyCreator(link);
    // Never echo the input back.
    return { ok: true };
  }

  /**
   * Looks a token up by its hash and applies every availability rule. All
   * failures are the same 404 so a caller learns nothing about why.
   */
  private async findUsable(token: string) {
    // Bound the work for junk input; a real token is 43 base64url chars.
    if (typeof token !== 'string' || token.length < 20 || token.length > 128) {
      throw linkUnavailable();
    }
    const link = await this.prisma.passwordShareLink.findUnique({
      where: { tokenHash: PasswordLinksService.hashToken(token) },
      include: {
        password: { select: { name: true, archivedAt: true } },
        creator: { select: { isActive: true } },
      },
    });
    if (!link) throw linkUnavailable();
    if (link.revokedAt !== null) throw linkUnavailable();
    if (link.expiresAt.getTime() <= Date.now()) throw linkUnavailable();
    if (link.viewCount >= link.maxViews) throw linkUnavailable();
    if (link.password.archivedAt !== null) throw linkUnavailable();
    // A deactivated creator can no longer authorise access.
    if (!link.creator.isActive) throw linkUnavailable();
    if (!(await this.settings.passwordShareLinksEnabled())) throw linkUnavailable();
    return link;
  }

  /**
   * Consumes one view in a single transaction and returns its number, or
   * null when no view could be taken. The conditional `updateMany` holds the
   * row lock until commit, so the read-back in the same transaction sees
   * exactly this call's count, and `consumedAt` is set when the last view
   * is used.
   */
  private async consumeView(linkId: string, maxViews: number): Promise<number | null> {
    return this.prisma.$transaction(async (tx) => {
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
    });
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
        text: `A customer submitted details for "${link.password.name}" through the request link you created. Open the password in Weavestream to review them. The previous values remain available in its version history.`,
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
