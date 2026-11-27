import {
  Body,
  Controller,
  Delete,
  Get,
  Header,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Req,
} from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import type { Request } from 'express';
import {
  createPasswordLinkSchema,
  publicPasswordLinkTokenBodySchema,
  submitPasswordLinkBodySchema,
  type CreatePasswordLinkInput,
  type PublicPasswordLinkTokenBody,
  type SubmitPasswordLinkBody,
} from '@weavestream/shared';
import { CurrentUser, type AuthedUser } from '../common/current-user.decorator.js';
import { Public, SkipCsrf } from '../common/public.decorator.js';
import { ZodBody } from '../common/zod-validation.pipe.js';
import { requestMetaOf as meta } from '../common/request-meta.js';
import { InteractiveOnly } from '../auth/interactive-only.decorator.js';
import { VaultReveal } from '../auth/vault-reveal.decorator.js';
import { RequirePermission } from '../rbac/require-permission.decorator.js';
import { PasswordLinksService } from './password-links.service.js';
import { PasswordSubmissionsService } from './password-submissions.service.js';

/**
 * Staff side of password share and request links:
 * `/v1/companies/:companyId/passwords/:id/share-links`.
 *
 * Authenticated, company-scoped and interactive only: an API key can never
 * mint a link, because a link is a way to hand out a credential. The route
 * requires `password.read`; the kind-specific permission (`password.reveal`
 * for a share link, `password.write` for a request link) depends on the body
 * and is checked in `PasswordLinksService`, as is the per-password allow-list.
 */
@Controller({ path: 'companies/:companyId/passwords/:id/share-links', version: '1' })
export class PasswordLinksController {
  constructor(private readonly links: PasswordLinksService) {}

  @Post()
  @InteractiveOnly()
  @Throttle({ global: { limit: 20, ttl: 60_000 } })
  @RequirePermission('password.read', { companyIdFrom: 'params.companyId' })
  async create(
    @CurrentUser() actor: AuthedUser,
    @Param('companyId', new ParseUUIDPipe()) companyId: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body(new ZodBody(createPasswordLinkSchema)) dto: CreatePasswordLinkInput,
    @Req() req: Request,
  ) {
    return this.links.create(actor, companyId, id, dto, meta(req));
  }

  @Get()
  @InteractiveOnly()
  @RequirePermission('password.read', { companyIdFrom: 'params.companyId' })
  async list(
    @CurrentUser() actor: AuthedUser,
    @Param('companyId', new ParseUUIDPipe()) companyId: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    return this.links.list(actor, companyId, id);
  }

  @Delete(':linkId')
  @HttpCode(HttpStatus.OK)
  @InteractiveOnly()
  @RequirePermission('password.read', { companyIdFrom: 'params.companyId' })
  async revoke(
    @CurrentUser() actor: AuthedUser,
    @Param('companyId', new ParseUUIDPipe()) companyId: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Param('linkId', new ParseUUIDPipe()) linkId: string,
    @Req() req: Request,
  ) {
    return this.links.revoke(actor, companyId, id, linkId, meta(req));
  }
}

/**
 * Anonymous side: `/v1/public/password-links/{lookup,reveal,submit}`. The
 * token is the only credential and travels in the JSON BODY: never in a path
 * or query string, so no access log, proxy log or error report can record
 * it. The web pages read it from the URL fragment (`/s#<token>`), which a
 * browser never sends. Every dead link answers with the same 404
 * `LinkUnavailable`. Responses are never cached or indexed, and never send a
 * referrer. Rate-limited per IP.
 *
 * `@SkipCsrf()`: there is no cookie authority to protect. The caller has no
 * session, the token is a bearer secret the attacker would already need to
 * hold, and the web pages call this server-to-server (like `accept-invite`).
 * Throttling and the single-use / limited-view consume are the abuse controls.
 */
@Controller({ path: 'public/password-links', version: '1' })
export class PublicPasswordLinksController {
  constructor(private readonly links: PasswordLinksService) {}

  @Public()
  @SkipCsrf()
  @Throttle({ global: { limit: 30, ttl: 60_000 } })
  @Header('Cache-Control', 'no-store')
  @Header('X-Robots-Tag', 'noindex, nofollow')
  @Header('Referrer-Policy', 'no-referrer')
  @Post('lookup')
  @HttpCode(HttpStatus.OK)
  async lookup(@Body(new ZodBody(publicPasswordLinkTokenBodySchema)) body: PublicPasswordLinkTokenBody) {
    return this.links.publicMeta(body.token);
  }

  @Public()
  @SkipCsrf()
  @Throttle({ global: { limit: 10, ttl: 60_000 } })
  @Header('Cache-Control', 'no-store')
  @Header('X-Robots-Tag', 'noindex, nofollow')
  @Header('Referrer-Policy', 'no-referrer')
  @Post('reveal')
  @HttpCode(HttpStatus.OK)
  async reveal(
    @Body(new ZodBody(publicPasswordLinkTokenBodySchema)) body: PublicPasswordLinkTokenBody,
    @Req() req: Request,
  ) {
    return this.links.publicReveal(body.token, meta(req));
  }

  @Public()
  @SkipCsrf()
  @Throttle({ global: { limit: 10, ttl: 60_000 } })
  @Header('Cache-Control', 'no-store')
  @Header('X-Robots-Tag', 'noindex, nofollow')
  @Header('Referrer-Policy', 'no-referrer')
  @Post('submit')
  @HttpCode(HttpStatus.OK)
  async submit(
    @Body(new ZodBody(submitPasswordLinkBodySchema)) body: SubmitPasswordLinkBody,
    @Req() req: Request,
  ) {
    return this.links.publicSubmit(body, meta(req));
  }
}

/**
 * Staff review queue for what customers sent through request links:
 * `/v1/companies/:companyId/passwords/:id/submissions`. Authenticated,
 * company-scoped and interactive only. The route permission is the minimum;
 * the service also applies the password's allow-list on every call.
 */
@Controller({ path: 'companies/:companyId/passwords/:id/submissions', version: '1' })
export class PasswordSubmissionsController {
  constructor(private readonly submissions: PasswordSubmissionsService) {}

  // password.write, like the request links this queue belongs to: staff who
  // cannot make a request link have no reason to see what came back.
  @Get()
  @InteractiveOnly()
  @RequirePermission('password.write', { companyIdFrom: 'params.companyId' })
  async list(
    @CurrentUser() actor: AuthedUser,
    @Param('companyId', new ParseUUIDPipe()) companyId: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    return this.submissions.list(actor, companyId, id);
  }

  /** Decrypts what the customer sent, for staff to check. Audited. */
  @Post(':submissionId/reveal')
  @InteractiveOnly()
  // Decrypts a stored credential: denied to API keys unless the key was
  // minted with `allowPasswordReveal`. See VaultReveal.
  @VaultReveal()
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle({ global: { limit: 30, ttl: 60_000 } })
  @RequirePermission('password.reveal', { companyIdFrom: 'params.companyId' })
  async reveal(
    @CurrentUser() actor: AuthedUser,
    @Param('companyId', new ParseUUIDPipe()) companyId: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Param('submissionId', new ParseUUIDPipe()) submissionId: string,
    @Req() req: Request,
  ) {
    return this.submissions.reveal(actor, companyId, id, submissionId, meta(req));
  }

  @Post(':submissionId/accept')
  @InteractiveOnly()
  @HttpCode(HttpStatus.OK)
  @Throttle({ global: { limit: 30, ttl: 60_000 } })
  @RequirePermission('password.write', { companyIdFrom: 'params.companyId' })
  async accept(
    @CurrentUser() actor: AuthedUser,
    @Param('companyId', new ParseUUIDPipe()) companyId: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Param('submissionId', new ParseUUIDPipe()) submissionId: string,
    @Req() req: Request,
  ) {
    return this.submissions.accept(actor, companyId, id, submissionId, meta(req));
  }

  @Post(':submissionId/reject')
  @InteractiveOnly()
  @HttpCode(HttpStatus.OK)
  @Throttle({ global: { limit: 30, ttl: 60_000 } })
  @RequirePermission('password.write', { companyIdFrom: 'params.companyId' })
  async reject(
    @CurrentUser() actor: AuthedUser,
    @Param('companyId', new ParseUUIDPipe()) companyId: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Param('submissionId', new ParseUUIDPipe()) submissionId: string,
    @Req() req: Request,
  ) {
    return this.submissions.reject(actor, companyId, id, submissionId, meta(req));
  }
}
