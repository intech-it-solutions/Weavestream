// SPDX-License-Identifier: AGPL-3.0-or-later

import express from 'express';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { MAX_HTML_SOURCE } from '@weavestream/shared';
import { Logger } from '@nestjs/common';
import { describeError } from './describe-error.js';
import { isInternalListenerRequest } from './internal-listener.js';
import { DELEGATION_PREFIX } from '../mcp/mcp-delegation.service.js';

/**
 * JSON body limit for the two article WRITE routes only (create and
 * update). An html article may carry up to `MAX_HTML_SOURCE` (8 MB) of
 * source, and JSON string escaping can roughly double that (`"` and `\`
 * become two characters each), so these routes accept 18 MB; every other
 * route keeps the global 2 MB limit set in `main.ts`. The service still
 * refuses anything over the 8 MB source cap, and the structural
 * pre-scan (`checkArticleHtmlLimits`) runs before the sanitiser.
 */
export const ARTICLE_WRITE_BODY_LIMIT_BYTES = Math.ceil(MAX_HTML_SOURCE * 2.25);

/** `POST /api/v1/companies/:companyId/articles` and `PATCH .../articles/:id`. */
const ARTICLE_COLLECTION_RE = /^\/api\/v1\/companies\/[^/]+\/articles\/?$/;
const ARTICLE_ITEM_RE = /^\/api\/v1\/companies\/[^/]+\/articles\/[^/]+\/?$/;

export function isArticleWriteRoute(method: string, path: string): boolean {
  if (method === 'POST') return ARTICLE_COLLECTION_RE.test(path);
  if (method === 'PATCH') return ARTICLE_ITEM_RE.test(path);
  return false;
}

export interface ArticleWriteBodyParserOptions {
  /**
   * Signed cookie names `AuthGuard` reads: the access cookie and the
   * session (refresh) cookie, from `cookieNames(env)`.
   */
  credentialCookies: readonly string[];
  /**
   * True only when the presented API key (`ws_...`) is a real, live key.
   * Without it, or when it throws, an API-key request stays on the
   * global 2 MB parser.
   */
  verifyApiKey?: (token: string) => Promise<boolean>;
}

/** The bearer token of an `Authorization: Bearer` header, or undefined. */
function bearerOf(req: Request): string | undefined {
  const header = req.headers.authorization;
  if (typeof header !== 'string') return undefined;
  const [scheme, ...rest] = header.split(' ');
  if (scheme?.toLowerCase() !== 'bearer') return undefined;
  const value = rest.join(' ').trim();
  return value === '' ? undefined : value;
}

/**
 * CHEAP PRE-FILTER, NOT AUTHENTICATION. True when the request carries a
 * signature-valid signed access/session cookie (cookie-parser has already
 * checked the HMAC, so a made-up cookie value does not count). Nothing is
 * verified against the database; `AuthGuard` still decides. An
 * `Authorization` header never counts here: it must be verified
 * ({@link hasVerifiedBearer}) before the large parser may open.
 */
export function hasCredentialShape(req: Request, credentialCookies: readonly string[]): boolean {
  const signed = (req.signedCookies ?? {}) as Record<string, unknown>;
  return credentialCookies.some((name) => typeof signed[name] === 'string' && signed[name] !== '');
}

/**
 * True when the request's bearer token is proven, not merely shaped like
 * one. A delegation handle (`wsd_`) is only ever valid on the internal
 * listener (`AuthGuard` refuses it elsewhere), so it counts only there. An
 * API key (`ws_`) is checked with the same indexed single-row lookup
 * `AuthGuard` runs for every request carrying that header.
 */
async function hasVerifiedBearer(
  req: Request,
  verifyApiKey: ((token: string) => Promise<boolean>) | undefined,
): Promise<boolean> {
  const token = bearerOf(req);
  if (token === undefined) return false;
  if (token.startsWith(DELEGATION_PREFIX)) return isInternalListenerRequest(req);
  if (token.startsWith('ws_') && verifyApiKey) return verifyApiKey(token);
  return false;
}

/**
 * Must be registered AFTER cookie-parser and BEFORE the global JSON
 * parser. Once this parser has consumed a request body the global one
 * sees a finished request and skips it, so the larger limit applies only
 * to article writes with a signed cookie or a verified bearer; everything
 * else falls through to the 2 MB parser.
 */
export function articleWriteBodyParser(options: ArticleWriteBodyParserOptions): RequestHandler {
  const parse = express.json({ limit: ARTICLE_WRITE_BODY_LIMIT_BYTES });
  const logger = new Logger('ArticleWriteBodyParser');
  return (req: Request, res: Response, next: NextFunction) => {
    if (!isArticleWriteRoute(req.method, req.path)) {
      next();
      return;
    }
    if (hasCredentialShape(req, options.credentialCookies)) {
      parse(req, res, next);
      return;
    }
    hasVerifiedBearer(req, options.verifyApiKey).then(
      (verified) => {
        if (verified) parse(req, res, next);
        else next();
      },
      (err: unknown) => {
        logger.warn(`API key check failed, using the 2 MB body limit: ${describeError(err)}`);
        next();
      },
    );
  };
}
