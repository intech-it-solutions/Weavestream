// SPDX-License-Identifier: AGPL-3.0-or-later

import express from 'express';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { MAX_HTML_SOURCE } from '@weavestream/shared';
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
}

/**
 * CHEAP PRE-FILTER, NOT AUTHENTICATION. True when the request carries a
 * credential of a shape `AuthGuard` would try: a signature-valid signed
 * access/session cookie (cookie-parser has already checked the HMAC, so
 * a made-up cookie value does not count), or `Authorization: Bearer`
 * with an API key (`ws_`) or MCP delegation handle (`wsd_`). Nothing is
 * verified against the database here; the guard still decides. Its only
 * job is that an anonymous request can no longer make the API read an
 * 18 MB body before it is turned away; such a request gets the global
 * 2 MB parser instead.
 */
export function hasCredentialShape(req: Request, credentialCookies: readonly string[]): boolean {
  const signed = (req.signedCookies ?? {}) as Record<string, unknown>;
  if (credentialCookies.some((name) => typeof signed[name] === 'string' && signed[name] !== '')) {
    return true;
  }
  const header = req.headers.authorization;
  if (typeof header !== 'string') return false;
  const [scheme, ...rest] = header.split(' ');
  if (scheme?.toLowerCase() !== 'bearer') return false;
  const value = rest.join(' ').trim();
  return value.startsWith('ws_') || value.startsWith(DELEGATION_PREFIX);
}

/**
 * Must be registered AFTER cookie-parser and BEFORE the global JSON
 * parser. Once this parser has consumed a request body the global one
 * sees a finished request and skips it, so the larger limit applies to
 * credentialed article writes alone; everything else falls through to
 * the 2 MB parser.
 */
export function articleWriteBodyParser(options: ArticleWriteBodyParserOptions): RequestHandler {
  const parse = express.json({ limit: ARTICLE_WRITE_BODY_LIMIT_BYTES });
  return (req: Request, res: Response, next: NextFunction) => {
    if (
      !isArticleWriteRoute(req.method, req.path) ||
      !hasCredentialShape(req, options.credentialCookies)
    ) {
      next();
      return;
    }
    parse(req, res, next);
  };
}
