import { stripTrailingSlashes } from '@weavestream/shared';

/**
 * Keeps a link token (a password share/request link, an account invite /
 * setup link) out of anything that records a request path (access log, error log, the problem body's `instance`, the
 * rate-limit and IP-block audit rows).
 *
 * The API takes these tokens in a JSON body only, so a token should never be
 * in a path at all. This is defence in depth for the case where one gets
 * there anyway: an old bookmark, a mistyped client, a scanner replaying a
 * leaked URL shape. Every segment after `/public/password-links/` that is
 * not one of the three real route names is replaced, and the query string of
 * such a request is dropped (a token could be sent there too).
 *
 * Invite and setup links DO carry their token in a path: the API route
 * `GET /auth/invite/:token` and the web page `/setup/:token`. Those have no
 * sub-routes, so every segment after the prefix is the token. The web page
 * path reaches the API too: the web tier reports the path of a request an IP
 * rule blocked, and that is stored in an audit row. `/setup` is only matched
 * at the start of the path, so `/mfa/setup` and `/auth/mfa/setup` are not.
 */
export const PUBLIC_LINK_PATH_PLACEHOLDER = '[redacted]';

interface LinkRule {
  prefix: RegExp;
  /** The only segments after the prefix that are routes, not tokens. */
  routes: ReadonlySet<string>;
}

// Case-insensitive (Express routes case-insensitively by default) and
// tolerant of repeated slashes. These run on the target of EVERY request,
// before sign-in, so they must stay linear: the unanchored rules start at a
// single `/` (the last of any run in front of the word). A leading `\/+`
// would be retried from every slash of a long run, which is quadratic; only
// the END of the match is used, so the shorter start changes nothing.
//
// Single sign-on carries the code and state, and the page to return to, in
// the query string: the path alone is recorded. Same shape as the rules
// below, so it is linear too (measured: the `\/+` form took about 3.7 s on
// 64 KB of slashes).
const SSO_PREFIX = /\/auth\/+sso(?=\/|$)/i;

const LINK_RULES: readonly LinkRule[] = [
  {
    prefix: /\/public\/+password-links(?=\/|$)/i,
    routes: new Set(['lookup', 'reveal', 'submit']),
  },
  { prefix: /\/auth\/+invite(?=\/|$)/i, routes: new Set() },
  { prefix: /^\/+setup(?=\/|$)/i, routes: new Set() },
];

function decodeOnce(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    // Not valid percent-encoding: match against the raw text instead.
    return value;
  }
}

/** `s` without its leading and trailing slashes, by character scan (linear). */
function trimSlashes(s: string): string {
  let start = 0;
  while (start < s.length && s.charCodeAt(start) === 0x2f) start += 1;
  return stripTrailingSlashes(s.slice(start));
}

function locate(
  pathPart: string,
): { candidate: string; rule: LinkRule; match: RegExpExecArray } | null {
  for (const rule of LINK_RULES) {
    // Match on the decoded form so `%2F` or `%70ublic` cannot hide the prefix.
    const candidate = rule.prefix.test(pathPart) ? pathPart : decodeOnce(pathPart);
    const match = rule.prefix.exec(candidate);
    if (match) return { candidate, rule, match };
  }
  return null;
}

/**
 * Returns the request target with any link token, and the query of a single
 * sign-on request, removed. Any other target is returned unchanged.
 */
export function redactPublicLinkPath<T extends string | undefined>(target: T): T {
  if (typeof target !== 'string') return target;
  const pathPart = target.split(/[?#]/, 1)[0] ?? '';
  if (SSO_PREFIX.test(pathPart)) return pathPart as T;
  const found = locate(pathPart);
  if (!found) return target;
  const { candidate, rule, match } = found;

  const head = candidate.slice(0, match.index + match[0].length);
  const rest = candidate.slice(match.index + match[0].length);
  const route = trimSlashes(rest);
  if (route === '') return head as T;
  if (rule.routes.has(route.toLowerCase())) return `${head}/${route}` as T;
  return `${head}/${PUBLIC_LINK_PATH_PLACEHOLDER}` as T;
}

/**
 * True for a request whose body must never be recorded. Used by anything
 * that would otherwise capture a body.
 */
export function isPublicLinkPath(target: string | undefined): boolean {
  if (typeof target !== 'string') return false;
  return locate(target.split(/[?#]/, 1)[0] ?? '') !== null;
}
