/**
 * Keeps a password share/request link token out of anything that records a
 * request path (access log, error log, the problem body's `instance`, the
 * rate-limit and IP-block audit rows).
 *
 * The API takes these tokens in a JSON body only, so a token should never be
 * in a path at all. This is defence in depth for the case where one gets
 * there anyway: an old bookmark, a mistyped client, a scanner replaying a
 * leaked URL shape. Every segment after `/public/password-links/` that is
 * not one of the three real route names is replaced, and the query string of
 * such a request is dropped (a token could be sent there too).
 */
export const PUBLIC_LINK_PATH_PLACEHOLDER = '[redacted]';

/** The only routes under `public/password-links`. Anything else is suspect. */
const PUBLIC_LINK_ROUTES: ReadonlySet<string> = new Set(['lookup', 'reveal', 'submit']);

// Case-insensitive (Express routes case-insensitively by default) and
// tolerant of repeated slashes.
const PUBLIC_LINK_PREFIX = /\/+public\/+password-links(?=\/|$)/i;

function decodeOnce(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    // Not valid percent-encoding: match against the raw text instead.
    return value;
  }
}

/**
 * Returns the request target with any public-link token removed. Targets
 * that are not under `/public/password-links` are returned unchanged.
 */
export function redactPublicLinkPath<T extends string | undefined>(target: T): T {
  if (typeof target !== 'string') return target;
  const pathPart = target.split(/[?#]/, 1)[0] ?? '';
  // Match on the decoded form so `%2F` or `%70ublic` cannot hide the prefix.
  const candidate = PUBLIC_LINK_PREFIX.test(pathPart) ? pathPart : decodeOnce(pathPart);
  const match = PUBLIC_LINK_PREFIX.exec(candidate);
  if (!match) return target;

  const head = candidate.slice(0, match.index + match[0].length);
  const rest = candidate.slice(match.index + match[0].length);
  const route = rest.replace(/^\/+|\/+$/g, '');
  if (route === '') return head as T;
  if (PUBLIC_LINK_ROUTES.has(route.toLowerCase())) return `${head}/${route}` as T;
  return `${head}/${PUBLIC_LINK_PATH_PLACEHOLDER}` as T;
}

/**
 * True for a request whose body must never be recorded. Used by anything
 * that would otherwise capture a body.
 */
export function isPublicLinkPath(target: string | undefined): boolean {
  if (typeof target !== 'string') return false;
  const pathPart = target.split(/[?#]/, 1)[0] ?? '';
  return PUBLIC_LINK_PREFIX.test(pathPart) || PUBLIC_LINK_PREFIX.test(decodeOnce(pathPart));
}
