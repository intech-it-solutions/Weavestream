/**
 * Which request paths carry (or answer for) a password share/request link
 * token, so the proxy can keep them out of Referer headers and caches.
 *
 * Kept free of `next/server` so it can be unit-tested; `proxy.ts` cannot.
 */

/** The share (`/s`) and request (`/r`) pages. Exact-or-slash: never `/settings`. */
export function isPasswordLinkPagePath(pathname: string): boolean {
  return (
    pathname === '/s' ||
    pathname === '/r' ||
    pathname.startsWith('/s/') ||
    pathname.startsWith('/r/')
  );
}

// The public API the pages call, through the web tier's `/api/*` proxy.
// Case-insensitive and tolerant of repeated slashes, like the API's router.
const PUBLIC_LINK_API = /^\/+api\/+v\d+\/+public\/+password-links(?:\/|$)/i;

/** `/api/v1/public/password-links/*`: lookup, reveal and submit responses. */
export function isPasswordLinkApiPath(pathname: string): boolean {
  return PUBLIC_LINK_API.test(pathname);
}

/** Pages and API calls whose responses get `no-referrer` + `no-store`. */
export function isPasswordLinkPath(pathname: string): boolean {
  return isPasswordLinkPagePath(pathname) || isPasswordLinkApiPath(pathname);
}
