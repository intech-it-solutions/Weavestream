/**
 * Content-Security-Policy construction for every response `proxy.ts`
 * serves.
 *
 * Extracted from `proxy.ts` so it is unit-testable: that module imports
 * `NextResponse` as a runtime value, which drags `next/server` into any
 * spec that touches it. This file imports nothing, which is the same
 * reason `api-proxy.ts` is testable while `proxy.ts` is not (see the note
 * in `client-ip.spec.ts`). Before this split, no test asserted the CSP
 * header string at all — a header that silently regresses.
 *
 * Two policies, chosen by path. See `buildCsp`.
 *
 * Its one import is the shared article-HTML allowlist (plain data, no
 * framework code), so the iframe hosts in `frame-src` are the same list
 * the sanitizers accept and cannot drift from it.
 */
import { ARTICLE_HTML_ALLOWLIST } from '@weavestream/shared';

/**
 * `frame-src` for article html mode: exactly the video hosts the shared
 * allowlist keeps iframes for, https only. Nothing else in either app
 * frames content, so `'self'` (the previous implicit value via
 * `default-src`) is not carried over. The sanitizers pin the same path
 * (`/embed/`, `/video/`) and force a sandbox and a referrer policy on
 * every iframe.
 */
export const ARTICLE_FRAME_SRC = [
  'frame-src',
  // Host + path prefix, so the browser enforces the path too. Never
  // 'self': an allowlisted embed must never be same-origin with the app,
  // or its sandbox (allow-scripts allow-same-origin) would be void.
  ...ARTICLE_HTML_ALLOWLIST.iframeSources.map((s) => `https://${s.host}${s.pathPrefix}`),
].join(' ');

/**
 * `img-src` for both apps: same-origin plus inline `data:` images. The
 * article sanitizers narrow `data:` to base64 png/jpeg/gif/webp.
 */
export const ARTICLE_IMG_SRC = "img-src 'self' data:";

/**
 * True for the mobile PWA's own routes.
 *
 * The exact-or-slash form is load-bearing. A bare `startsWith('/m')`
 * would also match `/me`, `/me/*`, `/mfa/*`, and `/manifest.webmanifest`,
 * silently serving those Next-rendered pages the nonce-less policy below
 * — which strips `'strict-dynamic'` and breaks Next's own bootstrap.
 */
export function isMobileAppPath(pathname: string): boolean {
  return pathname === '/m' || pathname.startsWith('/m/');
}

export interface CspOptions {
  pathname: string;
  /** Per-request nonce. Unused by the `/m` branch, which has no inline script. */
  nonce: string;
  isDev: boolean;
  isHttps: boolean;
}

export function buildCsp({
  pathname,
  nonce,
  isDev,
  isHttps,
}: CspOptions): string {
  const directives = isMobileAppPath(pathname)
    ? mobileDirectives()
    : desktopDirectives(nonce, isDev);

  // HSTS + upgrade-insecure-requests only make sense when the current
  // request was actually HTTPS. On plain http://localhost:3000 both would
  // force the browser to try TLS on a port that isn't serving it.
  return [...directives, ...(isHttps ? ['upgrade-insecure-requests'] : [])].join(
    '; ',
  );
}

/**
 * The main app: Next.js injects the per-request nonce into its own
 * bootstrap when it sees `strict-dynamic`, and everything else loads
 * transitively from there.
 */
function desktopDirectives(nonce: string, isDev: boolean): string[] {
  // Next.js dev server (webpack HMR + React Refresh) relies on eval() to
  // hot-swap modules. Permit it in development only; production CSP stays
  // strict (nonce + strict-dynamic, no unsafe-eval).
  const scriptSrc = isDev
    ? `script-src 'self' 'nonce-${nonce}' 'strict-dynamic' 'unsafe-eval'`
    : `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`;

  // Dev also needs websocket access for HMR; production keeps connect-src tight.
  const connectSrc = ['connect-src', "'self'", ...(isDev ? ['ws:', 'wss:'] : [])].join(
    ' ',
  );

  // Every thumbnail, attachment, logo, and export PDF is streamed
  // through the API (`/uploads/:id/image`, `/export/job/:id/download`).
  // That keeps the CSP same-origin only, and means a single reverse-
  // proxy entry covers the whole app.
  //
  // data: is allowed for ONE consumer: article html mode, whose authors
  // paste documents with inline images. Both article sanitizers keep an
  // image `src` only when it is a relative / same-origin path or
  // `data:image/(png|jpeg|gif|webp);base64` (no svg, never http(s) or
  // protocol-relative), capped at 2 MB, so this is the narrowest scheme
  // that renders them. Still no blob:, and no remote hosts: a remote
  // image would be a read beacon. The data: URLs in icon.tsx /
  // apple-icon.tsx are consumed server-side by Satori and need nothing.
  //
  // The MFA enrolment QR did not need a scheme: `/auth/mfa/enroll`
  // returns an SVG path and `mfa-setup-client.tsx` inlines it as `<svg>`,
  // which is not an image fetch and so is not governed by this directive.
  // A blocked `<img src="data:…">` fails silently, with an empty frame and
  // one console violation, so csp.spec.ts pins the exact value.
  const imgSrc = ARTICLE_IMG_SRC;

  // style-src keeps 'unsafe-inline': Next.js streams inline <style> tags for
  // CSS-in-JS/fonts and React `style=` attributes need style-src-attr
  // 'unsafe-inline' regardless. With script-src locked to nonce +
  // strict-dynamic, style injection alone is not an XSS vector (worst case is
  // exfiltration-via-CSS, which requires an HTML-injection primitive that the
  // script policy already contains). Revisit if Next.js ships nonce'd styles.
  //
  // It now has a second, named dependent: Mermaid diagrams insert a <style>
  // element inside each rendered SVG and emit inline `style=` attributes
  // throughout, with no nonce hook. Tightening this would render every
  // diagram unstyled rather than failing loudly, so csp.spec.ts pins it.
  // The diagram CSS itself is gated separately — see `sanitizeDiagramSvg`
  // in `packages/shared`, which rejects @import, external url() and
  // :host/:host-context before any of it reaches the DOM.
  return [
    "default-src 'self'",
    scriptSrc,
    "style-src 'self' 'unsafe-inline'",
    imgSrc,
    connectSrc,
    ARTICLE_FRAME_SRC,
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ];
}

/**
 * The `/m` PWA: a static Vite bundle served out of `public/m/`, with an
 * HTML shell that carries no nonce.
 *
 * **Why this cannot just reuse the desktop policy.** Under CSP Level 3,
 * `'strict-dynamic'` causes `'self'`, host-sources, and scheme-sources to
 * be *ignored*. Next injects its nonce into its own bootstrap, but a
 * static `index.html` gets none, so its
 * `<script type="module" src="/m/assets/index-<hash>.js">` matches nothing
 * in the policy and is blocked — blank page, one console violation, no
 * other symptom. The same fallback chain would block
 * `navigator.serviceWorker.register()`, so the PWA's offline shell and
 * installability would fail too.
 *
 * **Be honest about the trade.** Dropping `'strict-dynamic'` is a genuine
 * loosening, not a wash: nonce + strict-dynamic trusts only the nonced
 * script and what it transitively loads, whereas bare `'self'` trusts any
 * same-origin script URL. This branch's `script-src` is therefore *weaker*
 * than the desktop's. That is the unavoidable cost of a static bundle with
 * no per-request nonce to inject. What limits it: no inline execution is
 * permitted, and the only same-origin scripts under `/m` are first-party
 * build output with content-hashed filenames.
 *
 * Paired build requirement: Vite must run with
 * `build.modulePreload: { polyfill: false }`. Vite otherwise injects a
 * small *inline* module-preload polyfill that `script-src 'self'`
 * correctly rejects. Do not "fix" that by adding `'unsafe-inline'`.
 */
function mobileDirectives(): string[] {
  return [
    "default-src 'self'",
    // No nonce, no strict-dynamic, and deliberately no 'unsafe-inline'.
    "script-src 'self'",
    // Stated explicitly rather than left to the `child-src → script-src →
    // default-src` fallback chain, where browser behaviour has historically
    // varied. Phase 3 registers a service worker; this is what keeps that
    // from being blocked.
    "worker-src 'self'",
    // `manifest-src` falls back straight to `default-src` ('self'), so this
    // is clarity for the next reader rather than a functional necessity.
    "manifest-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    // 'self' plus data: for the article html reader's inline images (the
    // same narrow rule as desktop; see `ARTICLE_IMG_SRC`). Still no blob:
    // — camera-capture previews (`URL.createObjectURL`) should widen this
    // with their own changelog entry rather than inherit a scheme.
    ARTICLE_IMG_SRC,
    // Same-origin only. The SPA talks to the API through the existing
    // `/api/[...path]` route handler, which is what lets it reuse the
    // desktop's cookie auth, CSRF, and XFF sanitisation wholesale.
    "connect-src 'self'",
    // Same article html embeds as desktop: the mobile reader renders
    // html articles through the same shared allowlist.
    ARTICLE_FRAME_SRC,
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ];
}
