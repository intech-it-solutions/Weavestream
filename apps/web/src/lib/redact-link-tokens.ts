// Keeps share, request, setup and invite link tokens out of web-tier log
// lines. A token in a path is a bearer credential for that link, and log
// output outlives the link.
//
// Mirrors the API's `redactPublicLinkPath` (apps/api/src/common), which the
// web app cannot import. The set of token-bearing routes must stay the same
// in both: `/public/password-links/<token>` (the real sub-routes `lookup`,
// `reveal` and `submit` are kept), `/auth/invite/<token>` and
// `/setup/<token>`. Works on a path or on free text that contains one (an
// error message that echoes the request URL), and drops whatever follows the
// token, query string included.

export const LINK_TOKEN_PLACEHOLDER = '[redacted]';

// What may end a path inside free text.
const REST = `[^\\s"'<>)]*`;

const RULES: ReadonlyArray<{ re: RegExp; replace: string }> = [
  {
    re: new RegExp(
      `(/public/password-links)/(?!(?:lookup|reveal|submit)(?:[/?#\\s]|$))${REST}`,
      'gi',
    ),
    replace: `$1/${LINK_TOKEN_PLACEHOLDER}`,
  },
  { re: new RegExp(`(/auth/invite)/${REST}`, 'gi'), replace: `$1/${LINK_TOKEN_PLACEHOLDER}` },
  // Only a path that starts here: `/mfa/setup` and friends are not tokens.
  {
    re: new RegExp(`(?<![A-Za-z0-9_.~%-])(/setup)/${REST}`, 'gi'),
    replace: `$1/${LINK_TOKEN_PLACEHOLDER}`,
  },
];

export function redactLinkTokens(text: string): string {
  let out = text;
  for (const { re, replace } of RULES) out = out.replace(re, replace);
  return out;
}
