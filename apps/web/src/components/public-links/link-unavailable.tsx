import { AuthShell } from '../shell/auth-shell';

/**
 * The one state shown for every dead share or request link: unknown,
 * malformed, expired, used, revoked, switched off, archived, or the wrong
 * kind of link for the page. The API answers all of them with the same 404
 * so a caller learns nothing, and this page must not tell them apart either.
 */
export function LinkUnavailable() {
  return (
    <AuthShell
      title="Link unavailable"
      subtitle="This link has expired or has already been used. Ask the person who sent it for a new one."
    >
      <div />
    </AuthShell>
  );
}

/**
 * Shown for failures that are NOT "this link is dead": the service is
 * unreachable, or the caller was rate limited. Saying "expired" there would
 * send someone off to request a new link that was never the problem.
 */
export function LinkTemporarilyUnavailable() {
  return (
    <AuthShell
      title="Something went wrong"
      subtitle="We could not load this link just now. Wait a minute and reload the page. The link has not been used."
    >
      <div />
    </AuthShell>
  );
}
