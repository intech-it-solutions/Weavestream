import { isHaloGoPath, safeNextPath } from '@weavestream/shared';

/**
 * Leaves the login or MFA page. A Halo link is a route handler, not a page,
 * so it needs a document request; everything else is a client navigation.
 */
export function leaveAuthPage(
  next: string | null | undefined,
  push: (path: string) => void,
  load: (path: string) => void = (path) => window.location.assign(path),
): void {
  const safe = safeNextPath(next);
  if (safe && isHaloGoPath(safe)) load(safe);
  else push(safe ?? '/');
}
