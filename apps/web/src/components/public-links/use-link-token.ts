'use client';

import { useEffect, useRef, useState } from 'react';

/**
 * Reads a share/request link token from the URL fragment (`/s#<token>`).
 *
 * A fragment is never sent to any server, so the token stays out of access
 * logs, error logs and audit rows. It is cleared from the address bar and
 * history straight away and kept in memory only.
 *
 * Returns `undefined` until read, `null` when the fragment is missing or
 * empty, otherwise the token. The read happens once (a ref survives React's
 * dev-mode effect re-run, which would otherwise see the already-cleared hash).
 */
export function useLinkToken(): string | null | undefined {
  const ref = useRef<string | null | undefined>(undefined);
  const [token, setToken] = useState<string | null | undefined>(undefined);

  useEffect(() => {
    if (ref.current === undefined) {
      const raw = window.location.hash.replace(/^#/, '').trim();
      ref.current = raw.length > 0 ? raw : null;
      if (window.location.hash) {
        window.history.replaceState(null, '', window.location.pathname);
      }
    }
    setToken(ref.current);
  }, []);

  return token;
}
