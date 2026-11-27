'use client';

import { useEffect, useState } from 'react';
import {
  problemMessage,
  type PublicPasswordLinkMeta,
  type PublicPasswordLinkReveal,
} from '@weavestream/shared';
import { copyToClipboard } from '@weavestream/shared/browser';
import { apiFetch } from '../../lib/api';
import { AuthShell } from '../../components/shell/auth-shell';
import {
  LinkTemporarilyUnavailable,
  LinkUnavailable,
} from '../../components/public-links/link-unavailable';
import { useLinkToken } from '../../components/public-links/use-link-token';
import { Btn, Icon } from '../../components/ui';

type ShareMeta = Extract<PublicPasswordLinkMeta, { kind: 'share' }>;

/**
 * The token lives only in the URL fragment, which this page clears once it has
 * read it, so a reload or a closed tab cannot reveal again whatever views are
 * left. Say so, rather than implying a reload would work.
 */
const KEEP_OPEN_NOTICE =
  'Keep this page open while you copy what you need. If you reload or close it, ask the sender for a new link.';

const LABELS = {
  username: 'Username',
  password: 'Password',
  url: 'URL',
  totp: 'One-time code',
  notes: 'Notes',
} as const;

function CopyButton({ label, value }: { label: string; value: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  async function copy() {
    const ok = await copyToClipboard(value);
    setState(ok ? 'copied' : 'failed');
    setTimeout(() => setState('idle'), 1500);
  }
  return (
    <Btn size="sm" kind="outline" aria-label={`Copy ${label}`} onClick={() => void copy()}>
      {state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : <Icon.copy size={14} />}
    </Btn>
  );
}

function ValueRow({
  label,
  value,
  multiline,
  extra,
}: {
  label: string;
  value: string;
  multiline?: boolean;
  extra?: React.ReactNode;
}) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
      <div
        style={{
          fontFamily: 'var(--font-mono)',
          fontSize: 10.5,
          textTransform: 'uppercase',
          letterSpacing: 0.6,
          color: 'var(--dim)',
        }}
      >
        {label}
      </div>
      <div style={{ display: 'flex', gap: 8, alignItems: 'flex-start' }}>
        <code
          data-testid={`value-${label}`}
          style={{
            flex: 1,
            minWidth: 0,
            padding: '8px 10px',
            background: 'var(--panel-2)',
            border: '1px solid var(--line-2)',
            borderRadius: 6,
            fontFamily: 'var(--font-mono)',
            fontSize: 13,
            wordBreak: 'break-all',
            whiteSpace: multiline ? 'pre-wrap' : 'normal',
          }}
        >
          {value}
        </code>
        <CopyButton label={label} value={value} />
      </div>
      {extra}
    </div>
  );
}

/** A live code with a countdown. It never refetches on its own: a new code costs a view. */
function TotpRow({ totp }: { totp: NonNullable<PublicPasswordLinkReveal['totp']> }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 500);
    return () => clearInterval(id);
  }, []);
  const remaining = Math.max(0, Math.ceil((Date.parse(totp.validUntil) - now) / 1000));
  return (
    <ValueRow
      label={LABELS.totp}
      value={totp.code}
      extra={
        <div role="status" style={{ fontSize: 12, color: remaining > 0 ? 'var(--muted)' : 'var(--danger)' }}>
          {remaining > 0
            ? `Code valid for ${remaining}s`
            : 'This code has expired. Ask the sender for a new link if you still need it.'}
        </div>
      }
    />
  );
}

/**
 * Share-link body. The Reveal button is the ONLY thing that consumes a view,
 * and it is never triggered by loading, focusing or prefetching the page.
 * Revealed values live in component state only: never written to storage,
 * the URL, or the console.
 */
export function ShareView() {
  const token = useLinkToken();
  const [meta, setMeta] = useState<ShareMeta | null>(null);
  const [lookup, setLookup] = useState<'loading' | 'ok' | 'dead' | 'error'>('loading');
  const [phase, setPhase] = useState<'ready' | 'busy' | 'revealed' | 'dead'>('ready');
  const [revealed, setRevealed] = useState<PublicPasswordLinkReveal | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Metadata only. The lookup never consumes a view; Reveal does.
  useEffect(() => {
    if (token === undefined) return;
    if (token === null) {
      setLookup('dead');
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const res = await apiFetch<PublicPasswordLinkMeta>('/public/password-links/lookup', {
          method: 'POST',
          body: JSON.stringify({ token }),
        });
        if (cancelled) return;
        if (res.status === 404) setLookup('dead');
        else if (!res.ok || !res.data) setLookup('error');
        else if (res.data.kind !== 'share') setLookup('dead');
        else {
          setMeta(res.data);
          setLookup('ok');
        }
      } catch {
        if (!cancelled) setLookup('error');
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [token]);

  async function reveal() {
    if (!token) return;
    setError(null);
    setPhase('busy');
    try {
      const res = await apiFetch<PublicPasswordLinkReveal>(
        '/public/password-links/reveal',
        { method: 'POST', body: JSON.stringify({ token }) },
      );
      if (res.status === 404) {
        setPhase('dead');
        return;
      }
      if (!res.ok || !res.data) {
        setError(
          res.status === 429
            ? 'Too many attempts. Wait a minute and try again. No view was used.'
            : (problemMessage(res.problem) ?? 'Something went wrong. Try again.'),
        );
        setPhase('ready');
        return;
      }
      setRevealed(res.data);
      setPhase('revealed');
    } catch {
      setError('Could not reach the server. Try again.');
      setPhase('ready');
    }
  }

  if (lookup === 'loading') {
    return (
      <AuthShell title="Shared password">
        <div role="status" style={{ textAlign: 'center', fontSize: 13, color: 'var(--muted)' }}>
          Checking link…
        </div>
      </AuthShell>
    );
  }
  if (lookup === 'dead' || phase === 'dead') return <LinkUnavailable />;
  if (lookup === 'error' || !meta) return <LinkTemporarilyUnavailable />;

  const noViewsLeft = meta.viewsLeft === 0;

  return (
    <AuthShell
      title={meta.title}
      subtitle={
        phase === 'revealed'
          ? undefined
          : 'Someone has shared a password with you. It is shown once you choose to reveal it.'
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        {meta.message && (
          <p
            style={{
              margin: 0,
              padding: 10,
              fontSize: 13,
              lineHeight: 1.5,
              color: 'var(--text-2)',
              background: 'var(--panel-2)',
              border: '1px solid var(--line)',
              borderRadius: 6,
              whiteSpace: 'pre-wrap',
              wordBreak: 'break-word',
            }}
          >
            {meta.message}
          </p>
        )}

        {phase !== 'revealed' && (
          <>
            <p style={{ margin: 0, fontSize: 12.5, color: 'var(--muted)', lineHeight: 1.5 }}>
              {noViewsLeft
                ? 'No views are left on this link.'
                : `This link can be viewed ${meta.viewsLeft} more ${meta.viewsLeft === 1 ? 'time' : 'times'}. Revealing counts as a view.`}
            </p>
            {error && (
              <div role="alert" style={{ fontSize: 12.5, color: 'var(--danger)' }}>
                {error}
              </div>
            )}
            <Btn
              kind="primary"
              size="md"
              loading={phase === 'busy'}
              disabled={noViewsLeft}
              onClick={() => void reveal()}
              style={{ height: 36, justifyContent: 'center' }}
            >
              Reveal password
            </Btn>
          </>
        )}

        {phase === 'revealed' && revealed && (
          <>
            {revealed.username != null && (
              <ValueRow label={LABELS.username} value={revealed.username} />
            )}
            <ValueRow label={LABELS.password} value={revealed.password} />
            {revealed.totp != null && <TotpRow totp={revealed.totp} />}
            {revealed.url != null && <ValueRow label={LABELS.url} value={revealed.url} />}
            {revealed.notes != null && (
              <ValueRow label={LABELS.notes} value={revealed.notes} multiline />
            )}
            <p style={{ margin: 0, fontSize: 12.5, color: 'var(--muted)', lineHeight: 1.5 }}>
              {revealed.viewsLeft === 0
                ? `This link is now used up. ${KEEP_OPEN_NOTICE}`
                : `This link can be opened ${revealed.viewsLeft} more ${revealed.viewsLeft === 1 ? 'time' : 'times'}. ${KEEP_OPEN_NOTICE}`}
            </p>
          </>
        )}
      </div>
    </AuthShell>
  );
}
