'use client';

import { useEffect, useState } from 'react';
import {
  problemMessage,
  type PasswordRequestField,
  type PublicPasswordLinkMeta,
  type SubmitPasswordLinkInput,
} from '@weavestream/shared';
import { apiFetch } from '../../lib/api';
import { parseTotpInput } from '../../lib/otpauth';
import { AuthShell } from '../../components/shell/auth-shell';
import {
  LinkTemporarilyUnavailable,
  LinkUnavailable,
} from '../../components/public-links/link-unavailable';
import { useLinkToken } from '../../components/public-links/use-link-token';
import { SecretInput } from '../../components/passwords/secret-input';
import { Btn, Field, Input, Textarea } from '../../components/ui';

type RequestMeta = Extract<PublicPasswordLinkMeta, { kind: 'request' }>;

const ORDER: PasswordRequestField[] = ['username', 'password', 'url', 'totp', 'notes'];

const LABELS: Record<PasswordRequestField, string> = {
  username: 'Username',
  password: 'Password',
  url: 'Website address',
  totp: 'One-time code setup',
  notes: 'Notes',
};

const HELP: Partial<Record<PasswordRequestField, string>> = {
  totp: 'Paste the setup key from your authenticator app, or the full otpauth:// link.',
  url: 'Starts with http:// or https://',
};

/**
 * Request-link form: ONLY the fields staff asked for, and nothing already
 * stored (the API sends none). Submit is single use. The values are held in
 * component state until sent and cleared on success; they are never written
 * to storage or the URL.
 */
export function RequestForm() {
  const token = useLinkToken();
  const [meta, setMeta] = useState<RequestMeta | null>(null);
  const [lookup, setLookup] = useState<'loading' | 'ok' | 'dead' | 'error'>('loading');
  const fields = ORDER.filter((f) => meta?.fields.includes(f));

  // Metadata only: no name, no stored value, and it never uses the link up.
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
        else if (res.data.kind !== 'request') setLookup('dead');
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
  const [values, setValues] = useState<Record<PasswordRequestField, string>>({
    username: '',
    password: '',
    url: '',
    totp: '',
    notes: '',
  });
  const [fieldErrors, setFieldErrors] = useState<Partial<Record<PasswordRequestField, string>>>({});
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [phase, setPhase] = useState<'form' | 'done' | 'dead'>('form');

  const set = (f: PasswordRequestField) => (v: string) =>
    setValues((cur) => ({ ...cur, [f]: v }));

  function build(): SubmitPasswordLinkInput | null {
    const errs: Partial<Record<PasswordRequestField, string>> = {};
    const body: SubmitPasswordLinkInput = {};
    for (const f of fields) {
      const raw = values[f];
      if (raw.trim().length === 0) {
        errs[f] = `${LABELS[f]} is required.`;
        continue;
      }
      if (f === 'totp') {
        const parsed = parseTotpInput(raw);
        if (!parsed) errs.totp = 'That is not a valid setup key or otpauth:// link.';
        else body.totp = parsed;
      } else if (f === 'password') {
        body.password = raw; // never trimmed: whitespace can be part of a password
      } else if (f === 'notes') {
        body.notes = raw;
      } else {
        body[f] = raw.trim();
      }
    }
    setFieldErrors(errs);
    return Object.keys(errs).length > 0 ? null : body;
  }

  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    const body = build();
    if (!body || !token) return;
    setPending(true);
    try {
      const res = await apiFetch('/public/password-links/submit', {
        method: 'POST',
        body: JSON.stringify({ token, ...body }),
      });
      if (res.status === 404) {
        setPhase('dead');
        return;
      }
      if (res.ok) {
        setValues({ username: '', password: '', url: '', totp: '', notes: '' });
        setPhase('done');
        return;
      }
      if (res.status === 400) {
        // A fixable problem (for example a URL that is not http or https).
        // The link was not used up, so the customer can correct and resend.
        setError(problemMessage(res.problem) ?? 'Please check what you entered and try again.');
      } else if (res.status === 429) {
        setError('Too many attempts. Wait a minute and try again.');
      } else {
        setError('Something went wrong and nothing was saved. Try again.');
      }
    } catch {
      setError('Could not reach the server. Nothing was saved. Try again.');
    } finally {
      setPending(false);
    }
  }

  if (lookup === 'loading') {
    return (
      <AuthShell title="Send details">
        <div role="status" style={{ textAlign: 'center', fontSize: 13, color: 'var(--muted)' }}>
          Checking link…
        </div>
      </AuthShell>
    );
  }
  if (lookup === 'dead' || phase === 'dead') return <LinkUnavailable />;
  if (lookup === 'error' || !meta) return <LinkTemporarilyUnavailable />;

  if (phase === 'done') {
    return (
      <AuthShell
        title="Thank you"
        subtitle="Your details have been sent securely. You can close this page."
      >
        <div />
      </AuthShell>
    );
  }

  return (
    <AuthShell
      title="Send details"
      subtitle="Fill in the details below. They are sent securely and this link can only be used once."
    >
      <form
        onSubmit={(e) => void submit(e)}
        noValidate
        style={{ display: 'flex', flexDirection: 'column', gap: 14 }}
      >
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
        {fields.map((f) => (
          <Field
            key={f}
            label={LABELS[f]}
            htmlFor={`req-${f}`}
            help={HELP[f]}
            error={fieldErrors[f]}
          >
            {f === 'password' ? (
              <SecretInput
                id={`req-${f}`}
                allowReveal
                value={values[f]}
                maxLength={1024}
                onChange={(e) => set(f)(e.target.value)}
              />
            ) : f === 'notes' ? (
              <Textarea
                id={`req-${f}`}
                value={values[f]}
                rows={4}
                onChange={(e) => set(f)(e.target.value)}
              />
            ) : f === 'totp' ? (
              <SecretInput
                id={`req-${f}`}
                allowReveal
                value={values[f]}
                onChange={(e) => set(f)(e.target.value)}
              />
            ) : (
              <Input
                id={`req-${f}`}
                value={values[f]}
                autoComplete="off"
                inputMode={f === 'url' ? 'url' : undefined}
                onChange={(e) => set(f)(e.target.value)}
              />
            )}
          </Field>
        ))}
        {error && (
          <div role="alert" style={{ fontSize: 12.5, color: 'var(--danger)' }}>
            {error}
          </div>
        )}
        <Btn
          type="submit"
          kind="primary"
          size="md"
          loading={pending}
          style={{ height: 36, justifyContent: 'center' }}
        >
          Send securely
        </Btn>
      </form>
    </AuthShell>
  );
}
