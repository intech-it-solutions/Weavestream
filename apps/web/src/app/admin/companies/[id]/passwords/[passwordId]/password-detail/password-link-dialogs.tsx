'use client';

import { useState } from 'react';
import {
  PASSWORD_LINK_MESSAGE_MAX,
  PASSWORD_REQUEST_DEFAULT_EXPIRY_HOURS,
  PASSWORD_SHARE_DEFAULT_EXPIRY_HOURS,
  PASSWORD_SHARE_DEFAULT_MAX_VIEWS,
  PASSWORD_SHARE_MAX_VIEWS,
  problemMessage,
  type CreatePasswordLinkInput,
  type CreatePasswordLinkResponse,
  type PasswordRequestField,
  type PasswordShareField,
} from '@weavestream/shared';
import { copyToClipboard } from '@weavestream/shared/browser';
import { apiFetch } from '../../../../../../../lib/api';
import {
  Btn,
  CheckboxOption,
  Dialog,
  Field,
  Input,
  Select,
  Textarea,
  useToast,
} from '../../../../../../../components/ui';

/** Expiry choices (hours). The API accepts any whole number of hours 1–720. */
const EXPIRY_OPTIONS = [
  { value: 1, label: '1 hour' },
  { value: 24, label: '24 hours' },
  { value: 72, label: '3 days' },
  { value: 168, label: '7 days' },
  { value: 720, label: '30 days' },
] as const;

const FIELD_LABELS: Record<PasswordRequestField, string> = {
  username: 'Username',
  password: 'Password',
  url: 'URL',
  totp: 'One-time code',
  notes: 'Notes',
};

const SHARE_FIELDS: PasswordShareField[] = ['username', 'url', 'totp', 'notes'];
const REQUEST_FIELDS: PasswordRequestField[] = ['username', 'password', 'url', 'totp', 'notes'];

const stack = { display: 'flex', flexDirection: 'column', gap: 14 } as const;
/**
 * Field pickers: each option is as wide as its label and the row wraps, so a
 * long label never stretches its neighbours into tall, half-empty cards.
 */
const fieldGrid = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 8,
} as const;

/**
 * Shows a freshly created link exactly once. The URL carries the token, which
 * the server never returns again, so Escape and backdrop clicks do nothing:
 * only an explicit Done discards it. Mirrors `TokenOnceDialog` in
 * `app/me/api-keys-list.tsx`.
 */
export function LinkUrlOnceDialog({
  url,
  kind,
  onClose,
}: {
  url: string;
  kind: 'share' | 'request';
  onClose: () => void;
}) {
  const toast = useToast();
  const [copied, setCopied] = useState(false);

  async function copy() {
    const ok = await copyToClipboard(url);
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.push('Clipboard unavailable. Select the link and copy it manually.', 'warn');
    }
  }

  return (
    <Dialog
      open
      onClose={() => undefined}
      title={kind === 'share' ? 'Copy the share link' : 'Copy the request link'}
      width={520}
      footer={
        <>
          <Btn kind="outline" onClick={() => void copy()}>
            {copied ? 'Copied' : 'Copy link'}
          </Btn>
          <Btn kind="primary" onClick={onClose}>
            Done
          </Btn>
        </>
      }
    >
      <div style={stack}>
        <p style={{ margin: 0, fontSize: 13, color: 'var(--text-2)', lineHeight: 1.5 }}>
          This is the only time the link is shown. Anyone who has it can{' '}
          {kind === 'share' ? 'view the password' : 'send details'} without signing in, so send it
          only to the person it is for. If you lose it, revoke it and create a new one.
        </p>
        <code
          data-testid="link-url"
          style={{
            display: 'block',
            padding: 12,
            background: 'var(--panel-2)',
            border: '1px solid var(--line-2)',
            borderRadius: 8,
            fontFamily: 'var(--font-mono)',
            fontSize: 12.5,
            wordBreak: 'break-all',
            userSelect: 'all',
          }}
        >
          {url}
        </code>
      </div>
    </Dialog>
  );
}

function ExpiryField({
  id,
  value,
  onChange,
}: {
  id: string;
  value: number;
  onChange: (hours: number) => void;
}) {
  return (
    <Field label="Expires after" htmlFor={id}>
      <Select id={id} value={value} onChange={(e) => onChange(Number(e.target.value))}>
        {EXPIRY_OPTIONS.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </Select>
    </Field>
  );
}

function MessageField({
  id,
  value,
  onChange,
  help,
}: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  help: string;
}) {
  return (
    <Field label="Message (optional)" htmlFor={id} help={help}>
      <Textarea
        id={id}
        value={value}
        maxLength={PASSWORD_LINK_MESSAGE_MAX}
        rows={3}
        onChange={(e) => onChange(e.target.value)}
      />
    </Field>
  );
}

function toggle<T extends string>(list: T[], item: T, on: boolean): T[] {
  return on ? [...list, item] : list.filter((x) => x !== item);
}

/**
 * Both dialogs post the same endpoint and then hand the URL to
 * `LinkUrlOnceDialog`. While the POST is in flight the dialog cannot be
 * closed: closing would drop the one-time URL when the response lands.
 */
function useCreateLink(companyId: string, passwordId: string) {
  const toast = useToast();
  const [pending, setPending] = useState(false);
  const [created, setCreated] = useState<string | null>(null);

  async function create(body: CreatePasswordLinkInput) {
    setPending(true);
    try {
      const res = await apiFetch<CreatePasswordLinkResponse>(
        `/companies/${companyId}/passwords/${passwordId}/share-links`,
        { method: 'POST', body: JSON.stringify(body) },
      );
      if (!res.ok || !res.data) {
        if (res.stepUpCancelled) return;
        toast.push(problemMessage(res.problem) ?? 'Could not create the link.', 'danger');
        return;
      }
      setCreated(res.data.url);
    } catch {
      toast.push('Could not create the link.', 'danger');
    } finally {
      setPending(false);
    }
  }

  return { pending, created, create };
}

export function ShareLinkDialog({
  companyId,
  passwordId,
  passwordName,
  requiresReason,
  onClose,
  onDone,
}: {
  companyId: string;
  passwordId: string;
  passwordName: string;
  requiresReason: boolean;
  onClose: () => void;
  /** Called after the one-time URL is dismissed, so the page can refresh its list. */
  onDone: () => void;
}) {
  const { pending, created, create } = useCreateLink(companyId, passwordId);
  const [fields, setFields] = useState<PasswordShareField[]>([]);
  const [expiry, setExpiry] = useState<number>(PASSWORD_SHARE_DEFAULT_EXPIRY_HOURS);
  const [maxViews, setMaxViews] = useState<number>(PASSWORD_SHARE_DEFAULT_MAX_VIEWS);
  const [message, setMessage] = useState('');
  const [reason, setReason] = useState('');

  if (created) return <LinkUrlOnceDialog url={created} kind="share" onClose={onDone} />;

  const reasonMissing = requiresReason && reason.trim().length === 0;

  function submit() {
    const body: CreatePasswordLinkInput = {
      kind: 'share',
      fields,
      expiresInHours: expiry,
      maxViews,
      ...(message.trim() ? { message: message.trim() } : {}),
      ...(requiresReason ? { reason: reason.trim() } : {}),
    };
    void create(body);
  }

  return (
    <Dialog
      open
      onClose={() => !pending && onClose()}
      title="Share via link"
      width={520}
      footer={
        <>
          <Btn kind="outline" onClick={onClose} disabled={pending}>
            Cancel
          </Btn>
          <Btn kind="primary" loading={pending} disabled={reasonMissing} onClick={submit}>
            Create link
          </Btn>
        </>
      }
    >
      <div style={stack}>
        <p style={{ margin: 0, fontSize: 13, color: 'var(--text-2)', lineHeight: 1.5 }}>
          Anyone with the link can view the password for <strong>{passwordName}</strong> without
          signing in, up to the view limit. Each view is recorded.
        </p>
        <fieldset
          aria-label="Also show"
          style={{ margin: 0, padding: 0, border: 0, minWidth: 0, display: 'flex', flexDirection: 'column', gap: 6 }}
        >
          <legend style={{ fontSize: 12, color: 'var(--muted)', padding: 0, marginBottom: 6 }}>
            Also show alongside the password
          </legend>
          <div style={fieldGrid}>
            {SHARE_FIELDS.map((f) => (
              <CheckboxOption
                key={f}
                dense
                label={FIELD_LABELS[f]}
                checked={fields.includes(f)}
                onChange={(on) => setFields((cur) => toggle(cur, f, on))}
              />
            ))}
          </div>
        </fieldset>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: 12 }}>
          <ExpiryField id="share-link-expiry" value={expiry} onChange={setExpiry} />
          <Field label="Views allowed" htmlFor="share-link-views">
            <Select
              id="share-link-views"
              value={maxViews}
              onChange={(e) => setMaxViews(Number(e.target.value))}
            >
              {Array.from({ length: PASSWORD_SHARE_MAX_VIEWS }, (_, i) => i + 1).map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <MessageField
          id="share-link-message"
          value={message}
          onChange={setMessage}
          help="Shown to the person who opens the link. Plain text."
        />
        {requiresReason && (
          <Field
            label="Reason"
            htmlFor="share-link-reason"
            help="This password requires a reason to view. It is recorded in the audit log."
          >
            <Input
              id="share-link-reason"
              value={reason}
              maxLength={500}
              onChange={(e) => setReason(e.target.value)}
            />
          </Field>
        )}
      </div>
    </Dialog>
  );
}

export function RequestLinkDialog({
  companyId,
  passwordId,
  onClose,
  onDone,
}: {
  companyId: string;
  passwordId: string;
  onClose: () => void;
  onDone: () => void;
}) {
  const { pending, created, create } = useCreateLink(companyId, passwordId);
  const [fields, setFields] = useState<PasswordRequestField[]>(['password']);
  const [expiry, setExpiry] = useState<number>(PASSWORD_REQUEST_DEFAULT_EXPIRY_HOURS);
  const [message, setMessage] = useState('');

  if (created) return <LinkUrlOnceDialog url={created} kind="request" onClose={onDone} />;

  function submit() {
    void create({
      kind: 'request',
      fields,
      expiresInHours: expiry,
      ...(message.trim() ? { message: message.trim() } : {}),
    });
  }

  return (
    <Dialog
      open
      onClose={() => !pending && onClose()}
      title="Request details from customer"
      width={520}
      footer={
        <>
          <Btn kind="outline" onClick={onClose} disabled={pending}>
            Cancel
          </Btn>
          <Btn kind="primary" loading={pending} disabled={fields.length === 0} onClick={submit}>
            Create link
          </Btn>
        </>
      }
    >
      <div style={stack}>
        <p style={{ margin: 0, fontSize: 13, color: 'var(--text-2)', lineHeight: 1.5 }}>
          The customer opens the link without signing in and fills in only the fields you pick.
          They cannot see anything already stored. The link works once. Their answers replace the
          current values; the old values stay in version history.
        </p>
        <fieldset
          aria-label="Ask the customer for"
          style={{ margin: 0, padding: 0, border: 0, minWidth: 0, display: 'flex', flexDirection: 'column', gap: 6 }}
        >
          <legend style={{ fontSize: 12, color: 'var(--muted)', padding: 0, marginBottom: 6 }}>
            Ask the customer for
          </legend>
          <div style={fieldGrid}>
            {REQUEST_FIELDS.map((f) => (
              <CheckboxOption
                key={f}
                dense
                label={FIELD_LABELS[f]}
                checked={fields.includes(f)}
                onChange={(on) => setFields((cur) => toggle(cur, f, on))}
              />
            ))}
          </div>
        </fieldset>
        <ExpiryField id="request-link-expiry" value={expiry} onChange={setExpiry} />
        <MessageField
          id="request-link-message"
          value={message}
          onChange={setMessage}
          help="Shown to the customer above the form, for example what you need and why. Plain text."
        />
      </div>
    </Dialog>
  );
}
