'use client';

import { useState, useTransition } from 'react';
import { useRouter } from 'next/navigation';
import {
  problemMessage,
  type PasswordRequestField,
  type PasswordSubmissionAcceptResponse,
  type PasswordSubmissionReveal,
  type PasswordSubmissionSummary,
} from '@weavestream/shared';
import { apiFetch } from '../../../../../../../lib/api';
import { FormattedDateTime } from '../../../../../../../lib/timezone-context';
import { Btn, Dialog, Panel, Tag, useToast } from '../../../../../../../components/ui';

const FIELD_LABELS: Record<PasswordRequestField, string> = {
  username: 'Username',
  password: 'Password',
  url: 'URL',
  totp: 'One-time code (TOTP) secret',
  notes: 'Notes',
};

const REVEAL_ORDER: PasswordRequestField[] = ['username', 'password', 'url', 'totp', 'notes'];

/** A reveal value as plain lines, one per submitted field. */
function revealedText(field: PasswordRequestField, v: PasswordSubmissionReveal): string | null {
  switch (field) {
    case 'username':
      return v.username ?? null;
    case 'password':
      return v.password ?? null;
    case 'url':
      return v.url ?? null;
    case 'notes':
      return v.notes ?? null;
    case 'totp':
      return v.totp ? v.totp.secret : null;
  }
}

/**
 * "Customer submitted new details" banner. Shown only while a submission is
 * PENDING. Nothing a customer sends touches the password until a staff member
 * reviews it here: Reveal (audited) to check the values, then Accept (applied
 * through the normal edit path, as the person who accepts) or Reject (the
 * values are deleted).
 *
 * `canReveal` is `password.reveal`, `canManage` is `password.write`: both are
 * UI hints, the API enforces them.
 */
export function PasswordSubmissionsBanner({
  companyId,
  passwordId,
  submissions,
  canManage,
  canReveal,
}: {
  companyId: string;
  passwordId: string;
  submissions: PasswordSubmissionSummary[];
  canManage: boolean;
  canReveal: boolean;
}) {
  const [reviewing, setReviewing] = useState<PasswordSubmissionSummary | null>(null);
  const pending = submissions.filter((s) => s.status === 'PENDING');
  if (pending.length === 0) return null;

  return (
    <>
      <Panel
        title="Customer submitted new details"
        actions={<Tag tone="warn">{pending.length} to review</Tag>}
      >
        <p style={{ margin: '0 0 10px', fontSize: 13, color: 'var(--text-2)', lineHeight: 1.5 }}>
          A customer sent details through a request link. Nothing has been changed yet: review
          them, then accept or reject.
        </p>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {pending.map((s) => (
            <div
              key={s.id}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 10,
                flexWrap: 'wrap',
                fontSize: 13,
              }}
            >
              <span style={{ minWidth: 0, flex: '1 1 220px' }}>
                {s.fields.map((f) => FIELD_LABELS[f]).join(', ')} ·{' '}
                <span style={{ color: 'var(--muted)' }}>
                  <FormattedDateTime value={s.submittedAt} />
                </span>
              </span>
              <Btn kind="outline" size="sm" onClick={() => setReviewing(s)}>
                Review
              </Btn>
            </div>
          ))}
        </div>
      </Panel>
      {reviewing && (
        <SubmissionReviewDialog
          companyId={companyId}
          passwordId={passwordId}
          submission={reviewing}
          canManage={canManage}
          canReveal={canReveal}
          onClose={() => setReviewing(null)}
        />
      )}
    </>
  );
}

function SubmissionReviewDialog({
  companyId,
  passwordId,
  submission,
  canManage,
  canReveal,
  onClose,
}: {
  companyId: string;
  passwordId: string;
  submission: PasswordSubmissionSummary;
  canManage: boolean;
  canReveal: boolean;
  onClose: () => void;
}) {
  const router = useRouter();
  const toast = useToast();
  const [, startTransition] = useTransition();
  const [values, setValues] = useState<PasswordSubmissionReveal | null>(null);
  const [revealing, setRevealing] = useState(false);
  const [busy, setBusy] = useState<'accept' | 'reject' | null>(null);
  const [confirmingReject, setConfirmingReject] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const base = `/companies/${companyId}/passwords/${passwordId}/submissions/${submission.id}`;

  async function reveal() {
    setError(null);
    setRevealing(true);
    try {
      const res = await apiFetch<PasswordSubmissionReveal>(`${base}/reveal`, { method: 'POST' });
      if (!res.ok || !res.data) {
        setError(problemMessage(res.problem) ?? 'Could not show the submitted values.');
        return;
      }
      setValues(res.data);
    } finally {
      setRevealing(false);
    }
  }

  async function decide(action: 'accept' | 'reject') {
    setError(null);
    setBusy(action);
    try {
      const res = await apiFetch<PasswordSubmissionAcceptResponse | { ok: true }>(
        `${base}/${action}`,
        { method: 'POST' },
      );
      if (!res.ok) {
        setError(problemMessage(res.problem) ?? `Could not ${action} this submission.`);
        setConfirmingReject(false);
        return;
      }
      // The values lived in this component only; drop them with the dialog.
      setValues(null);
      toast.push(action === 'accept' ? 'Details accepted and saved' : 'Submission rejected', 'ok');
      onClose();
      startTransition(() => router.refresh());
    } finally {
      setBusy(null);
    }
  }

  function close() {
    if (busy) return;
    setValues(null);
    onClose();
  }

  return (
    <Dialog
      open
      onClose={close}
      title="Review customer submission"
      width={520}
      footer={
        confirmingReject ? (
          <>
            <Btn kind="outline" disabled={busy !== null} onClick={() => setConfirmingReject(false)}>
              Keep reviewing
            </Btn>
            <Btn kind="danger" loading={busy === 'reject'} onClick={() => void decide('reject')}>
              Reject and delete details
            </Btn>
          </>
        ) : (
          <>
            <Btn kind="outline" disabled={busy !== null} onClick={close}>
              Close
            </Btn>
            {canManage && (
              <>
                <Btn
                  kind="outline"
                  disabled={busy !== null}
                  onClick={() => setConfirmingReject(true)}
                >
                  Reject
                </Btn>
                <Btn kind="primary" loading={busy === 'accept'} onClick={() => void decide('accept')}>
                  Accept
                </Btn>
              </>
            )}
          </>
        )
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12, fontSize: 13 }}>
        {submission.passwordChangedSinceSubmission && (
          <div
            role="alert"
            style={{
              padding: 10,
              borderRadius: 6,
              background: 'var(--warn-soft)',
              border: '1px solid color-mix(in oklch, var(--warn) 30%, transparent)',
              color: 'var(--text)',
              lineHeight: 1.5,
            }}
          >
            This credential was edited after the customer sent these details. Accepting will
            overwrite those newer changes (they stay in the version history).
          </div>
        )}

        <div style={{ color: 'var(--text-2)', lineHeight: 1.5 }}>
          Sent <FormattedDateTime value={submission.submittedAt} />
          {submission.submitterIp ? ` from ${submission.submitterIp}` : ''}. Accepting saves them
          to this credential through a normal edit, in your name.
        </div>

        <div>
          <div style={{ fontWeight: 500, marginBottom: 6 }}>Fields submitted</div>
          <ul style={{ margin: 0, paddingLeft: 18, lineHeight: 1.6 }}>
            {submission.fields.map((f) => (
              <li key={f}>{FIELD_LABELS[f]}</li>
            ))}
          </ul>
        </div>

        {values === null ? (
          canReveal ? (
            <div>
              <Btn kind="outline" size="sm" loading={revealing} onClick={() => void reveal()}>
                Reveal values
              </Btn>
              <div style={{ marginTop: 6, fontSize: 12, color: 'var(--muted)' }}>
                Showing the values is recorded in the audit log.
              </div>
            </div>
          ) : (
            <div style={{ fontSize: 12, color: 'var(--muted)' }}>
              You do not have permission to view the submitted values.
            </div>
          )
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {REVEAL_ORDER.filter((f) => submission.fields.includes(f)).map((f) => (
              <div key={f}>
                <div
                  style={{
                    fontFamily: 'var(--font-mono)',
                    fontSize: 10.5,
                    textTransform: 'uppercase',
                    letterSpacing: 0.6,
                    color: 'var(--dim)',
                    marginBottom: 3,
                  }}
                >
                  {FIELD_LABELS[f]}
                </div>
                <code
                  data-testid={`submitted-${f}`}
                  style={{
                    display: 'block',
                    padding: '8px 10px',
                    background: 'var(--panel-2)',
                    border: '1px solid var(--line-2)',
                    borderRadius: 6,
                    fontFamily: 'var(--font-mono)',
                    fontSize: 13,
                    wordBreak: 'break-all',
                    whiteSpace: f === 'notes' ? 'pre-wrap' : 'normal',
                  }}
                >
                  {revealedText(f, values) ?? '—'}
                </code>
              </div>
            ))}
            <Btn kind="ghost" size="sm" onClick={() => setValues(null)}>
              Hide values
            </Btn>
          </div>
        )}

        {error && (
          <div role="alert" style={{ color: 'var(--danger)' }}>
            {error}
          </div>
        )}
      </div>
    </Dialog>
  );
}
