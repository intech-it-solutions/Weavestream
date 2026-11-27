'use client';

import { useState, useTransition } from 'react';
import { useRouter } from 'next/navigation';
import {
  problemMessage,
  type PasswordLinkStatus,
  type PasswordLinkSummary,
} from '@weavestream/shared';
import { apiFetch } from '../../../../../../../lib/api';
import { FormattedDateTime } from '../../../../../../../lib/timezone-context';
import {
  Btn,
  DataTable,
  Dialog,
  MobileCardRow,
  Panel,
  Tag,
  useToast,
  type DataColumn,
  type TagTone,
} from '../../../../../../../components/ui';

const STATUS_TONE: Record<PasswordLinkStatus, TagTone> = {
  active: 'ok',
  expired: 'default',
  used: 'default',
  revoked: 'danger',
  disabled: 'warn',
};

const STATUS_LABEL: Record<PasswordLinkStatus, string> = {
  active: 'active',
  expired: 'expired',
  used: 'used',
  revoked: 'revoked',
  disabled: 'switched off',
};

const kindLabel = (l: PasswordLinkSummary) => (l.kind === 'SHARE' ? 'Share' : 'Request');
const viewsLabel = (l: PasswordLinkSummary) =>
  l.kind === 'SHARE' ? `${l.viewCount} / ${l.maxViews}` : l.consumedAt ? 'submitted' : '—';

/**
 * Share and request links for one password. Lists status only: the token is
 * never returned after creation, so there is nothing to copy here. Revoke is
 * offered on live links; it needs `password.reveal` for a share link
 * (`canReveal`) and `password.write` for a request link (`canManage`).
 */
export function PasswordLinksPanel({
  companyId,
  passwordId,
  links,
  canManage,
  canReveal,
}: {
  companyId: string;
  passwordId: string;
  links: PasswordLinkSummary[];
  canManage: boolean;
  canReveal: boolean;
}) {
  const router = useRouter();
  const toast = useToast();
  const [, startTransition] = useTransition();
  const [confirming, setConfirming] = useState<PasswordLinkSummary | null>(null);
  const [pending, setPending] = useState(false);

  const canRevoke = (l: PasswordLinkSummary) =>
    l.status === 'active' && (l.kind === 'SHARE' ? canReveal : canManage);

  async function revoke(link: PasswordLinkSummary) {
    setPending(true);
    try {
      const res = await apiFetch(
        `/companies/${companyId}/passwords/${passwordId}/share-links/${link.id}`,
        { method: 'DELETE' },
      );
      if (!res.ok) {
        toast.push(problemMessage(res.problem) ?? 'Could not revoke the link.', 'danger');
        return;
      }
      setConfirming(null);
      toast.push('Link revoked', 'ok');
      startTransition(() => router.refresh());
    } finally {
      setPending(false);
    }
  }

  const columns: DataColumn<PasswordLinkSummary>[] = [
    {
      id: 'kind',
      header: 'Type',
      width: 90,
      sortValue: (l) => l.kind,
      render: (l) => kindLabel(l),
    },
    {
      id: 'status',
      header: 'Status',
      width: 120,
      sortValue: (l) => l.status,
      render: (l) => <Tag tone={STATUS_TONE[l.status]}>{STATUS_LABEL[l.status]}</Tag>,
    },
    {
      id: 'expires',
      header: 'Expires',
      mono: true,
      width: 170,
      sortValue: (l) => new Date(l.expiresAt),
      render: (l) => <FormattedDateTime value={l.expiresAt} />,
    },
    {
      id: 'views',
      header: 'Views',
      mono: true,
      width: 90,
      render: (l) => viewsLabel(l),
    },
    {
      id: 'createdBy',
      header: 'Created by',
      sortValue: (l) => l.createdBy.name,
      render: (l) => l.createdBy.name,
    },
    {
      id: 'actions',
      header: '',
      width: 100,
      render: (l) =>
        canRevoke(l) ? (
          <Btn
            kind="outline"
            size="sm"
            aria-label={`Revoke ${kindLabel(l).toLowerCase()} link`}
            onClick={() => setConfirming(l)}
          >
            Revoke
          </Btn>
        ) : null,
    },
  ];

  return (
    <Panel title="Links" flush>
      <DataTable
        columns={columns}
        rows={links}
        empty="No links."
        renderMobileCard={(l) => (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <span style={{ color: 'var(--text)', fontWeight: 600, fontSize: 14 }}>
                {kindLabel(l)} link
              </span>
              <Tag tone={STATUS_TONE[l.status]}>{STATUS_LABEL[l.status]}</Tag>
            </div>
            <MobileCardRow label="Expires" mono>
              <FormattedDateTime value={l.expiresAt} />
            </MobileCardRow>
            <MobileCardRow label="Views" mono>
              {viewsLabel(l)}
            </MobileCardRow>
            <MobileCardRow label="By">{l.createdBy.name}</MobileCardRow>
            {canRevoke(l) && (
              <Btn
                kind="outline"
                size="sm"
                aria-label={`Revoke ${kindLabel(l).toLowerCase()} link`}
                onClick={() => setConfirming(l)}
              >
                Revoke
              </Btn>
            )}
          </div>
        )}
      />
      <Dialog
        open={confirming !== null}
        onClose={() => !pending && setConfirming(null)}
        title="Revoke link?"
        width={440}
        footer={
          <>
            <Btn kind="outline" onClick={() => setConfirming(null)} disabled={pending}>
              Cancel
            </Btn>
            <Btn
              kind="danger"
              loading={pending}
              onClick={() => confirming && void revoke(confirming)}
            >
              Revoke
            </Btn>
          </>
        }
      >
        <p style={{ margin: 0, fontSize: 13, color: 'var(--text-2)', lineHeight: 1.5 }}>
          Anyone holding this link will see it as expired straight away. This cannot be undone.
        </p>
      </Dialog>
    </Panel>
  );
}
