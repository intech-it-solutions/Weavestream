'use client';

import { useEffect, useMemo, useState } from 'react';
import { formatDateTime } from '@weavestream/shared';
import type { PasswordAccessHistoryItem, PasswordAccessHistoryPage } from '@weavestream/shared';
import { apiFetch } from '../../../../../../../lib/api';
import { FormattedRelative, useTimezone } from '../../../../../../../lib/timezone-context';
import {
  Btn,
  DataTable,
  ErrorBanner,
  MobileCardRow,
  Panel,
  useToast,
  type DataColumn,
} from '../../../../../../../components/ui';
import { accessEventLabel, accessWhoLabel } from './access-history-labels';

/** The latest entries shown by default; "Load more" fetches older rows in pages of 25. */
const FIRST_PAGE_SIZE = 5;
const NEXT_PAGE_SIZE = 25;

/**
 * Who has viewed or changed this password, newest first. The latest five
 * entries show by default; "Load more" fetches older rows with the cursor.
 * Metadata only: nothing here is a reveal, and loading it writes no audit
 * row. Staff only: the parent renders it for SUPER_ADMIN and OPERATOR, and
 * the API refuses everyone else.
 */
export function AccessHistoryPanel({
  companyId,
  passwordId,
}: {
  companyId: string;
  passwordId: string;
}) {
  const toast = useToast();
  const basePath = `/companies/${companyId}/passwords/${passwordId}/access-history`;
  const [items, setItems] = useState<PasswordAccessHistoryItem[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [status, setStatus] = useState<'loading' | 'ready' | 'error'>('loading');
  const [loadingMore, setLoadingMore] = useState(false);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await apiFetch<PasswordAccessHistoryPage>(`${basePath}?limit=${FIRST_PAGE_SIZE}`);
        if (cancelled) return;
        if (!res.ok || !res.data) {
          setStatus('error');
          return;
        }
        setItems(res.data.items);
        setNextCursor(res.data.nextCursor);
        setStatus('ready');
      } catch {
        // apiFetch re-throws network failures; show the error state instead of spinning forever.
        if (!cancelled) setStatus('error');
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [basePath]);

  async function loadMore() {
    if (!nextCursor) return;
    setLoadingMore(true);
    try {
      const res = await apiFetch<PasswordAccessHistoryPage>(
        `${basePath}?limit=${NEXT_PAGE_SIZE}&cursor=${encodeURIComponent(nextCursor)}`,
      );
      const data = res.data;
      if (!res.ok || !data) {
        toast.push('Could not load more history', 'danger');
        return;
      }
      setItems((prev) => [...prev, ...data.items]);
      setNextCursor(data.nextCursor);
    } catch {
      toast.push('Could not load more history', 'danger');
    } finally {
      setLoadingMore(false);
    }
  }

  const columns = useMemo<DataColumn<PasswordAccessHistoryItem>[]>(
    () => [
      {
        id: 'when',
        header: 'When',
        width: 150,
        render: (row) => <WhenCell value={row.createdAt} />,
      },
      {
        id: 'who',
        header: 'Who',
        width: 240,
        render: (row) => <WhoText item={row} />,
      },
      {
        id: 'what',
        header: 'What',
        render: (row) => accessEventLabel(row),
      },
    ],
    [],
  );

  return (
    <Panel title="Access history">
      {status === 'loading' && (
        <div style={{ color: 'var(--muted)', fontSize: 12.5 }}>Loading access history…</div>
      )}
      {status === 'error' && (
        <ErrorBanner title="Could not load access history." detail="Reload the page to try again." />
      )}
      {status === 'ready' && (
        <>
          <DataTable
            disableSort
            columns={columns}
            rows={items}
            empty={
              <div style={{ color: 'var(--muted)', fontSize: 12.5 }}>
                No one has viewed or changed this password yet.
              </div>
            }
            renderMobileCard={(row) => (
              <div>
                <MobileCardRow label="When">
                  <WhenCell value={row.createdAt} />
                </MobileCardRow>
                <MobileCardRow label="Who">
                  <WhoText item={row} />
                </MobileCardRow>
                <MobileCardRow label="What">{accessEventLabel(row)}</MobileCardRow>
              </div>
            )}
          />
          {nextCursor && (
            <div style={{ marginTop: 10 }}>
              <Btn kind="outline" size="sm" onClick={() => void loadMore()} loading={loadingMore}>
                Load more
              </Btn>
            </div>
          )}
        </>
      )}
    </Panel>
  );
}

/** Relative age on screen, the exact instant on hover. */
function WhenCell({ value }: { value: string }) {
  const tz = useTimezone();
  return (
    <span title={formatDateTime(value, tz)} style={{ whiteSpace: 'nowrap' }}>
      <FormattedRelative value={value} />
    </span>
  );
}

function WhoText({ item }: { item: PasswordAccessHistoryItem }) {
  const text = accessWhoLabel(item);
  return (
    <span
      title={text}
      style={{ display: 'block', minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
    >
      {text}
    </span>
  );
}
