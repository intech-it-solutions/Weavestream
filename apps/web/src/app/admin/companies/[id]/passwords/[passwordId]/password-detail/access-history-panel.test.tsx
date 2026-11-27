/** @jest-environment jsdom */
import '@testing-library/jest-dom';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { PasswordAccessHistoryItem, PasswordAccessHistoryPage } from '@weavestream/shared';
import { AccessHistoryPanel } from './access-history-panel';

const apiFetch = jest.fn();
const toast = { push: jest.fn() };

jest.mock('next/navigation', () => ({
  useRouter: () => ({ push: jest.fn(), refresh: jest.fn(), replace: jest.fn() }),
}));
jest.mock('../../../../../../../lib/api', () => ({
  apiFetch: (...a: unknown[]) => apiFetch(...a),
}));
jest.mock('../../../../../../../lib/hooks/use-is-mobile', () => ({ useIsMobile: () => false }));
jest.mock('../../../../../../../lib/timezone-context', () => ({
  useTimezone: () => 'UTC',
  FormattedRelative: ({ value }: { value: string }) => <span>{value}</span>,
}));
// The real DataTable and MobileCardRow are used; only the chrome around them is stubbed.
jest.mock('../../../../../../../components/ui', () => {
  const table = jest.requireActual('../../../../../../../components/ui/data-table');
  return {
    DataTable: table.DataTable,
    MobileCardRow: table.MobileCardRow,
    Btn: ({ children, loading, ...p }: React.ButtonHTMLAttributes<HTMLButtonElement> & { loading?: boolean }) => (
      <button {...p} disabled={p.disabled || loading}>
        {children}
      </button>
    ),
    Panel: ({ title, actions, children }: { title: string; actions?: React.ReactNode; children: React.ReactNode }) => (
      <section aria-label={title}>
        {actions}
        {children}
      </section>
    ),
    ErrorBanner: ({ title, detail }: { title: string; detail?: string }) => (
      <div role="alert">
        <strong>{title}</strong>
        {detail ? <span>{detail}</span> : null}
      </div>
    ),
    useToast: () => toast,
  };
});

const COMPANY = 'co-1';
const PASSWORD = 'pw-1';
const PATH = `/companies/${COMPANY}/passwords/${PASSWORD}/access-history`;

function item(over: Partial<PasswordAccessHistoryItem> & { id: string }): PasswordAccessHistoryItem {
  return {
    action: 'password.revealed',
    createdAt: '2026-03-01T10:00:00.000Z',
    actor: { id: 'u-1', name: 'Ops' },
    via: 'session',
    ...over,
  };
}

function page(items: PasswordAccessHistoryItem[], nextCursor: string | null = null): PasswordAccessHistoryPage {
  return { items, nextCursor };
}

beforeEach(() => {
  apiFetch.mockReset();
  toast.push.mockReset();
});

describe('AccessHistoryPanel rows', () => {
  it('renders each row with a plain-English "What" and a "Who" that names the channel', async () => {
    apiFetch.mockResolvedValue({
      ok: true,
      status: 200,
      data: page([
        item({ id: 'a1', action: 'password.revealed' }),
        item({ id: 'a2', action: 'password.revealed', version: 2, actor: null, via: 'api-key' }),
        item({ id: 'a3', action: 'password.created', actor: { id: 'u-2', name: 'Dana' } }),
        item({ id: 'a4', action: 'password.updated', via: 'mcp' }),
        item({ id: 'a5', action: 'password.archived' }),
        item({ id: 'a6', action: 'password.restored' }),
        item({ id: 'a7', action: 'password.version.restored', version: 3 }),
      ]),
    });
    render(<AccessHistoryPanel companyId={COMPANY} passwordId={PASSWORD} />);

    expect(await screen.findByText('Revealed password')).toBeInTheDocument();
    expect(screen.getByText('Revealed version 2')).toBeInTheDocument();
    expect(screen.getByText('Created')).toBeInTheDocument();
    expect(screen.getByText('Edited')).toBeInTheDocument();
    expect(screen.getByText('Archived')).toBeInTheDocument();
    expect(screen.getByText('Restored')).toBeInTheDocument();
    expect(screen.getByText('Restored version 3')).toBeInTheDocument();

    expect(screen.getByText('Deleted user · via API key')).toBeInTheDocument();
    expect(screen.getByText('Edited').closest('tr')).toHaveTextContent('Ops · via MCP');
    expect(screen.getByText('Dana')).toBeInTheDocument();
  });

  it('requests only the latest five entries by default', async () => {
    apiFetch.mockResolvedValue({ ok: true, status: 200, data: page([]) });
    render(<AccessHistoryPanel companyId={COMPANY} passwordId={PASSWORD} />);
    await waitFor(() => expect(apiFetch).toHaveBeenCalledWith(`${PATH}?limit=5`));
    expect(apiFetch).toHaveBeenCalledTimes(1);
  });

  it('shows the five latest rows on first render, with Load more for older ones', async () => {
    const five = [1, 2, 3, 4, 5].map((n) => item({ id: `r${n}`, action: 'password.updated' }));
    apiFetch.mockResolvedValue({ ok: true, status: 200, data: page(five, 'r5') });
    render(<AccessHistoryPanel companyId={COMPANY} passwordId={PASSWORD} />);
    expect(await screen.findAllByText('Edited')).toHaveLength(5);
    expect(screen.getByRole('button', { name: 'Load more' })).toBeInTheDocument();
  });

  it('shows the absolute time as a tooltip on the When column', async () => {
    apiFetch.mockResolvedValue({ ok: true, status: 200, data: page([item({ id: 'a1' })]) });
    render(<AccessHistoryPanel companyId={COMPANY} passwordId={PASSWORD} />);
    await screen.findByText('Revealed password');
    // The absolute time, in the viewer's zone, sits on the element's tooltip.
    const when = document.querySelector('[title*="2026"]');
    expect(when).not.toBeNull();
    expect(when).toHaveTextContent('2026-03-01T10:00:00.000Z');
  });
});

describe('AccessHistoryPanel states', () => {
  it('shows the empty-state copy when nobody has touched the password', async () => {
    apiFetch.mockResolvedValue({ ok: true, status: 200, data: page([]) });
    render(<AccessHistoryPanel companyId={COMPANY} passwordId={PASSWORD} />);
    expect(
      await screen.findByText('No one has viewed or changed this password yet.'),
    ).toBeInTheDocument();
  });

  it('shows an error banner when the request is refused', async () => {
    apiFetch.mockResolvedValue({ ok: false, status: 403, data: null });
    render(<AccessHistoryPanel companyId={COMPANY} passwordId={PASSWORD} />);
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load access history.');
    expect(screen.queryByText('No one has viewed or changed this password yet.')).not.toBeInTheDocument();
  });

  it('shows the error banner on a network failure too', async () => {
    apiFetch.mockRejectedValue(new TypeError('Failed to fetch'));
    render(<AccessHistoryPanel companyId={COMPANY} passwordId={PASSWORD} />);
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load access history.');
  });

  it('shows a loading line until the first page arrives', async () => {
    let resolve: (v: unknown) => void = () => {};
    apiFetch.mockReturnValue(new Promise((r) => (resolve = r)));
    render(<AccessHistoryPanel companyId={COMPANY} passwordId={PASSWORD} />);
    expect(screen.getByText('Loading access history…')).toBeInTheDocument();
    resolve({ ok: true, status: 200, data: page([]) });
    expect(await screen.findByText('No one has viewed or changed this password yet.')).toBeInTheDocument();
  });
});

describe('AccessHistoryPanel paging', () => {
  it('offers Load more only while a cursor is present, and appends the next page', async () => {
    apiFetch
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        data: page([item({ id: 'a1', action: 'password.created' })], 'a1'),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        data: page([item({ id: 'a0', action: 'password.archived' })], null),
      });
    render(<AccessHistoryPanel companyId={COMPANY} passwordId={PASSWORD} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Load more' }));
    await waitFor(() =>
      expect(apiFetch).toHaveBeenLastCalledWith(`${PATH}?limit=25&cursor=a1`),
    );
    expect(await screen.findByText('Archived')).toBeInTheDocument();
    expect(screen.getByText('Created')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
  });

  it('keeps the rows already shown and reports when a further page fails', async () => {
    apiFetch
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        data: page([item({ id: 'a1', action: 'password.created' })], 'a1'),
      })
      .mockResolvedValueOnce({ ok: false, status: 500, data: null });
    render(<AccessHistoryPanel companyId={COMPANY} passwordId={PASSWORD} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Load more' }));
    await waitFor(() =>
      expect(toast.push).toHaveBeenCalledWith('Could not load more history', 'danger'),
    );
    expect(screen.getByText('Created')).toBeInTheDocument();
  });
});
