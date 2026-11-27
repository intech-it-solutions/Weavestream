/** @jest-environment jsdom */
import '@testing-library/jest-dom';
import { act, fireEvent, render, screen } from '@testing-library/react';
import type { PasswordLinkSummary } from '@weavestream/shared';
import { ToastProvider } from '../../../../../../../components/ui';
import { PasswordLinksPanel } from './password-links-panel';

const apiFetch = jest.fn();
const refresh = jest.fn();

jest.mock('../../../../../../../lib/api', () => ({
  apiFetch: (...a: unknown[]) => apiFetch(...a),
}));
jest.mock('next/navigation', () => ({ useRouter: () => ({ refresh }) }));
jest.mock('../../../../../../../lib/timezone-context', () => ({
  FormattedDateTime: ({ value }: { value: unknown }) => <span>{String(value)}</span>,
}));
jest.mock('../../../../../../../lib/hooks/use-is-mobile', () => ({ useIsMobile: () => false }));

function link(over: Partial<PasswordLinkSummary>): PasswordLinkSummary {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    kind: 'SHARE',
    fields: ['username'],
    message: null,
    expiresAt: '2026-12-01T10:00:00.000Z',
    maxViews: 3,
    viewCount: 1,
    createdBy: { id: '22222222-2222-4222-8222-222222222222', name: 'Alex Staff' },
    createdAt: '2026-11-27T10:00:00.000Z',
    revokedAt: null,
    consumedAt: null,
    status: 'active',
    ...over,
  };
}

const REQ = link({
  id: '33333333-3333-4333-8333-333333333333',
  kind: 'REQUEST',
  maxViews: 1,
  viewCount: 0,
  createdBy: { id: '22222222-2222-4222-8222-222222222222', name: 'Sam Writer' },
});
const USED = link({
  id: '44444444-4444-4444-8444-444444444444',
  status: 'used',
  viewCount: 3,
  createdBy: { id: '22222222-2222-4222-8222-222222222222', name: 'Used Creator' },
});
const REVOKED = link({
  id: '55555555-5555-4555-8555-555555555555',
  status: 'revoked',
  createdBy: { id: '22222222-2222-4222-8222-222222222222', name: 'Revoked Creator' },
});

function renderPanel(links: PasswordLinkSummary[], canManage = true, canReveal = true) {
  render(
    <ToastProvider>
      <PasswordLinksPanel companyId="co-1" passwordId="pw-1" links={links} canManage={canManage} canReveal={canReveal} />
    </ToastProvider>,
  );
}

beforeEach(() => {
  jest.clearAllMocks();
});

describe('PasswordLinksPanel', () => {
  it('lists kind, status, views and creator', () => {
    renderPanel([link({}), REQ, USED]);
    expect(screen.getByText('Links')).toBeInTheDocument();
    expect(screen.getByText('Alex Staff')).toBeInTheDocument();
    expect(screen.getByText('1 / 3')).toBeInTheDocument();
    expect(screen.getByText('3 / 3')).toBeInTheDocument();
    expect(screen.getAllByText('active')).toHaveLength(2);
    expect(screen.getByText('used')).toBeInTheDocument();
    expect(screen.getByText('Sam Writer')).toBeInTheDocument();
  });

  it('offers Revoke on live links only', () => {
    renderPanel([link({}), USED, REVOKED]);
    expect(screen.getAllByRole('button', { name: 'Revoke share link' })).toHaveLength(1);
  });

  it('withholds Revoke on a request link from someone without write access', () => {
    renderPanel([REQ], false);
    expect(screen.queryByRole('button', { name: 'Revoke request link' })).not.toBeInTheDocument();
  });

  it('withholds Revoke on a share link from someone without password.reveal', () => {
    renderPanel([link({})], true, false);
    expect(screen.queryByRole('button', { name: 'Revoke share link' })).not.toBeInTheDocument();
  });

  it('confirms, then revokes through DELETE and refreshes', async () => {
    apiFetch.mockResolvedValue({ ok: true, status: 200, data: { ok: true } });
    renderPanel([link({})]);
    fireEvent.click(screen.getByRole('button', { name: 'Revoke share link' }));
    expect(apiFetch).not.toHaveBeenCalled();
    const dialog = screen.getByRole('dialog', { name: 'Revoke link?' });
    await act(async () => {
      fireEvent.click(dialog.querySelector('footer button:last-child') as HTMLButtonElement);
    });
    expect(apiFetch).toHaveBeenCalledWith(
      '/companies/co-1/passwords/pw-1/share-links/11111111-1111-4111-8111-111111111111',
      { method: 'DELETE' },
    );
    expect(refresh).toHaveBeenCalled();
  });

  it('shows the server error and does not refresh when revoke fails', async () => {
    apiFetch.mockResolvedValue({
      ok: false,
      status: 403,
      data: null,
      problem: { title: 'Forbidden', detail: 'You cannot revoke this link.' },
    });
    renderPanel([link({})]);
    fireEvent.click(screen.getByRole('button', { name: 'Revoke share link' }));
    const dialog = screen.getByRole('dialog', { name: 'Revoke link?' });
    await act(async () => {
      fireEvent.click(dialog.querySelector('footer button:last-child') as HTMLButtonElement);
    });
    expect(screen.getByText('You cannot revoke this link.')).toBeInTheDocument();
    expect(refresh).not.toHaveBeenCalled();
  });
});
