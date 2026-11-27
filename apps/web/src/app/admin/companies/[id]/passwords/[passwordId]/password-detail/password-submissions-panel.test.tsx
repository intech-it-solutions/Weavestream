/** @jest-environment jsdom */
import '@testing-library/jest-dom';
import { act, fireEvent, render, screen } from '@testing-library/react';
import type { PasswordSubmissionSummary } from '@weavestream/shared';
import { ToastProvider } from '../../../../../../../components/ui';
import { PasswordSubmissionsBanner } from './password-submissions-panel';

const apiFetch = jest.fn();
const refresh = jest.fn();

jest.mock('../../../../../../../lib/api', () => ({
  apiFetch: (...a: unknown[]) => apiFetch(...a),
}));
jest.mock('next/navigation', () => ({ useRouter: () => ({ refresh }) }));
jest.mock('../../../../../../../lib/timezone-context', () => ({
  FormattedDateTime: ({ value }: { value: unknown }) => <span>{String(value)}</span>,
}));

const SID = '11111111-1111-4111-8111-111111111111';
const BASE = `/companies/co-1/passwords/pw-1/submissions/${SID}`;

function sub(over: Partial<PasswordSubmissionSummary> = {}): PasswordSubmissionSummary {
  return {
    id: SID,
    status: 'PENDING',
    fields: ['username', 'password'],
    submittedAt: '2026-11-27T10:00:00.000Z',
    submitterIp: '203.0.113.9',
    decidedAt: null,
    decidedBy: null,
    passwordChangedSinceSubmission: false,
    ...over,
  };
}

function renderBanner(submissions: PasswordSubmissionSummary[], canManage = true, canReveal = true) {
  render(
    <ToastProvider>
      <PasswordSubmissionsBanner
        companyId="co-1"
        passwordId="pw-1"
        submissions={submissions}
        canManage={canManage}
        canReveal={canReveal}
      />
    </ToastProvider>,
  );
}

const open = () => fireEvent.click(screen.getByRole('button', { name: 'Review' }));

beforeEach(() => jest.clearAllMocks());

describe('PasswordSubmissionsBanner', () => {
  it('renders nothing unless a submission is pending', () => {
    renderBanner([sub({ status: 'ACCEPTED' }), sub({ status: 'REJECTED' })]);
    expect(screen.queryByText('Customer submitted new details')).not.toBeInTheDocument();
  });

  it('shows the banner naming the fields, without any value', () => {
    renderBanner([sub()]);
    expect(screen.getByText('Customer submitted new details')).toBeInTheDocument();
    expect(screen.getByText(/Username, Password/)).toBeInTheDocument();
    expect(apiFetch).not.toHaveBeenCalled();
  });

  it('keeps values hidden until Reveal, then shows them via the audited endpoint', async () => {
    apiFetch.mockResolvedValue({ ok: true, status: 200, data: { username: 'cust@acme.test', password: 'fake-pass-1' } });
    renderBanner([sub()]);
    open();
    expect(screen.queryByTestId('submitted-password')).not.toBeInTheDocument();
    expect(screen.getByText(/recorded in the audit log/)).toBeInTheDocument();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Reveal values' }));
    });
    expect(apiFetch).toHaveBeenCalledWith(`${BASE}/reveal`, { method: 'POST' });
    expect(screen.getByTestId('submitted-username')).toHaveTextContent('cust@acme.test');
    expect(screen.getByTestId('submitted-password')).toHaveTextContent('fake-pass-1');
    fireEvent.click(screen.getByRole('button', { name: 'Hide values' }));
    expect(screen.queryByTestId('submitted-password')).not.toBeInTheDocument();
  });

  it('offers no Reveal without password.reveal', () => {
    renderBanner([sub()], true, false);
    open();
    expect(screen.queryByRole('button', { name: 'Reveal values' })).not.toBeInTheDocument();
    expect(screen.getByText(/do not have permission/)).toBeInTheDocument();
  });

  it('warns when the password changed since the submission', () => {
    renderBanner([sub({ passwordChangedSinceSubmission: true })]);
    open();
    expect(screen.getByRole('alert')).toHaveTextContent(/overwrite those newer changes/);
  });

  it('Accept posts, refreshes and closes', async () => {
    apiFetch.mockResolvedValue({ ok: true, status: 200, data: { ok: true, passwordChangedSinceSubmission: false } });
    renderBanner([sub()]);
    open();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Accept' }));
    });
    expect(apiFetch).toHaveBeenCalledWith(`${BASE}/accept`, { method: 'POST' });
    expect(refresh).toHaveBeenCalled();
  });

  it('Reject asks first, then posts', async () => {
    apiFetch.mockResolvedValue({ ok: true, status: 200, data: { ok: true } });
    renderBanner([sub()]);
    open();
    fireEvent.click(screen.getByRole('button', { name: 'Reject' }));
    expect(apiFetch).not.toHaveBeenCalled();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Reject and delete details' }));
    });
    expect(apiFetch).toHaveBeenCalledWith(`${BASE}/reject`, { method: 'POST' });
    expect(refresh).toHaveBeenCalled();
  });

  it('hides Accept and Reject from someone without write access', () => {
    renderBanner([sub()], false, true);
    open();
    expect(screen.queryByRole('button', { name: 'Accept' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Reject' })).not.toBeInTheDocument();
  });

  it('shows the server error and does not refresh when Accept fails', async () => {
    apiFetch.mockResolvedValue({
      ok: false,
      status: 409,
      data: null,
      problem: { title: 'Conflict', detail: 'This submission has already been decided.' },
    });
    renderBanner([sub()]);
    open();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Accept' }));
    });
    expect(screen.getByText('This submission has already been decided.')).toBeInTheDocument();
    expect(refresh).not.toHaveBeenCalled();
  });
});
