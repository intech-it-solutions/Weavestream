/** @jest-environment jsdom */
import '@testing-library/jest-dom';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { CreateUserButton } from './create-user-button';

const apiFetch = jest.fn();

jest.mock('../../../../lib/api', () => ({ apiFetch: (...a: unknown[]) => apiFetch(...a) }));
jest.mock('next/navigation', () => ({ useRouter: () => ({ refresh: jest.fn(), push: jest.fn() }) }));
jest.mock('../../../../lib/term-context', () => ({ useTerm: () => ({ one: 'company', many: 'companies' }) }));
jest.mock('../../../../lib/timezone-context', () => ({
  FormattedDateTime: ({ value }: { value: string }) => <span>{value}</span>,
}));
jest.mock('../../../../components/ui', () => ({
  Btn: ({
    children,
    loading: _loading,
    kind: _kind,
    size: _size,
    icon: _icon,
    ...props
  }: React.ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown>) => (
    <button {...props}>{children}</button>
  ),
  Dialog: ({
    open,
    children,
    footer,
  }: {
    open: boolean;
    children: React.ReactNode;
    footer?: React.ReactNode;
  }) =>
    open ? (
      <div role="dialog">
        {children}
        {footer}
      </div>
    ) : null,
  Field: ({
    label,
    htmlFor,
    error,
    children,
  }: {
    label: string;
    htmlFor: string;
    error?: string;
    children: React.ReactNode;
  }) => (
    <div>
      <label htmlFor={htmlFor}>{label}</label>
      {children}
      {error ? <p role="alert">{error}</p> : null}
    </div>
  ),
  Icon: new Proxy({}, { get: () => () => null }),
  Input: (props: React.InputHTMLAttributes<HTMLInputElement>) => <input {...props} />,
  Select: (props: React.SelectHTMLAttributes<HTMLSelectElement>) => <select {...props} />,
  CompanyPicker: () => <div data-testid="company-picker" />,
  Tag: ({ children }: { children: React.ReactNode }) => <span>{children}</span>,
  useToast: () => ({ push: jest.fn() }),
}));

const COMPANY = { id: 'c-1', name: 'Acme', slug: 'acme', archivedAt: null };

function open(props: React.ComponentProps<typeof CreateUserButton> = {}) {
  render(<CreateUserButton {...props} />);
  fireEvent.click(screen.getByRole('button', { name: 'New user' }));
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'a@example.com' } });
  fireEvent.change(screen.getByLabelText('Full name'), { target: { value: 'A' } });
}

async function submit() {
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: /Create & generate link/ }));
  });
}

const bodyOf = (call: unknown[]) => JSON.parse((call[1] as { body: string }).body) as Record<string, unknown>;

describe('CreateUserButton', () => {
  beforeEach(() => jest.clearAllMocks());

  it('sends the membership and shows the setup link (a step-up prompt is apiFetch\'s job)', async () => {
    apiFetch.mockResolvedValue({
      ok: true,
      status: 201,
      data: {
        user: { id: 'u-1', email: 'a@example.com', name: 'A', role: 'CLIENT_USER' },
        setupUrl: 'https://weavestream.example/setup/t',
        expiresAt: '2026-01-02T00:00:00.000Z',
        membership: { id: 'm-1', role: 'READONLY', companyId: 'c-1', expiresAt: null },
      },
    });
    open({ defaultCompany: COMPANY });
    await submit();
    expect(bodyOf(apiFetch.mock.calls[0] as unknown[])).toMatchObject({
      membership: { companyId: 'c-1', role: 'READONLY' },
    });
    expect(screen.getByText('https://weavestream.example/setup/t')).toBeInTheDocument();
  });

  it('shows the server\'s reason when the membership is refused, and keeps the form', async () => {
    apiFetch.mockResolvedValue({
      ok: false,
      status: 403,
      data: null,
      problem: { title: 'Forbidden', detail: 'missing capability MEMBERSHIP_MANAGE for membership.manage' },
    });
    open({ defaultCompany: COMPANY });
    await submit();
    expect(screen.getByRole('alert')).toHaveTextContent('missing capability MEMBERSHIP_MANAGE');
    expect(screen.getByLabelText('Email')).toHaveValue('a@example.com');
  });

  it('stays silent when the step-up prompt is dismissed, and keeps the form', async () => {
    apiFetch.mockResolvedValue({
      ok: false,
      status: 403,
      data: null,
      problem: { detail: 'Confirm your identity', code: 'step_up_required' },
      stepUpCancelled: true,
    });
    open({ defaultCompany: COMPANY });
    await submit();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByRole('button', { name: /Create & generate link/ })).toBeEnabled();
  });

  it('offers no company to someone who may not manage memberships, and can still create', async () => {
    apiFetch.mockResolvedValue({ ok: false, status: 400, data: null });
    open({ canAttach: false });
    fireEvent.change(screen.getByLabelText('Global role'), { target: { value: 'CONTRACTOR' } });
    expect(screen.queryByTestId('company-picker')).toBeNull();
    expect(screen.queryByText(/Attach to a company/)).toBeNull();
    await submit();
    expect(bodyOf(apiFetch.mock.calls[0] as unknown[])).not.toHaveProperty('membership');
  });

  it('opens the company panel for a client role when it is allowed', () => {
    open();
    fireEvent.change(screen.getByLabelText('Global role'), { target: { value: 'CONTRACTOR' } });
    expect(screen.getByTestId('company-picker')).toBeInTheDocument();
  });
});
