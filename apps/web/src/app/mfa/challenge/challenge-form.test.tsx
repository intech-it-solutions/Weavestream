/** @jest-environment jsdom */
import '@testing-library/jest-dom';
import { act, fireEvent, render, screen } from '@testing-library/react';
import MfaChallengeForm from './challenge-form';

const apiFetch = jest.fn();
const push = jest.fn();

jest.mock('next/navigation', () => ({ useRouter: () => ({ push, refresh: jest.fn() }) }));
jest.mock('../../../lib/api', () => ({ apiFetch: (...a: unknown[]) => apiFetch(...a) }));
jest.mock('../../../components/ui', () => ({
  Btn: ({
    children,
    loading: _loading,
    kind: _kind,
    size: _size,
    ...props
  }: React.ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown>) => (
    <button {...props}>{children}</button>
  ),
  Field: ({
    label,
    htmlFor,
    error,
    children,
  }: {
    label: string;
    htmlFor?: string;
    error?: string;
    children: React.ReactNode;
  }) => (
    <>
      <label htmlFor={htmlFor}>{label}</label>
      {children}
      {error && <span role="alert">{error}</span>}
    </>
  ),
  Input: (props: React.InputHTMLAttributes<HTMLInputElement>) => <input {...props} />,
}));

/** Enters a code and submits the form, then waits for the failed verify to settle. */
async function submitCode(code: string) {
  render(<MfaChallengeForm />);
  fireEvent.change(screen.getByLabelText('Authenticator or backup code'), { target: { value: code } });
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
  });
}

describe('MfaChallengeForm', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('shows the server message when the code was already used', async () => {
    apiFetch.mockResolvedValue({
      ok: false,
      status: 401,
      problem: { status: 401, detail: 'That code was already used. Wait for the next one.' },
    });

    await submitCode('123456');

    expect(screen.getByRole('alert')).toHaveTextContent('That code was already used. Wait for the next one.');
    expect(push).not.toHaveBeenCalled();
  });

  it('falls back to the fixed text when the failure has no message', async () => {
    apiFetch.mockResolvedValue({ ok: false, status: 401, problem: undefined });

    await submitCode('123456');

    expect(screen.getByRole('alert')).toHaveTextContent('Invalid code.');
  });

  it('shows the fixed text for a 5xx, which carries only a title', async () => {
    apiFetch.mockResolvedValue({
      ok: false,
      status: 500,
      problem: { status: 500, title: 'Internal Server Error' },
    });

    await submitCode('123456');

    expect(screen.getByRole('alert')).toHaveTextContent('Invalid code.');
    expect(screen.queryByText('Internal Server Error')).toBeNull();
  });

  it('shows the rate-limit message on 429, as the step-up dialog does', async () => {
    apiFetch.mockResolvedValue({ ok: false, status: 429, problem: { status: 429, detail: 'Too many requests' } });

    await submitCode('123456');

    expect(screen.getByRole('alert')).toHaveTextContent('Too many attempts. Wait a moment and try again.');
  });
});
