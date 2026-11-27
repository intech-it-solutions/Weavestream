/** @jest-environment jsdom */
import '@testing-library/jest-dom';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { RequestForm } from './request-form';

const apiFetch = jest.fn();

jest.mock('../../lib/api', () => ({ apiFetch: (...a: unknown[]) => apiFetch(...a) }));
jest.mock('../../components/shell/auth-shell', () => ({
  AuthShell: ({
    title,
    subtitle,
    children,
  }: {
    title: string;
    subtitle?: React.ReactNode;
    children: React.ReactNode;
  }) => (
    <main>
      <h1>{title}</h1>
      {subtitle && <p>{subtitle}</p>}
      {children}
    </main>
  ),
}));

// Fictional sentinels, deliberately not realistic. Do not "fix" them.
const TOKEN = 'SENTINEL-TOKEN-NOT-REAL';
const SECRET_VALUE = 'sentinel-typed-password';

function meta(fields: string[], message: string | null = 'Please send the router login') {
  return {
    kind: 'request',
    fields,
    message,
    expiresAt: '2026-12-01T10:00:00.000Z',
  };
}

function route(fields: string[], submit?: unknown) {
  apiFetch.mockImplementation(async (path: string) => {
    if (path === '/public/password-links/lookup') {
      return { ok: true, status: 200, data: meta(fields) };
    }
    if (path === '/public/password-links/submit') {
      return submit ?? { ok: true, status: 200, data: { ok: true } };
    }
    throw new Error(`unexpected ${path}`);
  });
}

async function open(hash: string | null = `#${TOKEN}`) {
  window.history.replaceState(null, '', `/r${hash ?? ''}`);
  await act(async () => {
    render(<RequestForm />);
  });
}

function submitCalls() {
  return apiFetch.mock.calls.filter((c) => c[0] === '/public/password-links/submit');
}

async function send() {
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: 'Send securely' }));
  });
}

beforeEach(() => {
  jest.clearAllMocks();
});

describe('RequestForm', () => {
  it('looks up by POST with the token in the body and clears the fragment', async () => {
    route(['password']);
    await open();
    expect(apiFetch).toHaveBeenCalledWith('/public/password-links/lookup', {
      method: 'POST',
      body: JSON.stringify({ token: TOKEN }),
    });
    expect(window.location.hash).toBe('');
  });

  it('shows the message and ONLY the requested fields', async () => {
    route(['password', 'notes']);
    await open();
    expect(screen.getByText('Please send the router login')).toBeInTheDocument();
    expect(screen.getByLabelText('Password')).toBeInTheDocument();
    expect(screen.getByLabelText('Notes')).toBeInTheDocument();
    expect(screen.queryByLabelText('Username')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Website address')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('One-time code setup')).not.toBeInTheDocument();
  });

  it('has a show/hide control on the password field', async () => {
    route(['password']);
    await open();
    const toggle = screen.getByRole('button', { name: 'Show password' });
    fireEvent.click(toggle);
    expect(screen.getByRole('button', { name: 'Hide password' })).toBeInTheDocument();
  });

  it('submits exactly the requested fields with the token, then shows the thank-you state', async () => {
    route(['username', 'password']);
    await open();
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: ' admin ' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: SECRET_VALUE } });
    await send();
    expect(submitCalls()).toEqual([
      [
        '/public/password-links/submit',
        {
          method: 'POST',
          body: JSON.stringify({ token: TOKEN, username: 'admin', password: SECRET_VALUE }),
        },
      ],
    ]);
    expect(screen.getByRole('heading', { name: 'Thank you' })).toBeInTheDocument();
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument();
    expect(screen.queryByText(SECRET_VALUE)).not.toBeInTheDocument();
  });

  it('parses an otpauth URL client-side into the TOTP config', async () => {
    route(['totp']);
    await open();
    fireEvent.change(screen.getByLabelText('One-time code setup'), {
      target: {
        value: 'otpauth://totp/Acme:u?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60',
      },
    });
    await send();
    const body = JSON.parse((submitCalls()[0]?.[1] as { body: string }).body) as Record<string, unknown>;
    expect(body).toEqual({
      token: TOKEN,
      totp: { secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA256', digits: 8, period: 60 },
    });
  });

  it('accepts a bare base32 secret for TOTP', async () => {
    route(['totp']);
    await open();
    fireEvent.change(screen.getByLabelText('One-time code setup'), {
      target: { value: 'JBSWY3DPEHPK3PXP' },
    });
    await send();
    const body = JSON.parse((submitCalls()[0]?.[1] as { body: string }).body) as {
      totp: unknown;
    };
    expect(body.totp).toEqual({
      secret: 'JBSWY3DPEHPK3PXP',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    });
  });

  it('blocks an empty field and an invalid TOTP before anything is sent', async () => {
    route(['password', 'totp']);
    await open();
    fireEvent.change(screen.getByLabelText('One-time code setup'), { target: { value: 'not base32!' } });
    await send();
    expect(screen.getByText('Password is required.')).toBeInTheDocument();
    expect(screen.getByText(/not a valid setup key/)).toBeInTheDocument();
    expect(submitCalls()).toHaveLength(0);
  });

  it('shows a fixable message on a 400 and keeps the form with what was typed', async () => {
    route(['url'], {
      ok: false,
      status: 400,
      data: null,
      problem: { title: 'Bad Request', detail: 'URL must start with http:// or https://' },
    });
    await open();
    fireEvent.change(screen.getByLabelText('Website address'), { target: { value: 'ftp://x' } });
    await send();
    expect(screen.getByRole('alert')).toHaveTextContent('URL must start with http:// or https://');
    expect(screen.getByLabelText('Website address')).toHaveValue('ftp://x');
    expect(screen.queryByRole('heading', { name: 'Thank you' })).not.toBeInTheDocument();
    expect(screen.queryByText(/has expired/)).not.toBeInTheDocument();
  });

  it('shows the single unavailable state when the submit is a 404 (used or revoked meanwhile)', async () => {
    route(['password'], {
      ok: false,
      status: 404,
      data: null,
      problem: { error: 'LinkUnavailable' },
    });
    await open();
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: SECRET_VALUE } });
    await send();
    expect(screen.getByText(/This link has expired or has already been used/)).toBeInTheDocument();
  });

  it('shows the unavailable state when the lookup is a 404', async () => {
    apiFetch.mockResolvedValue({ ok: false, status: 404, data: null, problem: { error: 'LinkUnavailable' } });
    await open();
    expect(screen.getByText(/This link has expired or has already been used/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Send securely' })).not.toBeInTheDocument();
  });

  it('shows the same unavailable state for a missing fragment without calling the API', async () => {
    route(['password']);
    await open(null);
    expect(screen.getByText(/This link has expired or has already been used/)).toBeInTheDocument();
    expect(apiFetch).not.toHaveBeenCalled();
  });

  it('shows the unavailable state for a share link opened at /r', async () => {
    apiFetch.mockResolvedValue({
      ok: true,
      status: 200,
      data: { kind: 'share', title: 'x', fields: [], message: null, expiresAt: 'x', viewsLeft: 1 },
    });
    await open();
    expect(screen.getByText(/This link has expired or has already been used/)).toBeInTheDocument();
  });

  it('reports a rate limit without calling the link expired', async () => {
    route(['password'], { ok: false, status: 429, data: null });
    await open();
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: SECRET_VALUE } });
    await send();
    expect(screen.getByRole('alert')).toHaveTextContent(/Too many attempts/);
    expect(screen.getByLabelText('Password')).toHaveValue(SECRET_VALUE);
  });
});
