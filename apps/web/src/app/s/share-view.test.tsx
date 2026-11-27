/** @jest-environment jsdom */
import '@testing-library/jest-dom';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { ShareView } from './share-view';

const apiFetch = jest.fn();
const copyToClipboard = jest.fn().mockResolvedValue(true);

jest.mock('../../lib/api', () => ({ apiFetch: (...a: unknown[]) => apiFetch(...a) }));
jest.mock('@weavestream/shared/browser', () => ({
  copyToClipboard: (...a: unknown[]) => copyToClipboard(...a),
}));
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
const META = {
  kind: 'share',
  title: 'Core router',
  fields: ['username', 'totp'],
  message: 'Here is the router login',
  expiresAt: '2026-12-01T10:00:00.000Z',
  viewsLeft: 2,
};
const REVEAL = {
  password: 'sentinel-password-value',
  username: 'sentinel-user',
  totp: {
    code: '123456',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    validUntil: new Date(Date.now() + 20_000).toISOString(),
  },
  viewsLeft: 1,
};

function route(overrides: Record<string, unknown> = {}) {
  apiFetch.mockImplementation(async (path: string) => {
    if (overrides[path]) return overrides[path];
    if (path === '/public/password-links/lookup') return { ok: true, status: 200, data: META };
    if (path === '/public/password-links/reveal') return { ok: true, status: 200, data: REVEAL };
    throw new Error(`unexpected ${path}`);
  });
}

const DEAD = { ok: false, status: 404, data: null, problem: { error: 'LinkUnavailable' } };

async function open(hash: string | null = `#${TOKEN}`) {
  window.history.replaceState(null, '', `/s${hash ?? ''}`);
  await act(async () => {
    render(<ShareView />);
  });
}

function revealCalls() {
  return apiFetch.mock.calls.filter((c) => c[0] === '/public/password-links/reveal');
}

beforeEach(() => {
  jest.clearAllMocks();
});

describe('ShareView', () => {
  it('looks the link up by POST with the token in the body, and clears the fragment', async () => {
    route();
    await open();
    expect(apiFetch).toHaveBeenCalledWith('/public/password-links/lookup', {
      method: 'POST',
      body: JSON.stringify({ token: TOKEN }),
    });
    // The token never appears in a request path, and is gone from the address bar.
    expect(apiFetch.mock.calls.every((c) => !String(c[0]).includes(TOKEN))).toBe(true);
    expect(window.location.hash).toBe('');
    expect(window.location.pathname).toBe('/s');
  });

  it('shows the title, message and views left, and does NOT reveal on load', async () => {
    route();
    await open();
    expect(screen.getByRole('heading', { name: 'Core router' })).toBeInTheDocument();
    expect(screen.getByText('Here is the router login')).toBeInTheDocument();
    expect(screen.getByText(/viewed 2 more times/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Reveal password' })).toBeInTheDocument();
    expect(revealCalls()).toHaveLength(0);
    expect(screen.queryByText('sentinel-password-value')).not.toBeInTheDocument();
  });

  it('reveals only on click, with the token in the body, and shows values with copy buttons', async () => {
    route();
    await open();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Reveal password' }));
    });
    expect(revealCalls()).toEqual([
      ['/public/password-links/reveal', { method: 'POST', body: JSON.stringify({ token: TOKEN }) }],
    ]);
    expect(screen.getByText('sentinel-password-value')).toBeInTheDocument();
    expect(screen.getByText('sentinel-user')).toBeInTheDocument();
    expect(screen.getByText('123456')).toBeInTheDocument();
    expect(screen.getByText(/Code valid for \d+s/)).toBeInTheDocument();
    expect(screen.getByText(/1 more time\./)).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Copy Password' }));
    });
    expect(copyToClipboard).toHaveBeenCalledWith('sentinel-password-value');
    // No second reveal came from showing it.
    expect(revealCalls()).toHaveLength(1);
  });

  it('says the link is used up when the last view was just consumed', async () => {
    route({
      '/public/password-links/reveal': { ok: true, status: 200, data: { ...REVEAL, viewsLeft: 0 } },
    });
    await open();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Reveal password' }));
    });
    expect(screen.getByText(/now used up/)).toBeInTheDocument();
    expect(
      screen.getByText(/Keep this page open while you copy what you need\. If you reload or close it, ask the sender for a new link\./),
    ).toBeInTheDocument();
  });

  it('never tells the visitor a reload would reveal again (the fragment is gone after the first read)', async () => {
    route();
    await open();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Reveal password' }));
    });
    expect(screen.getByText(/1 more time\./)).toBeInTheDocument();
    expect(
      screen.getByText(/Keep this page open while you copy what you need\. If you reload or close it, ask the sender for a new link\./),
    ).toBeInTheDocument();
    expect(screen.queryByText(/uses one/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/reloading will not show it again/i)).not.toBeInTheDocument();
  });

  it('shows the single unavailable state when the lookup is a 404', async () => {
    route({ '/public/password-links/lookup': DEAD });
    await open();
    expect(screen.getByText(/This link has expired or has already been used/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Reveal password' })).not.toBeInTheDocument();
  });

  it('shows the same unavailable state when the fragment is missing, without calling the API', async () => {
    route();
    await open(null);
    expect(screen.getByText(/This link has expired or has already been used/)).toBeInTheDocument();
    expect(apiFetch).not.toHaveBeenCalled();
  });

  it('shows the unavailable state for a request link opened at /s', async () => {
    route({
      '/public/password-links/lookup': {
        ok: true,
        status: 200,
        data: { kind: 'request', fields: ['password'], message: null, expiresAt: META.expiresAt },
      },
    });
    await open();
    expect(screen.getByText(/This link has expired or has already been used/)).toBeInTheDocument();
  });

  it('shows the unavailable state when the reveal itself is a 404 (last view taken elsewhere)', async () => {
    route({ '/public/password-links/reveal': DEAD });
    await open();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Reveal password' }));
    });
    expect(screen.getByText(/This link has expired or has already been used/)).toBeInTheDocument();
    expect(screen.queryByText('sentinel-password-value')).not.toBeInTheDocument();
  });

  it('does not call a rate-limited lookup "expired"', async () => {
    route({ '/public/password-links/lookup': { ok: false, status: 429, data: null } });
    await open();
    expect(screen.getByText(/Something went wrong/)).toBeInTheDocument();
    expect(screen.queryByText(/has expired/)).not.toBeInTheDocument();
  });

  it('keeps the Reveal button and reports a rate limit on the reveal POST', async () => {
    route({ '/public/password-links/reveal': { ok: false, status: 429, data: null } });
    await open();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Reveal password' }));
    });
    expect(screen.getByRole('alert')).toHaveTextContent(/Too many attempts/);
    expect(screen.getByRole('button', { name: 'Reveal password' })).toBeInTheDocument();
  });

  it('disables Reveal when no views are left', async () => {
    route({
      '/public/password-links/lookup': { ok: true, status: 200, data: { ...META, viewsLeft: 0 } },
    });
    await open();
    expect(screen.getByRole('button', { name: 'Reveal password' })).toBeDisabled();
  });
});
