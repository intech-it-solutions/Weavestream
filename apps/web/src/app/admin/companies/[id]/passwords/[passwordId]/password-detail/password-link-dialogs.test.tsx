/** @jest-environment jsdom */
import '@testing-library/jest-dom';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { ToastProvider } from '../../../../../../../components/ui';
import { RequestLinkDialog, ShareLinkDialog } from './password-link-dialogs';

const apiFetch = jest.fn();
const copyToClipboard = jest.fn().mockResolvedValue(true);

jest.mock('../../../../../../../lib/api', () => ({
  apiFetch: (...a: unknown[]) => apiFetch(...a),
}));
jest.mock('@weavestream/shared/browser', () => ({
  copyToClipboard: (...a: unknown[]) => copyToClipboard(...a),
}));

// Fictional sentinel: not a real token. Do not "fix" it into a realistic one.
const URL_SENTINEL = 'https://example.invalid/s#SENTINEL-NOT-A-REAL-TOKEN';

const onClose = jest.fn();
const onDone = jest.fn();

beforeEach(() => {
  jest.clearAllMocks();
});

function lastBody(): Record<string, unknown> {
  const init = apiFetch.mock.calls[0]?.[1] as { body: string };
  return JSON.parse(init.body) as Record<string, unknown>;
}

function renderShare(requiresReason = false) {
  render(
    <ToastProvider>
      <ShareLinkDialog
        companyId="co-1"
        passwordId="pw-1"
        passwordName="Core router"
        requiresReason={requiresReason}
        onClose={onClose}
        onDone={onDone}
      />
    </ToastProvider>,
  );
}

function renderRequest() {
  render(
    <ToastProvider>
      <RequestLinkDialog companyId="co-1" passwordId="pw-1" onClose={onClose} onDone={onDone} />
    </ToastProvider>,
  );
}

describe('ShareLinkDialog', () => {
  it('posts the defaults (24 hours, 1 view, no extra fields) and shows the URL once', async () => {
    apiFetch.mockResolvedValue({ ok: true, status: 201, data: { link: {}, url: URL_SENTINEL } });
    renderShare();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Create link' }));
    });
    expect(apiFetch).toHaveBeenCalledWith(
      '/companies/co-1/passwords/pw-1/share-links',
      expect.objectContaining({ method: 'POST' }),
    );
    expect(lastBody()).toEqual({ kind: 'share', fields: [], expiresInHours: 24, maxViews: 1 });

    expect(screen.getByTestId('link-url')).toHaveTextContent(URL_SENTINEL);
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Copy link' }));
    });
    expect(copyToClipboard).toHaveBeenCalledWith(URL_SENTINEL);

    fireEvent.click(screen.getByRole('button', { name: 'Done' }));
    expect(onDone).toHaveBeenCalled();
  });

  it('sends the chosen fields, expiry, views and message', async () => {
    apiFetch.mockResolvedValue({ ok: true, status: 201, data: { link: {}, url: URL_SENTINEL } });
    renderShare();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Username' }));
    fireEvent.click(screen.getByRole('checkbox', { name: /One-time code/ }));
    fireEvent.change(screen.getByLabelText('Expires after'), { target: { value: '168' } });
    fireEvent.change(screen.getByLabelText('Views allowed'), { target: { value: '3' } });
    fireEvent.change(screen.getByLabelText(/Message/), { target: { value: ' Router login ' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Create link' }));
    });
    expect(lastBody()).toEqual({
      kind: 'share',
      fields: ['username', 'totp'],
      expiresInHours: 168,
      maxViews: 3,
      message: 'Router login',
    });
  });

  it('requires a reason only when the password asks for one, and sends it', async () => {
    apiFetch.mockResolvedValue({ ok: true, status: 201, data: { link: {}, url: URL_SENTINEL } });
    renderShare(true);
    const create = screen.getByRole('button', { name: 'Create link' });
    expect(create).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'Ticket 42' } });
    expect(create).toBeEnabled();
    await act(async () => {
      fireEvent.click(create);
    });
    expect(lastBody()).toMatchObject({ kind: 'share', reason: 'Ticket 42' });
  });

  it('has no reason field when none is required', () => {
    renderShare(false);
    expect(screen.queryByLabelText('Reason')).not.toBeInTheDocument();
  });

  it('keeps the dialog open and shows the server error when creation fails', async () => {
    apiFetch.mockResolvedValue({
      ok: false,
      status: 403,
      data: null,
      problem: { title: 'Forbidden', detail: 'Share links are turned off.' },
    });
    renderShare();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Create link' }));
    });
    expect(screen.getByText('Share links are turned off.')).toBeInTheDocument();
    expect(screen.queryByTestId('link-url')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create link' })).toBeInTheDocument();
  });
});

describe('RequestLinkDialog', () => {
  it('ticks password by default and posts a request with the 3 day default', async () => {
    apiFetch.mockResolvedValue({ ok: true, status: 201, data: { link: {}, url: URL_SENTINEL } });
    renderRequest();
    expect(screen.getByRole('checkbox', { name: 'Password' })).toBeChecked();
    expect(screen.getByLabelText('Expires after')).toHaveValue('72');
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Create link' }));
    });
    expect(lastBody()).toEqual({ kind: 'request', fields: ['password'], expiresInHours: 72 });
    expect(screen.getByTestId('link-url')).toHaveTextContent(URL_SENTINEL);
  });

  it('sends several requested fields with a message', async () => {
    apiFetch.mockResolvedValue({ ok: true, status: 201, data: { link: {}, url: URL_SENTINEL } });
    renderRequest();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Username' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'Notes' }));
    fireEvent.change(screen.getByLabelText(/Message/), { target: { value: 'Need the admin login' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Create link' }));
    });
    expect(lastBody()).toEqual({
      kind: 'request',
      fields: ['password', 'username', 'notes'],
      expiresInHours: 72,
      message: 'Need the admin login',
    });
  });

  it('cannot be created with no field ticked', () => {
    renderRequest();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Password' }));
    expect(screen.getByRole('button', { name: 'Create link' })).toBeDisabled();
  });

  it('ignores Escape on the one-time URL, so it cannot be dismissed by accident', async () => {
    apiFetch.mockResolvedValue({ ok: true, status: 201, data: { link: {}, url: URL_SENTINEL } });
    renderRequest();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Create link' }));
    });
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.getByTestId('link-url')).toBeInTheDocument();
    expect(onDone).not.toHaveBeenCalled();
  });
});
