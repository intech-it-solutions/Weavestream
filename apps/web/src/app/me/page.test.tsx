const serverApiFetch = jest.fn();
const requireMe = jest.fn();
jest.mock('../../lib/server-api/core', () => ({
  serverApiFetch: (...a: unknown[]) => serverApiFetch(...a),
}));
jest.mock('../../lib/server-api/auth', () => ({ requireMe: () => requireMe() }));
jest.mock('../../lib/server-api/settings', () => ({
  getSettings: async () => ({ apiKeysEnabled: true, mcpRemoteEnabled: true, mcpClientPolicy: 'any' }),
}));
jest.mock('../../components/shell/page-header', () => ({ PageBody: () => null, PageHeader: () => null }));
jest.mock('../../components/ui', () => ({ Panel: () => null }));
jest.mock('./me-tabs', () => ({ MeTabs: () => null }));

import type { ReactElement } from 'react';
import MePage from './page';

const asked = () => serverApiFetch.mock.calls.map(([path]) => path as string);

/** The props handed to `MeTabs`, the innermost element of the page. */
async function tabProps(role: string): Promise<Record<string, unknown>> {
  requireMe.mockResolvedValue({ role, memberships: [], platformCapabilities: [] });
  const page = (await MePage({ searchParams: Promise.resolve({}) })) as ReactElement<{ children: ReactElement[] }>;
  const body = page.props.children[1] as ReactElement<{ children: ReactElement<{ children: ReactElement }> }>;
  return body.props.children.props.children.props as Record<string, unknown>;
}

beforeEach(() => {
  serverApiFetch.mockReset().mockImplementation(async (path: string) =>
    path === '/auth/sso/link/status'
      ? { ok: true, data: { enabled: true, linked: false, providerName: 'IdP' } }
      : { ok: true, data: [] },
  );
});

describe('my account', () => {
  it('asks a client user for nothing that is closed to them, and shows no sign-on section', async () => {
    expect((await tabProps('CLIENT_USER')).sso).toBeNull();
    expect(asked()).toEqual(['/me/sessions']);
  });

  it('still offers staff the sign-on section', async () => {
    expect((await tabProps('OPERATOR')).sso).toMatchObject({ enabled: true });
    expect(asked()).toContain('/auth/sso/link/status');
  });
});
