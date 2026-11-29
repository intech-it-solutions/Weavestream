import { requireMe } from '../../lib/server-api/auth';
import { serverApiFetch } from '../../lib/server-api/core';
import { isClientUser, meTabIdsFor, type MeTabId } from '../../lib/roles';
import { getSettings } from '../../lib/server-api/settings';
import { PageBody, PageHeader } from '../../components/shell/page-header';
import { Panel } from '../../components/ui';
import { MeTabs } from './me-tabs';
import type { ApiKeySummary, McpConnectionSummary } from '@weavestream/shared';
import type { SsoLinkStatus } from './sso-link';

type Session = {
  id: string;
  ip: string | null;
  userAgent: string | null;
  createdAt: string;
  expiresAt: string;
  current: boolean;
};


export default async function MePage({
  searchParams,
}: {
  searchParams: Promise<{ tab?: string; sso?: string | string[] }>;
}) {
  const sp = await searchParams;
  const me = await requireMe();
  const sessionsRes = await serverApiFetch<Session[]>('/me/sessions');
  const sessions = sessionsRes.data ?? [];
  // Closed to client users: not asked for, and their tabs are not shown.
  const client = isClientUser(me);
  const apiKeysRes = client ? null : await serverApiFetch<ApiKeySummary[]>('/me/api-keys');
  const apiKeys = apiKeysRes?.ok ? (apiKeysRes.data ?? []) : [];
  const connectionsRes = client
    ? null
    : await serverApiFetch<McpConnectionSummary[]>('/me/mcp-connections');
  const connections = connectionsRes?.ok ? (connectionsRes.data ?? []) : [];
  // Single sign-on: shown only when the instance has it on. A failed lookup
  // hides the section rather than blocking the page.
  const ssoRes = client ? null : await serverApiFetch<SsoLinkStatus>('/auth/sso/link/status');
  const sso = ssoRes?.ok && ssoRes.data?.enabled === true ? ssoRes.data : null;
  const ssoResult = typeof sp.sso === 'string' && sp.sso !== '' ? sp.sso : null;
  // Request-scoped cache: the root layout already loaded settings.
  const { apiKeysEnabled, mcpRemoteEnabled, mcpClientPolicy } = await getSettings();

  // The link callback returns to `/me?sso=<result>`: land where the result is shown.
  const tabIds = meTabIdsFor(me.role);
  const initialTab: MeTabId = tabIds.includes(sp.tab as MeTabId)
    ? (sp.tab as MeTabId)
    : ssoResult !== null
      ? 'security'
      : 'profile';

  return (
    <>
      <PageHeader
        crumbs={[{ label: 'Account', href: '/me' }, { label: 'Profile' }]}
        title="Your profile"
        description={
          client
            ? 'Manage your profile, security, and sessions.'
            : 'Manage your profile, memberships, security, sessions, API keys, and AI connections.'
        }
      />
      <PageBody>
        <Panel noPad>
          <MeTabs
            initialTab={initialTab}
            me={me}
            sessions={sessions}
            apiKeys={apiKeys}
            apiKeysLoadFailed={apiKeysRes !== null && !apiKeysRes.ok}
            apiKeysEnabled={apiKeysEnabled}
            connections={connections}
            connectionsLoadFailed={connectionsRes !== null && !connectionsRes.ok}
            mcpRemoteEnabled={mcpRemoteEnabled}
            mcpClientPolicy={mcpClientPolicy}
            sso={sso}
            ssoResult={ssoResult}
          />
        </Panel>
      </PageBody>
    </>
  );
}
