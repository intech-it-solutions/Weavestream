import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import Link from 'next/link';
import { requireMe } from '../../../../../../lib/server-api/auth';
import { getSettings } from '../../../../../../lib/server-api/settings';
import { getCompanyDetail } from '../../../../../../lib/server-api/companies';
import { getAsset } from '../../../../../../lib/server-api/assets';
import { throwUnlessFound } from '../../../../../../lib/server-api/core';
import {
  getCompanyPasswordFolders,
  getPasswordDetailResult,
  listPasswordLinks,
  listPasswordSubmissions,
  listPasswordVersions,
} from '../../../../../../lib/server-api/passwords';
import { canReadCompany, canWriteCompany, hasCapability, isOperator } from '../../../../../../lib/roles';
import { canRevealCompanyPasswords } from '@weavestream/shared';
import {
  DetailTitle,
  PageBody,
} from '../../../../../../components/shell/page-header';
import { TopBar } from '../../../../../../components/shell/top-bar';
import { ErrorBanner, LayoutSwatch, Tag } from '../../../../../../components/ui';
import { buildTerm } from '../../../../../../lib/term';
import { companyCrumbs } from '../../../../../../lib/company-crumbs';
import { PasswordDetailClient } from './password-detail/password-detail-client';
import { PasswordHeaderActions } from './password-detail/password-header-actions';

export const metadata: Metadata = { title: 'Password' };

/**
 * Phase 10 — Admin password detail.
 *
 * Server-rendered scaffold: all plaintext (password, TOTP secret,
 * decrypted notes) is fetched by the client components when the user
 * explicitly requests it. The server only receives non-secret fields
 * and the decrypted `notes` text, which is returned by `GET /:id`.
 */
export default async function PasswordDetailPage({
  params,
}: {
  params: Promise<{ id: string; passwordId: string }>;
}) {
  const { id: companyId, passwordId } = await params;
  const me = await requireMe();
  const settings = await getSettings();
  const term = buildTerm(settings);

  const [companyRes, passwordResult, folders] = await Promise.all([
    getCompanyDetail(companyId),
    getPasswordDetailResult(companyId, passwordId),
    getCompanyPasswordFolders(companyId),
  ]);
  const company = throwUnlessFound(companyRes, `/companies/${companyId}`);

  // A non-allowlisted operator gets 403 from the API (a CLIENT_USER gets
  // 404, handled by `notFound()` below so existence stays hidden). Render
  // a clear "no access" state rather than a bare not-found — the
  // credential is real, the viewer just isn't on its internal access
  // list. Return before fetching versions/asset so the denied path issues
  // no further (also-denied) requests.
  if (passwordResult.status === 403) {
    return (
      <>
        <TopBar
          crumbs={companyCrumbs(
            term,
            company,
            {
              label: 'Passwords',
              href: `/admin/companies/${companyId}/passwords`,
            },
            { label: 'Restricted' },
          )}
        />
        <PageBody>
          <DetailTitle
            leading={<LayoutSwatch icon="lock" color="var(--muted)" size={48} />}
            name="Restricted credential"
          />
          <ErrorBanner
            tone="warn"
            title="You don't have access to this credential"
            detail="This credential is restricted to specific internal users. Ask a workspace admin to add you to its internal access list."
          >
            <Link
              href={`/admin/companies/${companyId}/passwords`}
              style={{ color: 'var(--accent)', textDecoration: 'underline' }}
            >
              Back to passwords
            </Link>
          </ErrorBanner>
        </PageBody>
      </>
    );
  }

  const password = passwordResult.data;
  if (!password) notFound();

  const manage = canWriteCompany(me, company.id);
  const [versions, links, submissions, linkedAsset] = await Promise.all([
    listPasswordVersions(companyId, passwordId),
    listPasswordLinks(companyId, passwordId),
    // The review queue needs `password.write` (like the request links it
    // belongs to); skip the call for read-only staff instead of 403ing.
    manage ? listPasswordSubmissions(companyId, passwordId) : Promise.resolve([]),
    password.assetId
      ? getAsset(companyId, password.assetId)
      : Promise.resolve(null),
  ]);

  // `password.reveal`: gates the share action and revealing a submission.
  const reveal = canRevealCompanyPasswords(me, company.id);
  // Access history is staff-only (SUPER_ADMIN or OPERATOR), and the endpoint
  // also needs company read access. The client re-checks the staff role.
  const canViewAccessHistory = isOperator(me.role) && canReadCompany(me, company.id);
  const manageInternalAccess = manage && hasCapability(me, 'MEMBERSHIP_MANAGE');
  const folder = password.folderId
    ? folders.find((f) => f.id === password.folderId)
    : null;

  return (
    <>
      <TopBar
        crumbs={companyCrumbs(
          term,
          company,
          { label: 'Passwords', href: `/admin/companies/${companyId}/passwords` },
          { label: password.name },
        )}
        // One row, not two. The credential's own actions ride in the
        // breadcrumb row beside the global cluster, and the identity
        // block that used to share the old sub-row now heads the body.
        right={
          <PasswordHeaderActions
            companyId={companyId}
            password={password}
            folders={folders}
            canManage={manage}
            canReveal={reveal}
            generatorDefaults={settings.passwordGeneratorDefaults}
            shareLinksEnabled={settings.passwordShareLinksEnabled}
          />
        }
      />
      <PageBody>
        <DetailTitle
          leading={
            <LayoutSwatch
              icon="lock"
              color={password.color ?? 'var(--accent)'}
              size={48}
            />
          }
          name={password.name}
          // These describe the credential — who can see it, whether a
          // reason is required, where it is embedded — so they sit with
          // its name now that the row they shared with the buttons is
          // gone.
          tags={
            <>
              {password.visibleToClients ? (
                <Tag tone="accent">client-visible</Tag>
              ) : (
                <Tag tone="outline">internal</Tag>
              )}
              {password.requireReasonToView && (
                <Tag tone="warn">reason required</Tag>
              )}
              {password.archivedAt && <Tag tone="default">archived</Tag>}
              {password.assetId && (
                <Tag tone="accent">
                  embedded on
                  <Link
                    href={`/admin/companies/${companyId}/assets/${password.assetId}`}
                    style={{
                      color: 'inherit',
                      textDecoration: 'underline',
                      marginLeft: 4,
                    }}
                  >
                    asset
                  </Link>
                </Tag>
              )}
            </>
          }
        />
        <PasswordDetailClient
          companyId={companyId}
          password={password}
          versions={versions}
          canManage={manage}
          canManageInternalAccess={manageInternalAccess}
          canViewAccessHistory={canViewAccessHistory}
          passwordAccessMode={settings.passwordAccessMode}
          folderName={folder?.name ?? null}
          assetName={linkedAsset?.name ?? null}
          me={{ id: me.id, role: me.role }}
          links={links}
          submissions={submissions}
          canReveal={reveal}
        />
      </PageBody>
    </>
  );
}
