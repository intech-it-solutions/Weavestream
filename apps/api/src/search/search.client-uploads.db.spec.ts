import { NotFoundException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { runWithTenantContext, type TenantContext } from '@weavestream/shared/server';
import { SearchService } from './search.service.js';
import { UploadsService } from '../uploads/uploads.service.js';
import { PrismaService } from '../prisma/prisma.service.js';
import type { AuthedUser } from '../common/current-user.decorator.js';
import { FULL_PASSWORD_ACCESS } from '../passwords/password-access-policy.js';

/**
 * DB-backed proof of M3: search hits of type `upload` for a client user
 * follow the same read rule as `UploadsService`, so a file name or snippet
 * of a file the client cannot open is never returned, and paging cannot
 * reveal it. The suite also compares the search SQL with
 * `UploadsService.get` upload by upload, so the two rules cannot drift.
 *
 * Opt-in via `WEAVESTREAM_RUN_DB_INTEGRATION_TESTS=1`, like the other
 * `*.db.spec.ts` files. Every row uses the ids below and is removed in
 * `afterAll`. Run locally with:
 *   WEAVESTREAM_RUN_DB_INTEGRATION_TESTS=1 pnpm --filter @weavestream/api test search.client-uploads.db
 */
const describeIfDb =
  process.env.WEAVESTREAM_RUN_DB_INTEGRATION_TESTS === '1' ? describe : describe.skip;

const id = (suffix: string) => `5ad00000-0000-4000-8000-${suffix.padStart(12, '0')}`;

const CLIENT_ID = id('a001');
const OPERATOR_ID = id('a002');
const OTHER_ID = id('a003');
const CO = id('c001');
const CO2 = id('c002'); // another company: its rows must never count for CO
const LAYOUT = id('d001');
const ASSET = id('b001');
const F_VISIBLE = id('f001');
const F_HIDDEN = id('f002');
const ART_VISIBLE = id('a101');
const ART_HIDDEN = id('a102');
const ART_EMBEDDER = id('a103');
const PW_VISIBLE = id('a201');
const PW_HIDDEN = id('a202');
const PW_RESTRICTED = id('a203');
const ART_ARCHIVED = id('a104');
const ART_HTML = id('a105');
const ART_OTHER_CO = id('a106'); // company 2, embeds a company 1 upload
const PW_ARCHIVED = id('a204');
const PW_OTHER_CO = id('a205'); // company 2, visible
const F_ARCHIVED = id('f003'); // visible_to_clients but archived
const ASSET_OTHER_CO = id('b002');

/** A word only this spec's rows contain. */
const WORD = 'wombatfjordzz';

/** Uploads, with what the client should get. */
const U = {
  inVisibleField: id('e001'),
  inHiddenField: id('e002'),
  removedFromHidden: id('e003'),
  panel: id('e004'),
  visibleArticle: id('e005'),
  hiddenArticle: id('e006'),
  embeddedUnlinkedArticle: id('e007'),
  orphanUnlinkedArticle: id('e008'),
  visiblePassword: id('e009'),
  hiddenPassword: id('e00a'),
  restrictedHiddenPassword: id('e00b'),
  ownUnlinked: id('e00c'),
  othersUnlinked: id('e00d'),
  noParentType: id('e00e'),
  archivedArticle: id('e010'),
  archivedPassword: id('e011'),
  archivedAssetField: id('e012'),
  visibleAssetField: id('e013'),
  removedFromArchivedField: id('e014'),
  parentInOtherCompany: id('e015'),
  embeddedOnlyByOtherCompany: id('e016'),
  panelHeldHiddenOnlyInOtherCompany: id('e017'),
  embeddedInHtmlArticle: id('e018'),
  // Linked to an asset that no longer exists, or lives in another company.
  purgedAsset: id('e019'),
  purgedAssetNamedElsewhere: id('e01a'),
  assetInOtherCompany: id('e01b'),
  // Held by a visible and a hidden field at once, and by a visible one twice.
  inVisibleAndHidden: id('e01c'),
  inVisibleTwice: id('e01d'),
  inHiddenAndArchived: id('e01e'),
  // The stored value or version holds the id in upper case.
  upperInHiddenField: id('eaa1'),
  upperInVisibleField: id('eaa2'),
  upperRemovedFromHidden: id('eaa3'),
};
/** Never created: stands for an asset that was purged. */
const PURGED_ASSET = id('b0ff');
/** A company 2 file; never in the client's scope, nor in a company 1 pinned search. */
const OTHER_CO_UPLOAD = id('e0f0');
const ALLOWED: string[] = [
  U.inVisibleField,
  U.panel,
  U.visibleArticle,
  U.embeddedUnlinkedArticle,
  U.visiblePassword,
  U.visibleAssetField,
  U.panelHeldHiddenOnlyInOtherCompany,
  U.embeddedInHtmlArticle,
  U.upperInVisibleField,
  U.inVisibleAndHidden,
  U.inVisibleTwice,
];
const ALL = Object.values(U);
/** The operator is not on this password's own list, so staff do not see its files either. */
const STAFF_VISIBLE = ALL.filter((u) => u !== U.restrictedHiddenPassword);

function actor(role: 'OPERATOR' | 'CLIENT_USER', userId: string): AuthedUser {
  return {
    id: userId,
    email: `search-client-uploads-spec-${role.toLowerCase()}@example.com`,
    role,
    globalAccess: role === 'OPERATOR' ? 'FULL' : null,
    platformCapabilities: [],
    sessionId: id('e100'),
    mfaEnforcementCompletedAt: null,
    mfaPending: false,
    passwordAccess: FULL_PASSWORD_ACCESS,
  };
}

const CLIENT = actor('CLIENT_USER', CLIENT_ID);
const OPERATOR = actor('OPERATOR', OPERATOR_ID);

function ctxFor(user: AuthedUser): TenantContext {
  return {
    userId: user.id,
    role: user.role,
    email: user.email,
    allowedCompanyIds: [CO],
    isSuperAdmin: false,
    globalAccess: user.globalAccess,
    requestId: 'search-client-uploads-spec',
    ip: '127.0.0.1',
    userAgent: 'jest',
  };
}

describeIfDb('search: client upload visibility (DB integration, M3)', () => {
  const prisma = new PrismaService();
  const search = new SearchService(prisma);
  const uploads = new UploadsService(
    prisma,
    {} as never,
    { client: {} } as never,
    { log: async () => undefined } as never,
    { values: { MAX_UPLOAD_MB: 1, ALLOWED_UPLOAD_MIME: '' } } as never,
  );

  async function uploadHits(
    user: AuthedUser,
    extra: { limit?: number; offset?: number; includeArchived?: boolean; companyId?: string } = {},
  ) {
    const result = await runWithTenantContext(ctxFor(user), () =>
      search.search(user, { q: WORD, types: ['upload'], limit: 50, ...extra }),
    );
    return result.items;
  }
  const ids = async (user: AuthedUser, extra: { limit?: number; offset?: number; includeArchived?: boolean; companyId?: string } = {}) =>
    (await uploadHits(user, extra)).map((h) => h.id).sort();
  const sorted = (xs: string[]) => [...xs].sort();

  async function cleanup() {
    await prisma.company.deleteMany({ where: { id: { in: [CO, CO2] } } }); // cascades uploads, articles, passwords, assets
    await prisma.assetField.deleteMany({ where: { assetLayoutId: LAYOUT } });
    await prisma.assetLayout.deleteMany({ where: { id: LAYOUT } });
    await prisma.user.deleteMany({ where: { id: { in: [CLIENT_ID, OPERATOR_ID, OTHER_ID] } } });
  }

  beforeAll(async () => {
    await prisma.$connect();
    await cleanup();
    await prisma.user.createMany({
      data: [
        { id: CLIENT_ID, email: 'search-client-uploads-spec-client@example.com', name: 'Spec Client', passwordHash: 'x', role: 'CLIENT_USER' },
        { id: OPERATOR_ID, email: 'search-client-uploads-spec-operator@example.com', name: 'Spec Operator', passwordHash: 'x', role: 'OPERATOR', globalAccess: 'FULL' },
        { id: OTHER_ID, email: 'search-client-uploads-spec-other@example.com', name: 'Spec Other', passwordHash: 'x', role: 'OPERATOR', globalAccess: 'FULL' },
      ],
    });
    await prisma.company.createMany({
      data: [
        { id: CO, name: 'Search Client Uploads Spec Co', slug: 'search-client-uploads-spec', portalEnabled: true },
        { id: CO2, name: 'Search Client Uploads Spec Other Co', slug: 'search-client-uploads-spec-other', portalEnabled: true },
      ],
    });
    await prisma.assetLayout.create({
      data: {
        id: LAYOUT,
        name: 'Search Client Uploads Spec',
        slug: 'search-client-uploads-spec',
        icon: 'dns',
        color: '#0d7d72',
        fields: {
          create: [
            { id: F_VISIBLE, name: 'Visible docs', slug: 'visible_docs', fieldType: 'FILE', position: 0, visibleToClients: true },
            { id: F_HIDDEN, name: 'Hidden docs', slug: 'hidden_docs', fieldType: 'FILE', position: 1, visibleToClients: false },
            { id: F_ARCHIVED, name: 'Archived docs', slug: 'archived_docs', fieldType: 'FILE', position: 2, visibleToClients: true, archivedAt: new Date('2026-01-01T00:00:00Z') },
          ],
        },
      },
    });
    await prisma.asset.createMany({
      data: [
        { id: ASSET, companyId: CO, assetLayoutId: LAYOUT, visibleToClients: true, name: 'Spec asset' },
        { id: ASSET_OTHER_CO, companyId: CO2, assetLayoutId: LAYOUT, visibleToClients: true, name: 'Other company asset' },
      ],
    });

    const article = (articleId: string, title: string, over: Partial<Prisma.ArticleUncheckedCreateInput> = {}) => ({
      id: articleId,
      companyId: CO,
      title,
      slug: `search-client-uploads-${articleId.slice(-4)}`,
      editorMode: 'markdown',
      markdownSource: 'plain body',
      contentPlaintext: 'plain body',
      ...over,
    });
    await prisma.article.createMany({
      data: [
        article(ART_VISIBLE, 'Spec visible article', { visibleToClients: true }),
        article(ART_HIDDEN, 'Spec hidden article', { visibleToClients: false }),
        article(ART_ARCHIVED, 'Spec archived article', { visibleToClients: true, archivedAt: new Date('2026-01-01T00:00:00Z') }),
        article(ART_HTML, 'Spec html article', {
          visibleToClients: true,
          editorMode: 'html',
          markdownSource: null,
          htmlSource: `<p><img src="/api/v1/companies/${CO}/uploads/${U.embeddedInHtmlArticle.toUpperCase()}/image"></p>`,
          contentPlaintext: '',
        }),
        {
          ...article(ART_OTHER_CO, 'Spec other company article', {
            visibleToClients: true,
            markdownSource: `![x](/api/v1/companies/${CO}/uploads/${U.embeddedOnlyByOtherCompany})`,
          }),
          companyId: CO2,
        },
        article(ART_EMBEDDER, 'Spec embedding article', {
          visibleToClients: true,
          markdownSource: `![x](/api/v1/companies/${CO}/uploads/${U.embeddedUnlinkedArticle})`,
        }),
      ],
    });
    const password = (pid: string, label: string, over: Partial<Prisma.PasswordUncheckedCreateInput>) => ({
      id: pid,
      companyId: CO,
      name: `Spec password ${label}`,
      passwordCiphertext: 'not-a-real-ciphertext',
      createdBy: OPERATOR_ID,
      updatedBy: OPERATOR_ID,
      ...over,
    });
    await prisma.password.createMany({
      data: [
        password(PW_VISIBLE, 'visible', { visibleToClients: true }),
        password(PW_HIDDEN, 'hidden', { visibleToClients: false }),
        password(PW_RESTRICTED, 'restricted', { visibleToClients: false, restrictedToUserIds: [OTHER_ID] }),
        password(PW_ARCHIVED, 'archived', { visibleToClients: true, archivedAt: new Date('2026-01-01T00:00:00Z') }),
        { ...password(PW_OTHER_CO, 'other company', { visibleToClients: true }), companyId: CO2 },
      ],
    });

    const file = (uploadId: string, label: string, over: Partial<Prisma.UploadUncheckedCreateInput> = {}) => ({
      id: uploadId,
      companyId: CO,
      uploaderId: OPERATOR_ID,
      filename: `${WORD} ${label}.txt`,
      mimeType: 'text/plain',
      sizeBytes: 1,
      storageKey: `search-client-uploads-spec/${uploadId}`,
      sha256: '0'.repeat(64),
      attachedToType: 'asset',
      attachedToId: ASSET,
      ...over,
    });
    await prisma.upload.createMany({
      data: [
        file(U.inVisibleField, 'in visible field'),
        file(U.inHiddenField, 'in hidden field'),
        file(U.removedFromHidden, 'removed from hidden field', { visibleToClients: true }),
        file(U.panel, 'panel attachment', { visibleToClients: true }),
        file(U.visibleArticle, 'visible article', { attachedToType: 'article', attachedToId: ART_VISIBLE }),
        file(U.hiddenArticle, 'hidden article', { attachedToType: 'article', attachedToId: ART_HIDDEN }),
        file(U.embeddedUnlinkedArticle, 'embedded unlinked', { attachedToType: 'article', attachedToId: null }),
        file(U.orphanUnlinkedArticle, 'orphan unlinked', { attachedToType: 'article', attachedToId: null }),
        file(U.visiblePassword, 'visible password', { attachedToType: 'password', attachedToId: PW_VISIBLE }),
        file(U.hiddenPassword, 'hidden password', { attachedToType: 'password', attachedToId: PW_HIDDEN }),
        file(U.restrictedHiddenPassword, 'restricted password', { attachedToType: 'password', attachedToId: PW_RESTRICTED }),
        file(U.ownUnlinked, 'own unlinked', { attachedToId: null, uploaderId: CLIENT_ID }),
        file(U.othersUnlinked, 'others unlinked', { attachedToId: null, uploaderId: OPERATOR_ID }),
        file(U.noParentType, 'no parent type', { attachedToType: null, attachedToId: null }),
        file(U.archivedArticle, 'archived article', { attachedToType: 'article', attachedToId: ART_ARCHIVED }),
        file(U.archivedPassword, 'archived password', { attachedToType: 'password', attachedToId: PW_ARCHIVED }),
        file(U.archivedAssetField, 'archived asset field parent', { attachedToType: 'asset_field', attachedToId: F_ARCHIVED }),
        file(U.visibleAssetField, 'visible asset field parent', { attachedToType: 'asset_field', attachedToId: F_VISIBLE }),
        file(U.removedFromArchivedField, 'removed from archived field', { visibleToClients: true }),
        // A company 1 file whose parent lives in company 2: not a valid parent.
        file(U.parentInOtherCompany, 'parent in other company', { attachedToType: 'password', attachedToId: PW_OTHER_CO }),
        // Embedded only by a company 2 article: does not count for company 1.
        file(U.embeddedOnlyByOtherCompany, 'embedded only by other company', { attachedToType: 'article', attachedToId: null }),
        file(U.panelHeldHiddenOnlyInOtherCompany, 'panel, held only by other company value', { visibleToClients: true }),
        file(U.embeddedInHtmlArticle, 'embedded in html article', { attachedToType: 'article', attachedToId: null }),
        file(U.purgedAsset, 'purged asset', { attachedToId: PURGED_ASSET, visibleToClients: true }),
        file(U.purgedAssetNamedElsewhere, 'purged asset, named by another', { attachedToId: PURGED_ASSET }),
        file(U.assetInOtherCompany, 'asset in other company', { attachedToId: ASSET_OTHER_CO, visibleToClients: true }),
        file(U.inVisibleAndHidden, 'in visible and hidden field'),
        file(U.inVisibleTwice, 'in visible field twice'),
        file(U.inHiddenAndArchived, 'in hidden and archived field'),
        file(U.upperInHiddenField, 'upper case in hidden field'),
        file(U.upperInVisibleField, 'upper case in visible field'),
        file(U.upperRemovedFromHidden, 'upper case removed from hidden field', { visibleToClients: true }),
        { ...file(OTHER_CO_UPLOAD, 'other company file', { attachedToId: null }), companyId: CO2 },
      ],
    });
    const entry = (uploadId: string) => ({ uploadId, filename: 'f.txt' });
    await prisma.assetFieldValue.createMany({
      data: [
        { companyId: CO, assetId: ASSET, assetFieldId: F_VISIBLE, value: [entry(U.inVisibleField), entry(U.purgedAssetNamedElsewhere), entry(U.upperInVisibleField.toUpperCase()), entry(U.inVisibleAndHidden), entry(U.inVisibleTwice), entry(U.inVisibleTwice), entry(U.visibleAssetField), entry(U.archivedAssetField), 7, null] },
        { companyId: CO, assetId: ASSET, assetFieldId: F_HIDDEN, value: [entry(U.inHiddenField), entry(U.upperInHiddenField.toUpperCase()), entry(U.inVisibleAndHidden), entry(U.inHiddenAndArchived)] },
        { companyId: CO, assetId: ASSET, assetFieldId: F_ARCHIVED, value: [entry(U.inHiddenAndArchived)] },
        // Company 2 value naming a company 1 upload: must not count for it.
        { companyId: CO2, assetId: ASSET_OTHER_CO, assetFieldId: F_HIDDEN, value: [entry(U.panelHeldHiddenOnlyInOtherCompany)] },
      ],
    });
    // History: one version once held a file in the hidden field, one has
    // JSON of the wrong shape (must be stepped over, not fail the query).
    await prisma.assetVersion.create({
      data: { assetId: ASSET, companyId: CO, version: 1, name: 'Spec asset', fieldValues: { [F_HIDDEN]: [entry(U.removedFromHidden), entry(U.upperRemovedFromHidden.toUpperCase())] } },
    });
    await prisma.assetVersion.create({
      data: { assetId: ASSET, companyId: CO, version: 4, name: 'Spec asset', fieldValues: { [F_ARCHIVED]: [entry(U.removedFromArchivedField)] } },
    });
    await prisma.assetVersion.create({
      data: { assetId: ASSET, companyId: CO, version: 2, name: 'Spec asset', fieldValues: Prisma.JsonNull },
    });
    await prisma.assetVersion.create({
      data: { assetId: ASSET, companyId: CO, version: 3, name: 'Spec asset', fieldValues: { [F_HIDDEN]: 'a string', other: [1, null, { x: 1 }] } },
    });
  });

  afterAll(async () => {
    await cleanup();
    await prisma.$disconnect();
  });

  it('a client gets only the files they could open, from every parent type', async () => {
    expect(await ids(CLIENT)).toEqual(sorted(ALLOWED));
  });

  it('hidden FILE field: hidden; visible FILE field: shown', async () => {
    const got = await ids(CLIENT);
    expect(got).not.toContain(U.inHiddenField);
    expect(got).toContain(U.inVisibleField);
  });

  it('a file removed from a hidden field (version history) stays hidden', async () => {
    expect(await ids(CLIENT)).not.toContain(U.removedFromHidden);
  });

  it('hidden article, hidden password and restricted hidden password files are hidden', async () => {
    const got = await ids(CLIENT);
    for (const hidden of [U.hiddenArticle, U.hiddenPassword, U.restrictedHiddenPassword]) {
      expect(got).not.toContain(hidden);
    }
    expect(got).toContain(U.visibleArticle);
    expect(got).toContain(U.visiblePassword);
  });

  it('an unlinked upload is shown to no client, its uploader included; no parent type is hidden', async () => {
    const got = await ids(CLIENT);
    expect(got).not.toContain(U.ownUnlinked);
    expect(got).not.toContain(U.othersUnlinked);
    expect(got).not.toContain(U.noParentType);
  });

  it('an unlinked article upload shows only while a live visible article embeds it', async () => {
    const got = await ids(CLIENT);
    expect(got).toContain(U.embeddedUnlinkedArticle);
    expect(got).not.toContain(U.orphanUnlinkedArticle);
  });

  it('never returns a hidden file name or snippet, however the page is cut', async () => {
    const seen: string[] = [];
    const text: string[] = [];
    for (let offset = 0; offset < 40; offset += 2) {
      const page = await uploadHits(CLIENT, { limit: 2, offset });
      if (page.length === 0) break;
      for (const hit of page) {
        seen.push(hit.id);
        text.push(JSON.stringify(hit));
      }
    }
    expect(sorted(seen)).toEqual(sorted(ALLOWED));
    for (const hiddenLabel of ['in hidden field', 'removed from hidden field', 'hidden article', 'hidden password', 'restricted password', 'others unlinked', 'no parent type', 'orphan unlinked']) {
      expect(text.join('\n')).not.toContain(hiddenLabel);
    }
  });

  it('includeArchived does not reveal anything extra to a client', async () => {
    expect(await ids(CLIENT, { includeArchived: true })).toEqual(sorted(ALLOWED));
  });

  it('archived article, password and asset_field parents hide their files', async () => {
    const got = await ids(CLIENT);
    for (const hidden of [U.archivedArticle, U.archivedPassword, U.archivedAssetField]) {
      expect(got).not.toContain(hidden);
    }
    expect(got).toContain(U.visibleAssetField);
  });

  it('a file removed from an archived field (version history) stays hidden', async () => {
    expect(await ids(CLIENT)).not.toContain(U.removedFromArchivedField);
  });

  it('cross-company rows never count: parent, embedding article and field value of another company', async () => {
    const got = await ids(CLIENT);
    expect(got).not.toContain(U.parentInOtherCompany);
    expect(got).not.toContain(U.embeddedOnlyByOtherCompany);
    // A hidden-field value in company 2 does not hide the company 1 panel file.
    expect(got).toContain(U.panelHeldHiddenOnlyInOtherCompany);
    // And a company 2 file is outside the client's scope entirely.
    expect(got).not.toContain(OTHER_CO_UPLOAD);
  });

  it('an image in an HTML-mode article (upper-case id in the URL) keeps its file readable', async () => {
    expect(await ids(CLIENT)).toContain(U.embeddedInHtmlArticle);
  });

  it('a file linked to a purged asset, or to one in another company, is hidden', async () => {
    const got = await ids(CLIENT);
    for (const hidden of [U.purgedAsset, U.purgedAssetNamedElsewhere, U.assetInOtherCompany]) {
      expect(got).not.toContain(hidden);
    }
  });

  it('a stored upload id matches whatever its case', async () => {
    const got = await ids(CLIENT);
    expect(got).toContain(U.upperInVisibleField);
    expect(got).not.toContain(U.upperInHiddenField);
    expect(got).not.toContain(U.upperRemovedFromHidden);
  });

  // The uploads trigger deletes the index row of a soft-deleted upload, so
  // the file is gone from search because of that, not because of the client
  // rule. The predicate's `deleted_at IS NULL` is a second line of defence.
  it('a soft-deleted upload is no longer returned (the uploads trigger removes its index row)', async () => {
    await prisma.upload.update({ where: { id: U.panel }, data: { deletedAt: new Date() } });
    try {
      expect(await ids(CLIENT, { includeArchived: true })).not.toContain(U.panel);
    } finally {
      await prisma.upload.update({ where: { id: U.panel }, data: { deletedAt: null } });
    }
  });

  /** Search and single reads must give the same answer for every file. */
  async function expectAgreement(): Promise<Set<string>> {
    const hits = new Set(await ids(CLIENT));
    for (const uploadId of ALL) {
      const readable = await uploads.get(CO, uploadId, CLIENT).then(
        () => true,
        (err: unknown) => {
          if (!(err instanceof NotFoundException)) throw err;
          return false;
        },
      );
      expect({ uploadId, inSearch: hits.has(uploadId) }).toEqual({ uploadId, inSearch: readable });
    }
    return hits;
  }

  it('an asset that is not shown hides all its files, and the two rules agree', async () => {
    await prisma.asset.update({ where: { id: ASSET }, data: { visibleToClients: false } });
    try {
      const hits = await expectAgreement();
      for (const hidden of [U.inVisibleField, U.panel, U.visibleAssetField, U.inVisibleTwice]) {
        expect(hits).not.toContain(hidden);
      }
      expect(hits).toContain(U.visibleArticle);
    } finally {
      await prisma.asset.update({ where: { id: ASSET }, data: { visibleToClients: true } });
    }
  });

  it('a panel attachment without its own flag is hidden, and the two rules agree', async () => {
    await prisma.upload.update({ where: { id: U.panel }, data: { visibleToClients: false } });
    try {
      expect(await expectAgreement()).not.toContain(U.panel);
    } finally {
      await prisma.upload.update({ where: { id: U.panel }, data: { visibleToClients: true } });
    }
  });

  // Redaction, retention and the per-asset cap all remove history rows.
  it('losing the version history makes no file readable that has no flag of its own', async () => {
    await prisma.upload.updateMany({
      where: { companyId: CO, id: { in: [U.removedFromHidden, U.removedFromArchivedField, U.upperRemovedFromHidden] } },
      data: { visibleToClients: false },
    });
    await prisma.assetVersion.deleteMany({ where: { companyId: CO, assetId: ASSET } });
    const hits = await expectAgreement();
    for (const hidden of [U.removedFromHidden, U.removedFromArchivedField, U.upperRemovedFromHidden]) {
      expect(hits).not.toContain(hidden);
    }
  });

  it('with the portal off a client finds nothing, and the two rules agree', async () => {
    await prisma.company.update({ where: { id: CO }, data: { portalEnabled: false } });
    try {
      expect((await expectAgreement()).size).toBe(0);
    } finally {
      await prisma.company.update({ where: { id: CO }, data: { portalEnabled: true } });
    }
  });

  it('the company logo is readable whatever it is attached to', async () => {
    await prisma.company.update({ where: { id: CO }, data: { logoUploadId: U.noParentType } });
    try {
      expect(await expectAgreement()).toContain(U.noParentType);
    } finally {
      await prisma.company.update({ where: { id: CO }, data: { logoUploadId: null } });
    }
  });

  it('agrees with UploadsService.get for every upload', async () => {
    const hits = new Set(await ids(CLIENT));
    // Both answers occur, so agreement is not two empty or two full sets.
    expect(hits.size).toBeGreaterThan(0);
    expect(hits.size).toBeLessThan(ALL.length);
    for (const uploadId of ALL) {
      let readable = true;
      try {
        await uploads.get(CO, uploadId, CLIENT);
      } catch (err) {
        if (!(err instanceof NotFoundException)) throw err;
        readable = false;
      }
      expect({ uploadId, inSearch: hits.has(uploadId) }).toEqual({ uploadId, inSearch: readable });
    }
  });

  it('staff are unaffected by the client rule, except the password allow-list they already had', async () => {
    const got = await ids(OPERATOR, { companyId: CO });
    expect(got).toEqual(sorted(STAFF_VISIBLE));
    // Existing staff rule: the operator is not on this password's own list.
    expect(got).not.toContain(U.restrictedHiddenPassword);
    // Staff do see what the client rule hides.
    expect(got).toContain(U.inHiddenField);
    expect(got).toContain(U.archivedArticle);
  });
});
