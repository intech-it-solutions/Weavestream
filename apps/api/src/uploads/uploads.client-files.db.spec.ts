import { NotFoundException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { UploadsService } from './uploads.service.js';
import { PrismaService } from '../prisma/prisma.service.js';
import type { AuthedUser } from '../common/current-user.decorator.js';
import { FULL_PASSWORD_ACCESS } from '../passwords/password-access-policy.js';

/**
 * DB-backed proof of H3: a CLIENT_USER cannot reach a file held by a FILE
 * field hidden from clients, including a file later removed from that field
 * (found through the asset's version history). Runs the real SQL.
 *
 * Opt-in via `WEAVESTREAM_RUN_DB_INTEGRATION_TESTS=1`, like the other
 * `*.db.spec.ts` files. Every row uses the ids below and is removed in
 * `afterAll`. Run locally with:
 *   WEAVESTREAM_RUN_DB_INTEGRATION_TESTS=1 pnpm --filter @weavestream/api test uploads.client-files.db
 */
const describeIfDb =
  process.env.WEAVESTREAM_RUN_DB_INTEGRATION_TESTS === '1' ? describe : describe.skip;

const id = (suffix: string) => `3fc00000-0000-4000-8000-${suffix.padStart(12, '0')}`;

const COMPANY = id('c001');
const LAYOUT = id('d001');
const ASSET = id('b001');
const OTHER_ASSET = id('b002');
const FIELD_VISIBLE = id('f001');
const FIELD_HIDDEN = id('f002');
const FIELD_ARCHIVED = id('f003');

const U = {
  inHidden: id('e001'),
  inVisible: id('e002'),
  inBoth: id('e003'),
  inArchived: id('e004'),
  panel: id('e005'),
  removedFromHidden: id('e006'),
  removedFromVisible: id('e007'),
  unlinkedOwn: id('e008'),
  // Values and history that hold the id in upper case (saved before ids were
  // lower-cased on write). The suffixes are letters so the case matters.
  upperInHidden: id('eaa1'),
  upperInVisible: id('eaa2'),
  upperRemovedFromHidden: id('eaa3'),
  mixedInHidden: id('eabc'),
  removedFromArchived: id('e009'),
  removedFromDeleted: id('e00a'),
  // On ASSET's panel, but held by a hidden field of another asset.
  heldByOtherAssetHidden: id('e00b'),
};

function actor(role: 'OPERATOR' | 'CLIENT_USER'): AuthedUser {
  return {
    id: id(role === 'OPERATOR' ? 'a001' : 'a002'),
    email: `uploads-client-files-spec-${role.toLowerCase()}@example.com`,
    role,
    globalAccess: role === 'OPERATOR' ? 'FULL' : null,
    platformCapabilities: [],
    sessionId: id('a003'),
    mfaEnforcementCompletedAt: null,
    mfaPending: false,
    passwordAccess: FULL_PASSWORD_ACCESS,
  };
}

const OPERATOR = actor('OPERATOR');
const CLIENT = actor('CLIENT_USER');

describeIfDb('uploads: client access to files in hidden FILE fields (DB integration)', () => {
  const prisma = new PrismaService();
  const uploads = new UploadsService(
    prisma,
    {} as never,
    { client: {} } as never,
    { log: async () => undefined } as never,
    { values: { MAX_UPLOAD_MB: 1, ALLOWED_UPLOAD_MIME: '' } } as never,
  );

  async function cleanup() {
    await prisma.upload.deleteMany({ where: { companyId: COMPANY } });
    await prisma.asset.deleteMany({ where: { companyId: COMPANY } });
    await prisma.assetField.deleteMany({ where: { assetLayoutId: LAYOUT } });
    await prisma.assetLayout.deleteMany({ where: { id: LAYOUT } });
    await prisma.company.deleteMany({ where: { id: COMPANY } });
  }

  const readable = async (uploadId: string, who: AuthedUser) => {
    try {
      await uploads.get(COMPANY, uploadId, who);
      return true;
    } catch (err) {
      if (err instanceof NotFoundException) return false;
      throw err;
    }
  };

  beforeAll(async () => {
    await prisma.$connect();
    await cleanup();
    await prisma.company.create({
      data: { id: COMPANY, name: 'Uploads Client Files Spec Co', slug: 'uploads-client-files-spec', portalEnabled: true },
    });
    await prisma.assetLayout.create({
      data: {
        id: LAYOUT,
        name: 'Uploads Client Files Spec',
        slug: 'uploads-client-files-spec',
        icon: 'dns',
        color: '#0d7d72',
        fields: {
          create: [
            { id: FIELD_VISIBLE, name: 'Visible docs', slug: 'visible_docs', fieldType: 'FILE', position: 0, visibleToClients: true },
            {
              id: FIELD_HIDDEN,
              name: 'Hidden docs',
              slug: 'hidden_docs',
              fieldType: 'FILE',
              position: 1,
              visibleToClients: false,
            },
            {
              id: FIELD_ARCHIVED,
              name: 'Archived docs',
              slug: 'archived_docs',
              fieldType: 'FILE',
              position: 2,
              visibleToClients: true,
              archivedAt: new Date('2026-01-01T00:00:00Z'),
            },
          ],
        },
      },
    });
    await prisma.asset.create({
      data: { id: ASSET, companyId: COMPANY, assetLayoutId: LAYOUT, visibleToClients: true, name: 'Spec asset' },
    });
    await prisma.asset.create({
      data: { id: OTHER_ASSET, companyId: COMPANY, assetLayoutId: LAYOUT, visibleToClients: true, name: 'Other spec asset' },
    });
    const row = (uploadId: string, over: Partial<Prisma.UploadUncheckedCreateInput> = {}) => ({
      id: uploadId,
      companyId: COMPANY,
      filename: `${uploadId}.png`,
      mimeType: 'image/png',
      sizeBytes: 10,
      storageKey: `uploads-client-files-spec/${uploadId}`,
      sha256: 'abc',
      isImage: true,
      attachedToType: 'asset',
      attachedToId: ASSET,
      ...over,
    });
    await prisma.upload.createMany({
      data: [
        row(U.inHidden),
        row(U.inVisible),
        row(U.inBoth),
        row(U.inArchived),
        row(U.panel, { visibleToClients: true }),
        row(U.removedFromHidden, { visibleToClients: true }),
        row(U.removedFromVisible, { visibleToClients: true }),
        row(U.upperInHidden),
        row(U.upperInVisible),
        row(U.upperRemovedFromHidden, { visibleToClients: true }),
        row(U.mixedInHidden),
        row(U.removedFromArchived, { visibleToClients: true }),
        row(U.removedFromDeleted, { visibleToClients: true }),
        row(U.heldByOtherAssetHidden),
        row(U.unlinkedOwn, { attachedToId: null, uploaderId: null }),
      ],
    });
    const entry = (uploadId: string) => ({ uploadId, filename: `${uploadId}.png` });
    await prisma.assetFieldValue.createMany({
      data: [
        { companyId: COMPANY, assetId: ASSET, assetFieldId: FIELD_VISIBLE, value: [entry(U.inVisible), entry(U.inBoth), entry(U.upperInVisible.toUpperCase())] },
        { companyId: COMPANY, assetId: ASSET, assetFieldId: FIELD_HIDDEN, value: [
          entry(U.inHidden),
          entry(U.inBoth),
          entry(U.upperInHidden.toUpperCase()),
          // Neither all upper nor all lower case.
          entry(U.mixedInHidden.replace('eab', 'eAb').replace('3fc', '3Fc')),
          7,
          null,
        ] },
        { companyId: COMPANY, assetId: OTHER_ASSET, assetFieldId: FIELD_HIDDEN, value: [entry(U.heldByOtherAssetHidden)] },
        { companyId: COMPANY, assetId: ASSET, assetFieldId: FIELD_ARCHIVED, value: [entry(U.inArchived)] },
      ],
    });
    // Version history. Files in no current value, once held by a hidden or a
    // visible field; plus rows with JSON of the wrong shape, which the
    // lookup must step over rather than fail on.
    const versions: Array<{ version: number; fieldValues: Prisma.InputJsonValue | typeof Prisma.JsonNull }> = [
      { version: 1, fieldValues: { [FIELD_HIDDEN]: [entry(U.removedFromHidden)] } },
      { version: 2, fieldValues: { [FIELD_VISIBLE]: [entry(U.removedFromVisible)] } },
      { version: 3, fieldValues: Prisma.JsonNull },
      { version: 4, fieldValues: [] },
      { version: 5, fieldValues: 'not an object' },
      { version: 6, fieldValues: { [FIELD_HIDDEN]: 'a string', [FIELD_VISIBLE]: null, other: 42 } },
      { version: 7, fieldValues: { [FIELD_HIDDEN]: [1, 'x', null, [], { noUploadId: true }, { uploadId: 7 }] } },
      { version: 8, fieldValues: { [FIELD_HIDDEN]: [entry(U.upperRemovedFromHidden.toUpperCase())] } },
      { version: 9, fieldValues: { [FIELD_ARCHIVED]: [entry(U.removedFromArchived)] } },
      // A field that no longer exists.
      { version: 10, fieldValues: { [id('f0ff')]: [entry(U.removedFromDeleted)] } },
    ];
    for (const v of versions) {
      await prisma.assetVersion.create({
        data: { assetId: ASSET, companyId: COMPANY, version: v.version, name: 'Spec asset', fieldValues: v.fieldValues },
      });
    }
  });

  afterAll(async () => {
    await cleanup();
    await prisma.$disconnect();
  });

  it('denies a client a file held only by a hidden FILE field', async () => {
    expect(await readable(U.inHidden, CLIENT)).toBe(false);
  });

  it('denies a client a file held only by an archived FILE field', async () => {
    expect(await readable(U.inArchived, CLIENT)).toBe(false);
  });

  it('allows a client a file held by a visible FILE field, alone or beside a hidden one', async () => {
    expect(await readable(U.inVisible, CLIENT)).toBe(true);
    expect(await readable(U.inBoth, CLIENT)).toBe(true);
  });

  it('allows a client a plain panel attachment', async () => {
    expect(await readable(U.panel, CLIENT)).toBe(true);
  });

  it('denies a client a file removed from a hidden field, found through version history', async () => {
    expect(await readable(U.removedFromHidden, CLIENT)).toBe(false);
  });

  it('allows a client a file history only ever held in a visible field', async () => {
    expect(await readable(U.removedFromVisible, CLIENT)).toBe(true);
  });

  it('tolerates null, array, string and mixed-shape version JSON', async () => {
    // Versions 3 to 7 above hold malformed values; the panel upload is
    // still answered correctly, so the history query did not fail on them.
    expect(await readable(U.panel, CLIENT)).toBe(true);
    expect(await readable(U.removedFromHidden, CLIENT)).toBe(false);
  });

  it('denies a client an unlinked asset upload that is not theirs', async () => {
    expect(await readable(U.unlinkedOwn, CLIENT)).toBe(false);
  });

  it('allows staff every one of them', async () => {
    for (const uploadId of Object.values(U)) {
      expect(await readable(uploadId, OPERATOR)).toBe(true);
    }
  });

  it('filters a client photo listing the same way, and leaves staff the full list', async () => {
    const clientPage = await uploads.listPhotos(COMPANY, { actor: CLIENT, limit: 50 });
    expect(clientPage.items.map((i) => i.id).sort()).toEqual(
      [U.inVisible, U.inBoth, U.panel, U.removedFromVisible, U.upperInVisible].sort(),
    );
    const staffPage = await uploads.listPhotos(COMPANY, { actor: OPERATOR, limit: 50 });
    expect(staffPage.items).toHaveLength(Object.keys(U).length);
  });

  it('matches a stored id whatever its case, in values and in history', async () => {
    expect(await readable(U.upperInHidden, CLIENT)).toBe(false);
    expect(await readable(U.mixedInHidden, CLIENT)).toBe(false);
    expect(await readable(U.upperRemovedFromHidden, CLIENT)).toBe(false);
    expect(await readable(U.upperInVisible, CLIENT)).toBe(true);
  });

  // What an asset copy asks, so that it leaves these files out.
  it('names the files a hidden, archived or deleted field holds or held, on any asset', async () => {
    const all = Object.values(U).map((uploadId) => ({ id: uploadId, attachedToId: ASSET }));
    const withheld = await uploads.withheldByFields(COMPANY, all);
    expect(withheld).toEqual(
      new Set([U.inHidden, U.upperInHidden, U.mixedInHidden, U.inArchived, U.heldByOtherAssetHidden, U.removedFromHidden, U.upperRemovedFromHidden, U.removedFromArchived, U.removedFromDeleted]),
    );
    expect(await uploads.withheldByFields(id('c0ff'), all)).toEqual(new Set());
  });

  it.each([
    ['archived', { archivedAt: new Date('2026-01-01T00:00:00Z') }],
    ['not shown', { visibleToClients: false }],
  ])('denies a client every file of an asset that is %s', async (_n, change) => {
    await prisma.asset.update({ where: { id: ASSET }, data: change });
    try {
      for (const uploadId of Object.values(U)) expect(await readable(uploadId, CLIENT)).toBe(false);
      expect((await uploads.listPhotos(COMPANY, { actor: CLIENT, limit: 50 })).items).toEqual([]);
    } finally {
      await prisma.asset.update({ where: { id: ASSET }, data: { archivedAt: null, visibleToClients: true } });
    }
  });

  // Last: it removes the asset. A purge cascades values and versions but
  // leaves the uploads, so nothing is left to say which were hidden.
  it('refuses a client every linked file once the asset is purged; staff keep them', async () => {
    await prisma.asset.deleteMany({ where: { id: ASSET, companyId: COMPANY } });
    for (const uploadId of Object.values(U)) {
      expect(await readable(uploadId, CLIENT)).toBe(false);
      expect(await readable(uploadId, OPERATOR)).toBe(true);
    }
    expect((await uploads.listPhotos(COMPANY, { actor: CLIENT, limit: 50 })).items).toEqual([]);
  });
});
