import { AssetsService } from './assets.service.js';

/**
 * A HaloPSA sync record with section data, read as a CLIENT_USER through
 * `get` and `list`. The section names the Halo user id, another person's
 * email and the integration name, so any leak of those shows in the JSON.
 * Staff still receive the section, so the test can fail.
 */

const CO = '00000000-0000-4000-8000-0000000000c2';
const ASSET = '00000000-0000-4000-8000-0000000000a2';
const LAYOUT = '00000000-0000-4000-8000-0000000000d2';
const F_VISIBLE = '00000000-0000-4000-8000-0000000000f3';
const INTEGRATION = '00000000-0000-4000-8000-0000000000b2';
const STAFF_ID = '00000000-0000-4000-8000-0000000000e2';
const HALO_USER_ID = 'halo-user-88412';
const OTHER_EMAIL = 'other.person@example.com';
const INTEGRATION_NAME = 'Acme Halo Production';

const client = { id: 'client-2', role: 'CLIENT_USER' } as never;
const staff = { id: 'staff-2', role: 'OPERATOR' } as never;

const SECTION = {
  title: 'Halo user',
  groups: [
    {
      key: 'account',
      title: 'Account',
      rows: [
        { kind: 'text', label: 'Halo user ID', value: HALO_USER_ID },
        { kind: 'text', label: 'Other email', value: OTHER_EMAIL },
      ],
    },
  ],
};

function field(id: string, slug: string, visibleToClients: boolean) {
  return {
    id, slug, name: slug, fieldType: 'TEXT', position: 0, isPrimary: false,
    visibleToClients, options: {}, archivedAt: null, showInTable: true,
  };
}

function assetRow() {
  return {
    id: ASSET, companyId: CO, assetLayoutId: LAYOUT, name: 'Halo person',
    externalId: HALO_USER_ID, externalSource: `halopsa:${INTEGRATION}`, archivedAt: null,
    createdBy: STAFF_ID, updatedBy: STAFF_ID, createdAt: new Date(0), updatedAt: new Date(0),
    assetLayout: {
      id: LAYOUT, name: 'People', slug: 'people', icon: 'person', color: '#000',
      fields: [field(F_VISIBLE, 'job_title', true)],
    },
    fieldValues: [{ assetFieldId: F_VISIBLE, value: 'Engineer' }],
  };
}

function build() {
  const syncRow = {
    id: 'sync-1',
    externalId: HALO_USER_ID,
    assetId: ASSET,
    lastSyncedAt: new Date('2026-11-01T00:00:00Z'),
    lastSyncedFieldChecksums: { [F_VISIBLE]: 'a' },
    sectionData: SECTION,
    fieldDiffs: {},
    state: 'active',
    sourceKind: 'user',
    resource: { resourceKey: 'users' },
    companyMapping: {
      externalOrgId: '1',
      integration: { id: INTEGRATION, driver: 'halopsa', name: INTEGRATION_NAME, config: {} },
    },
  };
  const syncFindMany = jest.fn(async ({ where }: { where: Record<string, unknown> }) => {
    if ('sectionData' in where) return [syncRow];
    if ('targetKind' in where) return [];
    return [syncRow];
  });
  const prisma = {
    asset: {
      findFirst: jest.fn().mockResolvedValue(assetRow()),
      findMany: jest.fn().mockResolvedValue([assetRow()]),
    },
    integrationSyncRecord: { findMany: syncFindMany },
    assetField: { findMany: jest.fn().mockResolvedValue([]) },
    assetFieldValue: { findMany: jest.fn().mockResolvedValue([]) },
    user: { findMany: jest.fn().mockResolvedValue([{ id: STAFF_ID, name: 'Sam Staff', email: 's@example.com' }]) },
  };
  const service = new AssetsService(
    prisma as never, {} as never, {} as never, {} as never, {} as never,
    {} as never, {} as never, { isStarred: jest.fn().mockResolvedValue(false) } as never, {} as never,
  );
  for (const name of ['hydrateFileFields', 'hydrateAssetReferences', 'hydrateTagFields']) {
    jest.spyOn(service as never, name as never).mockResolvedValue(undefined as never);
  }
  return { service, syncFindMany };
}

const NO_METADATA = {
  externalId: null,
  externalSource: null,
  createdBy: null,
  updatedBy: null,
  createdByUser: null,
  updatedByUser: null,
  lastSyncedAt: null,
  syncedFieldIds: [],
  syncSources: [],
  provenance: [],
  integrationSections: [],
};

function expectNoHaloLeak(value: unknown) {
  const json = JSON.stringify(value);
  expect(json).not.toContain(HALO_USER_ID);
  expect(json).not.toContain(OTHER_EMAIL);
  expect(json).not.toContain(INTEGRATION_NAME);
  expect(json).not.toContain(INTEGRATION);
}

describe('HaloPSA asset as a client (get)', () => {
  it('returns no integration metadata, sections or Halo identifiers', async () => {
    const { service, syncFindMany } = build();
    const out = await service.get(client, CO, ASSET);
    expect(out).toMatchObject(NO_METADATA);
    expect(out).toMatchObject({ name: 'Halo person', fieldValues: { job_title: 'Engineer' } });
    expectNoHaloLeak(out);
    expect(syncFindMany).not.toHaveBeenCalled();
  });

  it('staff still receive the section, with the integration name', async () => {
    const { service } = build();
    const out = await service.get(staff, CO, ASSET);
    expect(out.integrationSections).toHaveLength(1);
    expect(out.integrationSections![0]).toMatchObject({
      integrationName: INTEGRATION_NAME,
      section: { title: 'Halo user' },
    });
  });
});

describe('HaloPSA asset as a client (list)', () => {
  it('returns no integration metadata, sections or Halo identifiers on any row', async () => {
    const { service, syncFindMany } = build();
    const { items } = await service.list(client, CO, {});
    expect(items[0]).toMatchObject(NO_METADATA);
    expectNoHaloLeak(items);
    expect(syncFindMany).not.toHaveBeenCalled();
  });

  it('staff still see the sync metadata on the row', async () => {
    const { service } = build();
    const { items } = await service.list(staff, CO, {});
    expect(items[0]).toMatchObject({ externalId: HALO_USER_ID, createdBy: STAFF_ID });
    expect(items[0]!.syncSources).toHaveLength(1);
  });
});
