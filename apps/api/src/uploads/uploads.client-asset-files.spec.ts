import { NotFoundException } from '@nestjs/common';
import { Prisma, type Upload } from '@prisma/client';
import { clientReadableUploadSql } from './client-upload-visibility.js';
import { UploadsService } from './uploads.service.js';

/**
 * H3: a CLIENT_USER must not reach a file that is stored in a FILE field
 * hidden from clients (field `visibleToClients = false` or archived), even
 * though the upload row only records the asset id.
 */

const CO = 'c1';
const clientActor = { id: 'client-1', role: 'CLIENT_USER' } as never;
const staffActor = { id: 'staff-1', role: 'OPERATOR' } as never;

function upload(over: Partial<Upload> & { id: string }): Upload {
  return {
    companyId: CO,
    uploaderId: 'staff-1',
    filename: 'f.png',
    mimeType: 'image/png',
    sizeBytes: 10,
    storageKey: `k-${over.id}`,
    sha256: 'abc',
    isImage: true,
    width: null,
    height: null,
    thumbnailKey: null,
    attachedToType: 'asset',
    attachedToId: 'asset-1',
    visibleToClients: false,
    deletedAt: null,
    createdAt: new Date('2026-01-01T00:00:00Z'),
    ...over,
  };
}

interface FieldValueRow {
  value: unknown;
  assetField: { visibleToClients: boolean; archivedAt: Date | null };
}

/** A FILE field value row holding the given upload ids. */
function fileValue(
  uploadIds: string[],
  field: { visibleToClients: boolean; archivedAt?: Date | null },
): FieldValueRow {
  return {
    value: uploadIds.map((uploadId) => ({ uploadId, filename: 'f.png' })),
    assetField: { visibleToClients: field.visibleToClients, archivedAt: field.archivedAt ?? null },
  };
}

/** A row of the version-history lookup: the upload sat in a hidden/archived/missing field. */
interface HistoryRow {
  uploadId: string;
}

/** `liveAssets`: ids of the assets that still exist in the company. */
function build(
  rows: Upload[],
  fieldValues: FieldValueRow[],
  history: HistoryRow[] = [],
  liveAssets: string[] = ['asset-1'],
) {
  const assetFindMany = jest
    .fn()
    .mockImplementation(async (args: { where: { id: { in: string[] } } }) =>
      liveAssets.filter((assetId) => args.where.id.in.includes(assetId)).map((assetId) => ({ id: assetId })),
    );
  // What Postgres answers for the two raw lookups, told apart by their FROM.
  // The stored id is matched the way the query asks (lower-cased or not).
  const fieldQuery = jest.fn((query: Prisma.Sql) => {
    const ids = query.values.find((v): v is string[] => Array.isArray(v)) ?? [];
    const fold = /lower\(e\.elem ->> 'uploadId'\) = ANY/.test(query.sql);
    const out = new Map<string, boolean>();
    for (const row of fieldValues) {
      if (!Array.isArray(row.value)) continue;
      for (const entry of row.value as Array<{ uploadId: string }>) {
        const held = fold ? entry.uploadId.toLowerCase() : entry.uploadId;
        if (!ids.includes(held)) continue;
        const visible = row.assetField.visibleToClients && row.assetField.archivedAt === null;
        out.set(held, (out.get(held) ?? false) || visible);
      }
    }
    return [...out].map(([uploadId, visible]) => ({ uploadId, visible }));
  });
  const historyQuery = jest.fn((_query: Prisma.Sql) => history);
  const queryRaw = jest.fn(async (strings: TemplateStringsArray, ...values: unknown[]) => {
    const query = Prisma.sql(strings, ...values);
    return query.sql.includes('FROM asset_versions') ? historyQuery(query) : fieldQuery(query);
  });
  const audit = { log: jest.fn() };
  const prisma = {
    $queryRaw: queryRaw,
    upload: {
      updateMany: jest.fn().mockResolvedValue({ count: 1 }),
      findFirstOrThrow: jest
        .fn()
        .mockImplementation(async (args: { where: { id: string } }) => ({
          ...rows.find((r) => r.id === args.where.id)!,
          deletedAt: new Date('2026-03-01T00:00:00Z'),
        })),
      findFirst: jest
        .fn()
        .mockImplementation(async (args: { where: { id: string } }) =>
          rows.find((r) => r.id === args.where.id) ?? null,
        ),
      findMany: jest.fn().mockResolvedValue(rows),
    },
    asset: { findMany: assetFindMany },
    article: { findMany: jest.fn().mockResolvedValue([]) },
    password: { findMany: jest.fn().mockResolvedValue([]) },
    assetField: { findMany: jest.fn().mockResolvedValue([]) },
  };
  const service = new UploadsService(
    prisma as never,
    {} as never,
    { client: {} } as never,
    audit as never,
    { values: { MAX_UPLOAD_MB: 1, ALLOWED_UPLOAD_MIME: '' } } as never,
  );
  return { service, prisma, fieldQuery, historyQuery, assetFindMany };
}

describe('UploadsService H3: asset uploads and hidden FILE fields (single read)', () => {
  it('denies CLIENT_USER an upload referenced only by a hidden FILE field', async () => {
    const { service } = build([upload({ id: 'u1' })], [fileValue(['u1'], { visibleToClients: false })]);
    await expect(service.get(CO, 'u1', clientActor)).rejects.toBeInstanceOf(NotFoundException);
  });

  it('denies CLIENT_USER an upload referenced only by an archived FILE field', async () => {
    const { service } = build(
      [upload({ id: 'u1' })],
      [fileValue(['u1'], { visibleToClients: true, archivedAt: new Date('2026-02-01T00:00:00Z') })],
    );
    await expect(service.get(CO, 'u1', clientActor)).rejects.toBeInstanceOf(NotFoundException);
  });

  it('allows an upload referenced by a visible FILE field', async () => {
    const { service } = build([upload({ id: 'u1' })], [fileValue(['u1'], { visibleToClients: true })]);
    await expect(service.get(CO, 'u1', clientActor)).resolves.toMatchObject({ id: 'u1' });
  });

  it('allows an upload referenced by one hidden and one visible FILE field', async () => {
    const { service } = build(
      [upload({ id: 'u1' })],
      [fileValue(['u1'], { visibleToClients: false }), fileValue(['u1', 'u9'], { visibleToClients: true })],
    );
    await expect(service.get(CO, 'u1', clientActor)).resolves.toMatchObject({ id: 'u1' });
  });

  it('keeps a plain panel attachment (no FILE field reference) readable', async () => {
    const { service } = build([upload({ id: 'u1' })], []);
    await expect(service.get(CO, 'u1', clientActor)).resolves.toMatchObject({ id: 'u1' });
  });

  it('ignores a FILE field row that holds other uploads only', async () => {
    const { service } = build([upload({ id: 'u1' })], [fileValue(['u-other'], { visibleToClients: false })]);
    await expect(service.get(CO, 'u1', clientActor)).resolves.toMatchObject({ id: 'u1' });
  });

  it('denies an unlinked, unreferenced asset upload that is not the client\'s own', async () => {
    const { service } = build([upload({ id: 'u1', attachedToId: null, uploaderId: 'staff-1' })], []);
    await expect(service.get(CO, 'u1', clientActor)).rejects.toBeInstanceOf(NotFoundException);
  });

  it('allows an unlinked asset upload the client uploaded themselves', async () => {
    const { service } = build([upload({ id: 'u1', attachedToId: null, uploaderId: 'client-1' })], []);
    await expect(service.get(CO, 'u1', clientActor)).resolves.toMatchObject({ id: 'u1' });
  });

  it('denies an unlinked upload referenced only by a hidden field, even if it is the client\'s own', async () => {
    const { service } = build(
      [upload({ id: 'u1', attachedToId: null, uploaderId: 'client-1' })],
      [fileValue(['u1'], { visibleToClients: false })],
    );
    await expect(service.get(CO, 'u1', clientActor)).rejects.toBeInstanceOf(NotFoundException);
  });

  it('does not look anything up for staff', async () => {
    const { service, fieldQuery } = build(
      [upload({ id: 'u1' })],
      [fileValue(['u1'], { visibleToClients: false })],
    );
    await expect(service.get(CO, 'u1', staffActor)).resolves.toMatchObject({ id: 'u1' });
    expect(fieldQuery).not.toHaveBeenCalled();
  });

  it('scopes the lookup to the company and FILE fields, with the id as a bound value', async () => {
    const { service, fieldQuery } = build([upload({ id: 'u1' })], []);
    await service.get(CO, 'u1', clientActor);
    expect(fieldQuery).toHaveBeenCalledTimes(1);
    const query = fieldQuery.mock.calls[0]![0];
    expect(query.sql).toContain('afv.company_id = ?::uuid');
    expect(query.sql).toContain("f.field_type = 'FILE'");
    expect(query.sql).not.toContain('u1');
    expect(query.values).toEqual([CO, ['u1']]);
  });
});

describe('UploadsService H3: asset uploads and hidden FILE fields (lists)', () => {
  const rows = [
    upload({ id: 'u-hidden' }),
    upload({ id: 'u-visible' }),
    upload({ id: 'u-panel' }),
    upload({ id: 'u-unlinked', attachedToId: null }),
    upload({ id: 'u-own', attachedToId: null, uploaderId: 'client-1' }),
  ];
  const fieldValues = [
    fileValue(['u-hidden'], { visibleToClients: false }),
    fileValue(['u-visible'], { visibleToClients: true }),
  ];

  it('filters the photos listing in one batched lookup', async () => {
    const { service, fieldQuery } = build(rows, fieldValues);
    const page = await service.listPhotos(CO, { actor: clientActor });
    expect(page.items.map((i) => i.id).sort()).toEqual(['u-own', 'u-panel', 'u-visible']);
    expect(fieldQuery).toHaveBeenCalledTimes(1);
    expect(fieldQuery.mock.calls[0]![0].values).toEqual([CO, rows.map((r) => r.id)]);
  });

  it('filters the attachments listing the same way', async () => {
    const { service } = build(rows, fieldValues);
    const page = await service.listAttachments(CO, {
      attachedToType: 'asset',
      attachedToId: 'asset-1',
      actor: clientActor,
    });
    expect(page.items.map((i) => i.id)).not.toContain('u-hidden');
    expect(page.items.map((i) => i.id)).toContain('u-visible');
  });

  it('leaves staff listings unfiltered and does no lookup', async () => {
    const { service, fieldQuery } = build(rows, fieldValues);
    const page = await service.listPhotos(CO, { actor: staffActor });
    expect(page.items).toHaveLength(rows.length);
    expect(fieldQuery).not.toHaveBeenCalled();
  });

  it('does no lookup when the page holds no asset uploads', async () => {
    const { service, fieldQuery } = build(
      [upload({ id: 'u-art', attachedToType: 'article', attachedToId: 'art-1' })],
      [],
    );
    await service.listPhotos(CO, { actor: clientActor });
    expect(fieldQuery).not.toHaveBeenCalled();
  });
});

describe('UploadsService H3 (a): a file removed from a hidden FILE field', () => {
  // Removing or replacing a file leaves the upload row on the asset with no
  // field value pointing at it. The asset's version history still names it.
  const meta = { ip: '127.0.0.1', userAgent: 'jest' };

  it('is denied to a client when version history had it in a hidden field', async () => {
    const { service } = build([upload({ id: 'u1' })], [], [{ uploadId: 'u1' }]);
    await expect(service.get(CO, 'u1', clientActor)).rejects.toBeInstanceOf(NotFoundException);
  });

  it('stays readable when history only had it in visible fields (no row returned)', async () => {
    const { service } = build([upload({ id: 'u1' })], [], []);
    await expect(service.get(CO, 'u1', clientActor)).resolves.toMatchObject({ id: 'u1' });
  });

  it('is dropped from client lists in one batched history query', async () => {
    const rows = [upload({ id: 'u-removed' }), upload({ id: 'u-panel' }), upload({ id: 'u-also-panel' })];
    const { service, historyQuery } = build(rows, [], [{ uploadId: 'u-removed' }]);
    const page = await service.listPhotos(CO, { actor: clientActor });
    expect(page.items.map((i) => i.id).sort()).toEqual(['u-also-panel', 'u-panel']);
    expect(historyQuery).toHaveBeenCalledTimes(1);
  });

  it('is not looked up for staff, for unlinked uploads or for currently referenced uploads', async () => {
    const staff = build([upload({ id: 'u1' })], [], [{ uploadId: 'u1' }]);
    await staff.service.get(CO, 'u1', staffActor);
    expect(staff.historyQuery).not.toHaveBeenCalled();

    const unlinked = build([upload({ id: 'u1', attachedToId: null, uploaderId: 'client-1' })], [], []);
    await unlinked.service.get(CO, 'u1', clientActor);
    expect(unlinked.historyQuery).not.toHaveBeenCalled();

    const referenced = build(
      [upload({ id: 'u1' })],
      [fileValue(['u1'], { visibleToClients: true })],
      [{ uploadId: 'u1' }],
    );
    await expect(referenced.service.get(CO, 'u1', clientActor)).resolves.toMatchObject({ id: 'u1' });
    expect(referenced.historyQuery).not.toHaveBeenCalled();
  });

  it('binds the company and ids as parameters', async () => {
    const { service, historyQuery } = build([upload({ id: 'u1' })], [], []);
    await service.get(CO, 'u1', clientActor);
    const query = historyQuery.mock.calls[0]![0];
    expect(query.sql).not.toContain('u1');
    expect(query.values).toContain(CO);
  });

  describe('H3 (b): delete is behind the same read rule for a client', () => {
    it('refuses to delete a file held by a hidden FILE field', async () => {
      const { service, prisma } = build([upload({ id: 'u1' })], [fileValue(['u1'], { visibleToClients: false })]);
      await expect(service.softDelete(clientActor, CO, 'u1', meta)).rejects.toBeInstanceOf(NotFoundException);
      expect(prisma.upload.updateMany).not.toHaveBeenCalled();
    });

    it('refuses to delete a file removed from a hidden field', async () => {
      const { service, prisma } = build([upload({ id: 'u1' })], [], [{ uploadId: 'u1' }]);
      await expect(service.softDelete(clientActor, CO, 'u1', meta)).rejects.toBeInstanceOf(NotFoundException);
      expect(prisma.upload.updateMany).not.toHaveBeenCalled();
    });

    it('refuses the photos-page delete the same way', async () => {
      const { service, prisma } = build([upload({ id: 'u1' })], [fileValue(['u1'], { visibleToClients: false })]);
      await expect(service.softDeleteFromPhotos(clientActor, CO, 'u1', meta)).rejects.toBeInstanceOf(
        NotFoundException,
      );
      expect(prisma.upload.updateMany).not.toHaveBeenCalled();
    });

    it('still lets a client delete a file in a visible field', async () => {
      const { service, prisma } = build([upload({ id: 'u1' })], [fileValue(['u1'], { visibleToClients: true })]);
      await service.softDelete(clientActor, CO, 'u1', meta);
      expect(prisma.upload.updateMany).toHaveBeenCalledTimes(1);
    });

    it('leaves staff delete unchanged and does no lookup', async () => {
      const { service, prisma, fieldQuery } = build(
        [upload({ id: 'u1' })],
        [fileValue(['u1'], { visibleToClients: false })],
      );
      await service.softDelete(staffActor, CO, 'u1', meta);
      expect(prisma.upload.updateMany).toHaveBeenCalledTimes(1);
      expect(fieldQuery).not.toHaveBeenCalled();
    });

    // The delete gate covers asset uploads only. Every other type deletes
    // exactly as it did before H3, so these two stay deletable by a client.
    it('lets a client delete their own pending upload with no attachment type, as before', async () => {
      const { service, prisma } = build([
        upload({ id: 'u1', attachedToType: null, attachedToId: null, uploaderId: 'client-1' }),
      ], []);
      await service.softDelete(clientActor, CO, 'u1', meta);
      expect(prisma.upload.updateMany).toHaveBeenCalledTimes(1);
    });

    it('lets a client delete their own not-yet-live article upload, as before', async () => {
      const { service, prisma } = build([
        upload({ id: 'u1', attachedToType: 'article', attachedToId: null, uploaderId: 'client-1' }),
      ], []);
      await service.softDelete(clientActor, CO, 'u1', meta);
      expect(prisma.upload.updateMany).toHaveBeenCalledTimes(1);
    });

    it('lets a client delete the same two from the photos page, as before', async () => {
      const { service, prisma } = build([
        upload({ id: 'u1', attachedToType: null, attachedToId: null, uploaderId: 'client-1' }),
        upload({ id: 'u2', attachedToType: 'article', attachedToId: null, uploaderId: 'client-1' }),
      ], []);
      (service as unknown as { classifyArticleUpload: () => Promise<null> }).classifyArticleUpload =
        async () => null; // no article embeds it: orphan, deletable
      await service.softDeleteFromPhotos(clientActor, CO, 'u1', meta);
      await service.softDeleteFromPhotos(clientActor, CO, 'u2', meta);
      expect(prisma.upload.updateMany).toHaveBeenCalledTimes(2);
    });

    it('lists a client\'s own unlinked asset upload with the uploader id withheld', async () => {
      // Ownership reads the raw row; only the served copy is scrubbed.
      const { service } = build([
        upload({ id: 'u1', attachedToId: null, uploaderId: 'client-1' }),
        upload({ id: 'u2', attachedToId: null, uploaderId: 'staff-1' }),
      ], []);
      const out = await service.listAttachments(CO, {
        attachedToType: 'asset',
        attachedToId: 'asset-1',
        actor: clientActor,
      });
      expect(out.items.map((i) => i.id)).toEqual(['u1']);
      expect(out.items[0]!.uploaderId).toBeNull();
    });

    it('keeps restore and restore-info SUPER_ADMIN-only, so a client cannot reach them', async () => {
      const { service } = build([upload({ id: 'u1' })], []);
      await expect(service.restore(clientActor, CO, 'u1', meta)).rejects.toThrow('SUPER_ADMIN');
      await expect(service.restoreInfo(clientActor, CO, 'u1')).rejects.toThrow('SUPER_ADMIN');
    });
  });
});

describe('UploadsService: an asset upload whose asset no longer exists', () => {
  // Purging an asset drops its field values and versions but leaves its
  // uploads, so nothing is left to say which field held the file.
  const meta = { ip: '127.0.0.1', userAgent: 'jest' };

  it('is denied to a client: no field reference and no history survive', async () => {
    const { service } = build([upload({ id: 'u1' })], [], [], []);
    await expect(service.get(CO, 'u1', clientActor)).rejects.toBeInstanceOf(NotFoundException);
  });

  it('is denied to a client even when their own upload, and for delete', async () => {
    const { service, prisma } = build([upload({ id: 'u1', uploaderId: 'client-1' })], [], [], []);
    await expect(service.get(CO, 'u1', clientActor)).rejects.toBeInstanceOf(NotFoundException);
    await expect(service.softDelete(clientActor, CO, 'u1', meta)).rejects.toBeInstanceOf(NotFoundException);
    expect(prisma.upload.updateMany).not.toHaveBeenCalled();
  });

  it('is denied to a client even if a visible field of another asset names it', async () => {
    const { service } = build([upload({ id: 'u1' })], [fileValue(['u1'], { visibleToClients: true })], [], []);
    await expect(service.get(CO, 'u1', clientActor)).rejects.toBeInstanceOf(NotFoundException);
  });

  it('is dropped from client lists in one batched, company-scoped lookup', async () => {
    const rows = [
      upload({ id: 'u-live' }),
      upload({ id: 'u-live-2' }),
      upload({ id: 'u-purged', attachedToId: 'asset-gone' }),
      upload({ id: 'u-own', attachedToId: null, uploaderId: 'client-1' }),
    ];
    const { service, assetFindMany } = build(rows, []);
    const page = await service.listPhotos(CO, { actor: clientActor });
    expect(page.items.map((i) => i.id).sort()).toEqual(['u-live', 'u-live-2', 'u-own']);
    expect(assetFindMany).toHaveBeenCalledTimes(1);
    const where = (assetFindMany.mock.calls[0]![0] as { where: { id: { in: string[] }; companyId: string } }).where;
    expect(where.companyId).toBe(CO);
    expect([...where.id.in].sort()).toEqual(['asset-1', 'asset-gone']);
    // Archived assets count as existing: no archive filter.
    expect(where).not.toHaveProperty('archivedAt');
  });

  it('keeps a visible-field reference from another asset readable while the parent exists', async () => {
    const { service } = build([upload({ id: 'u1' })], [fileValue(['u1'], { visibleToClients: true })]);
    await expect(service.get(CO, 'u1', clientActor)).resolves.toMatchObject({ id: 'u1' });
  });

  it('is still readable by staff, with no lookup', async () => {
    const { service, assetFindMany } = build([upload({ id: 'u1' })], [], [], []);
    await expect(service.get(CO, 'u1', staffActor)).resolves.toMatchObject({ id: 'u1' });
    expect(assetFindMany).not.toHaveBeenCalled();
  });
});

describe('UploadsService: a field value stored with an upper-case upload id', () => {
  it('still hides the file from a client when the field is hidden', async () => {
    const { service } = build([upload({ id: 'ab-1' })], [fileValue(['AB-1'], { visibleToClients: false })]);
    await expect(service.get(CO, 'ab-1', clientActor)).rejects.toBeInstanceOf(NotFoundException);
  });

  it('still serves the file when the field is visible', async () => {
    const { service } = build(
      [upload({ id: 'ab-1', attachedToId: null })],
      [fileValue(['Ab-1'], { visibleToClients: true })],
    );
    await expect(service.get(CO, 'ab-1', clientActor)).resolves.toMatchObject({ id: 'ab-1' });
  });

  it('still hides a file that history held in a hidden field', async () => {
    const { service } = build([upload({ id: 'ab-1' })], [], [{ uploadId: 'AB-1' }]);
    await expect(service.get(CO, 'ab-1', clientActor)).rejects.toBeInstanceOf(NotFoundException);
  });

  it('keeps the download link on the tile', async () => {
    const { service, prisma } = build([upload({ id: 'ab-1' })], []);
    prisma.upload.findMany.mockResolvedValueOnce([{ id: 'ab-1', thumbnailKey: null }]);
    const [tile] = await service.hydrateFileFieldEntries(CO, [
      { uploadId: 'AB-1', filename: 'f.png', mimeType: 'image/png', sizeBytes: 1 },
    ]);
    expect(tile!.downloadUrl).toContain('/uploads/ab-1/');
  });
});

describe('UploadsService.withheldByFields (asset copy)', () => {
  const ask = (svc: UploadsService, ids: string[]) =>
    svc.withheldByFields(CO, ids.map((uploadId) => ({ id: uploadId, attachedToId: 'asset-1' })));

  it('names files a hidden or archived field holds now, on any asset of the company', async () => {
    const { service } = build(
      [],
      [
        fileValue(['u-hidden'], { visibleToClients: false }),
        fileValue(['u-archived'], { visibleToClients: true, archivedAt: new Date('2026-02-01T00:00:00Z') }),
        fileValue(['u-visible', 'u-both'], { visibleToClients: true }),
        fileValue(['u-both'], { visibleToClients: false }),
      ],
    );
    expect(await ask(service, ['u-hidden', 'u-archived', 'u-visible', 'u-both', 'u-panel'])).toEqual(
      new Set(['u-hidden', 'u-archived']),
    );
  });

  it('names files that history held in a hidden field', async () => {
    const { service } = build([], [], [{ uploadId: 'u-removed' }]);
    expect(await ask(service, ['u-removed', 'u-panel'])).toEqual(new Set(['u-removed']));
  });

  it('asks nothing for an empty list', async () => {
    const { service, fieldQuery, historyQuery } = build([], []);
    expect(await ask(service, [])).toEqual(new Set());
    expect(fieldQuery).not.toHaveBeenCalled();
    expect(historyQuery).not.toHaveBeenCalled();
  });
});

describe('client upload rule SQL', () => {
  const { sql } = Prisma.sql`${clientReadableUploadSql('u', '99999999-9999-4999-8999-999999999999')}`;

  it('refuses a linked asset upload first when its asset is not in the same company', () => {
    const assetBranch = sql.slice(sql.indexOf("WHEN 'asset' THEN"));
    const guard = assetBranch.indexOf('FROM assets');
    expect(guard).toBeGreaterThan(-1);
    expect(assetBranch).toMatch(/FROM assets pa\s+WHERE pa\.id = u\.attached_to_id AND pa\.company_id = u\.company_id/);
    expect(guard).toBeLessThan(assetBranch.indexOf('FROM asset_field_values'));
  });

  it('compares stored upload ids case-insensitively, in values and in history', () => {
    expect(sql).not.toContain('@>');
    expect(sql).not.toMatch(/[^r]\(\w+\.elem ->> 'uploadId'\) =/);
    // Once for the current values, once for history.
    expect(sql.match(/lower\(\w+\.elem ->> 'uploadId'\) = u\.id::text/g)).toHaveLength(2);
  });

  it('reads the company\'s FILE values once per upload, as one three-way answer', () => {
    expect(sql.match(/FROM asset_field_values/g)).toHaveLength(1);
    // TRUE / FALSE / no row (NULL, so neither WHEN matches and ELSE decides).
    expect(sql).toMatch(
      /CASE \(\s+SELECT bool_or\(f\.visible_to_clients AND f\.archived_at IS NULL\)[\s\S]+?\)\s+WHEN TRUE THEN TRUE\s+WHEN FALSE THEN FALSE\s+ELSE CASE/,
    );
  });
});
