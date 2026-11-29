import { NotFoundException } from '@nestjs/common';
import type { Upload } from '@prisma/client';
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

function build(rows: Upload[], fieldValues: FieldValueRow[], history: HistoryRow[] = []) {
  const assetFieldValueFindMany = jest.fn().mockResolvedValue(fieldValues);
  const historyQuery = jest.fn().mockResolvedValue(history);
  const audit = { log: jest.fn() };
  const prisma = {
    $queryRaw: historyQuery,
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
    assetFieldValue: { findMany: assetFieldValueFindMany },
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
  return { service, prisma, assetFieldValueFindMany, historyQuery };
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
    const { service, assetFieldValueFindMany } = build(
      [upload({ id: 'u1' })],
      [fileValue(['u1'], { visibleToClients: false })],
    );
    await expect(service.get(CO, 'u1', staffActor)).resolves.toMatchObject({ id: 'u1' });
    expect(assetFieldValueFindMany).not.toHaveBeenCalled();
  });

  it('scopes the lookup to the company and FILE fields, with the id as a bound value', async () => {
    const { service, assetFieldValueFindMany } = build([upload({ id: 'u1' })], []);
    await service.get(CO, 'u1', clientActor);
    expect(assetFieldValueFindMany).toHaveBeenCalledTimes(1);
    const arg = assetFieldValueFindMany.mock.calls[0]![0] as {
      where: { companyId: string; assetField: { fieldType: string }; OR: unknown[] };
    };
    expect(arg.where.companyId).toBe(CO);
    expect(arg.where.assetField).toEqual({ fieldType: 'FILE' });
    expect(arg.where.OR).toEqual([{ value: { array_contains: [{ uploadId: 'u1' }] } }]);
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
    const { service, assetFieldValueFindMany } = build(rows, fieldValues);
    const page = await service.listPhotos(CO, { actor: clientActor });
    expect(page.items.map((i) => i.id).sort()).toEqual(['u-own', 'u-panel', 'u-visible']);
    expect(assetFieldValueFindMany).toHaveBeenCalledTimes(1);
    const arg = assetFieldValueFindMany.mock.calls[0]![0] as { where: { OR: unknown[] } };
    expect(arg.where.OR).toHaveLength(rows.length);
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
    const { service, assetFieldValueFindMany } = build(rows, fieldValues);
    const page = await service.listPhotos(CO, { actor: staffActor });
    expect(page.items).toHaveLength(rows.length);
    expect(assetFieldValueFindMany).not.toHaveBeenCalled();
  });

  it('does no lookup when the page holds no asset uploads', async () => {
    const { service, assetFieldValueFindMany } = build(
      [upload({ id: 'u-art', attachedToType: 'article', attachedToId: 'art-1' })],
      [],
    );
    await service.listPhotos(CO, { actor: clientActor });
    expect(assetFieldValueFindMany).not.toHaveBeenCalled();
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
    const [strings, ...values] = historyQuery.mock.calls[0] as [string[], ...unknown[]];
    expect(strings.join('?')).not.toContain('u1');
    expect(values).toContain(CO);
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
      const { service, prisma, assetFieldValueFindMany } = build(
        [upload({ id: 'u1' })],
        [fileValue(['u1'], { visibleToClients: false })],
      );
      await service.softDelete(staffActor, CO, 'u1', meta);
      expect(prisma.upload.updateMany).toHaveBeenCalledTimes(1);
      expect(assetFieldValueFindMany).not.toHaveBeenCalled();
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
