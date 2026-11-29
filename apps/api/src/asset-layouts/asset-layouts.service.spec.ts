import { ConflictException } from '@nestjs/common';
import { AssetLayoutsService } from './asset-layouts.service.js';
import type { AuthedUser } from '../common/current-user.decorator.js';

/**
 * Unit coverage for the Phase 2c CLIENT_USER field filtering on the
 * layout read paths.
 *
 * The authoritative filter is the Prisma relation `WHERE` inside
 * `fieldsInclude` (AGENTS.md §1 — authorization at the query layer), so
 * the first assertions here are on the *query arguments*, not on the
 * serialized output. The serializer repeats the filter as
 * defense-in-depth; the last case proves that a row slipping past the
 * query (e.g. a future refactor dropping the include `where`) is still
 * withheld from the response.
 */

type MockFieldRow = {
  id: string;
  name: string;
  slug: string;
  fieldType: string;
  position: number;
  isRequired: boolean;
  isUniquePerCompany: boolean;
  visibleToClients: boolean;
  isPrimary: boolean;
  showInTable: boolean;
  options: Record<string, unknown>;
  archivedAt: Date | null;
};

function makeField(over: Partial<MockFieldRow> = {}): MockFieldRow {
  return {
    id: 'f-1',
    name: 'Hostname',
    slug: 'hostname',
    fieldType: 'TEXT',
    position: 0,
    isRequired: false,
    isUniquePerCompany: false,
    visibleToClients: true,
    isPrimary: true,
    showInTable: false,
    options: {},
    archivedAt: null,
    ...over,
  };
}

function makeLayoutRow(fields: MockFieldRow[]) {
  return {
    id: 'l-1',
    name: 'Devices',
    slug: 'devices',
    icon: 'dns',
    color: '#0d7d72',
    isActive: true,
    position: 0,
    version: 1,
    archivedAt: null,
    createdBy: null,
    createdAt: new Date('2026-04-01T00:00:00Z'),
    updatedAt: new Date('2026-04-01T00:00:00Z'),
    fields,
  };
}

function makePrisma() {
  return {
    assetLayout: {
      findMany: jest.fn(),
      findUnique: jest.fn(),
    },
    // The client user's companies.
    membership: { findMany: jest.fn().mockResolvedValue([{ companyId: 'co-1' }]) },
  };
}

/** A type with at least one asset this client user can see. */
const SHOWN_TYPE = {
  archivedAt: null,
  assets: {
    some: {
      companyId: { in: ['co-1'] },
      visibleToClients: true,
      archivedAt: null,
      company: { portalEnabled: true, archivedAt: null },
    },
  },
};

function makeService(prisma: ReturnType<typeof makePrisma>) {
  return new AssetLayoutsService(
    prisma as never,
    {} as never,
    {} as never,
    {} as never,
  );
}

const OPERATOR: AuthedUser = {
  id: 'u-op',
  email: 'op@example.com',
  role: 'OPERATOR',
} as unknown as AuthedUser;

const CLIENT: AuthedUser = {
  id: 'u-client',
  email: 'client@example.com',
  role: 'CLIENT_USER',
} as unknown as AuthedUser;

describe('AssetLayoutsService read-path field visibility', () => {
  describe('list', () => {
    it('applies visibleToClients in the relation WHERE for CLIENT_USER actors', async () => {
      const prisma = makePrisma();
      prisma.assetLayout.findMany.mockResolvedValue([]);
      await makeService(prisma).list(CLIENT);
      expect(prisma.assetLayout.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: SHOWN_TYPE,
          include: {
            fields: {
              where: { visibleToClients: true, archivedAt: null },
              orderBy: { position: 'asc' },
            },
          },
        }),
      );
    });

    it('keeps the type condition whatever a client user asks for', async () => {
      const prisma = makePrisma();
      prisma.assetLayout.findMany.mockResolvedValue([]);
      await makeService(prisma).list(CLIENT, { includeArchived: true, q: 'dev' });
      expect(prisma.assetLayout.findMany.mock.calls[0]![0].where).toMatchObject(SHOWN_TYPE);
    });

    it('a client user with no company sees no type', async () => {
      const prisma = makePrisma();
      prisma.membership.findMany.mockResolvedValue([]);
      prisma.assetLayout.findMany.mockResolvedValue([]);
      await makeService(prisma).list(CLIENT);
      expect(prisma.assetLayout.findMany.mock.calls[0]![0].where.assets.some.companyId).toEqual({ in: [] });
    });

    it('does not constrain fields for internal roles', async () => {
      const prisma = makePrisma();
      prisma.assetLayout.findMany.mockResolvedValue([]);
      await makeService(prisma).list(OPERATOR);
      expect(prisma.assetLayout.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          include: { fields: { orderBy: { position: 'asc' } } },
        }),
      );
    });
  });

  describe('get', () => {
    it('applies visibleToClients in the relation WHERE for CLIENT_USER actors', async () => {
      const prisma = makePrisma();
      prisma.assetLayout.findUnique.mockResolvedValue(makeLayoutRow([]));
      await makeService(prisma).get(CLIENT, 'l-1');
      expect(prisma.assetLayout.findUnique).toHaveBeenCalledWith({
        where: { id: 'l-1', ...SHOWN_TYPE },
        include: {
          fields: {
            where: { visibleToClients: true, archivedAt: null },
            orderBy: { position: 'asc' },
          },
        },
      });
    });

    it('returns all fields to internal roles', async () => {
      const prisma = makePrisma();
      prisma.assetLayout.findUnique.mockResolvedValue(
        makeLayoutRow([
          makeField(),
          makeField({ id: 'f-2', slug: 'internal_note', name: 'Internal note', visibleToClients: false, isPrimary: false, position: 1 }),
        ]),
      );
      const layout = await makeService(prisma).get(OPERATOR, 'l-1');
      expect(layout.fields.map((f) => f.slug)).toEqual(['hostname', 'internal_note']);
    });

    it('serves a client no creator id, and staff the creator id (list and get)', async () => {
      const prisma = makePrisma();
      const row = { ...makeLayoutRow([makeField()]), createdBy: 'staff-creator-1' };
      prisma.assetLayout.findUnique.mockResolvedValue(row);
      prisma.assetLayout.findMany.mockResolvedValue([row]);
      const svc = makeService(prisma);
      expect((await svc.get(CLIENT, 'l-1')).createdBy).toBeNull();
      expect((await svc.list(CLIENT))[0]!.createdBy).toBeNull();
      expect((await svc.get(OPERATOR, 'l-1')).createdBy).toBe('staff-creator-1');
      expect((await svc.list(OPERATOR))[0]!.createdBy).toBe('staff-creator-1');
    });

    it('never returns an archived field to CLIENT_USER, visible to clients or not', async () => {
      const prisma = makePrisma();
      prisma.assetLayout.findUnique.mockResolvedValue(
        makeLayoutRow([
          makeField(),
          makeField({ id: 'f-3', slug: 'retired_visible', name: 'Retired', visibleToClients: true, archivedAt: new Date('2026-01-01'), isPrimary: false, position: 2 }),
        ]),
      );
      const layout = await makeService(prisma).get(CLIENT, 'l-1');
      expect(layout.fields.map((f) => f.slug)).toEqual(['hostname']);
    });

    it('serializer withholds a non-visible field from CLIENT_USER even if the query returns it (defense-in-depth)', async () => {
      const prisma = makePrisma();
      // Simulate a fake/refactor that ignored the include WHERE.
      prisma.assetLayout.findUnique.mockResolvedValue(
        makeLayoutRow([
          makeField(),
          makeField({ id: 'f-2', slug: 'internal_note', name: 'Internal note', visibleToClients: false, isPrimary: false, position: 1 }),
        ]),
      );
      const layout = await makeService(prisma).get(CLIENT, 'l-1');
      expect(layout.fields.map((f) => f.slug)).toEqual(['hostname']);
    });
  });
});

describe('AssetLayoutsService.addField', () => {
  const META = { ip: '203.0.113.1', userAgent: 'jest' };
  const NEW = {
    name: 'Serial number',
    slug: 'serial_number',
    fieldType: 'TEXT' as const,
    isRequired: false,
    isUniquePerCompany: false,
    visibleToClients: true,
    isPrimary: false,
    showInTable: false,
    options: {},
  };

  /**
   * In-memory layout row. `onRead` runs after each transactional read so a
   * test can play a concurrent writer committing between our read and write.
   */
  function harness(onRead: (state: { version: number; fields: MockFieldRow[] }, read: number) => void = () => {}) {
    const state = { version: 1, fields: [makeField()] };
    let reads = 0;
    const created: Array<Record<string, unknown>> = [];
    const tx = {
      assetLayout: {
        findUnique: jest.fn(async () => {
          const snapshot = { ...makeLayoutRow(state.fields.map((f) => ({ ...f }))), version: state.version };
          onRead(state, ++reads);
          return snapshot;
        }),
        updateMany: jest.fn(async ({ where }: { where: { version: number } }) => {
          if (where.version !== state.version) return { count: 0 };
          state.version += 1;
          return { count: 1 };
        }),
      },
      assetField: {
        create: jest.fn(async ({ data }: { data: Record<string, unknown> }) => {
          const row = { ...makeField(), ...data, id: 'f-new', archivedAt: null } as MockFieldRow;
          state.fields.push(row);
          created.push(data);
          return row;
        }),
        updateMany: jest.fn(),
      },
    };
    const prisma = { $transaction: jest.fn(async (fn: (t: typeof tx) => unknown) => fn(tx)) };
    const audit = { log: jest.fn(), logWithClient: jest.fn() };
    // Applies a default, like a strategy schema may: the parsed value is what gets stored.
    const registry = {
      get: () => ({ optionsSchema: { safeParse: (v: object) => ({ success: true, data: { maxLength: 255, ...v } }) } }),
    };
    const service = new AssetLayoutsService(prisma as never, audit as never, registry as never, {} as never);
    return { service, state, tx, audit, created };
  }

  it('keeps a field another request added after our read, and retries on fresh state', async () => {
    const { service, state, tx, audit, created } = harness((s, read) => {
      if (read === 1) {
        s.fields.push(makeField({ id: 'f-other', slug: 'other', name: 'Other', position: 1, isPrimary: false }));
        s.version += 1;
      }
    });
    const result = await service.addField(OPERATOR, 'l-1', NEW, META);
    expect(result).toMatchObject({ created: true, field: { id: 'f-new', slug: 'serial_number', isPrimary: false } });
    expect(state.fields.map((f) => f.slug)).toEqual(['hostname', 'other', 'serial_number']);
    expect(tx.assetField.updateMany).not.toHaveBeenCalled();
    expect(created).toEqual([
      expect.objectContaining({ slug: 'serial_number', position: 2, isPrimary: false, options: { maxLength: 255 } }),
    ]);
    expect(tx.assetLayout.findUnique).toHaveBeenCalledTimes(2);
    expect(audit.log).not.toHaveBeenCalled();
    expect(audit.logWithClient).toHaveBeenCalledTimes(1);
    expect(audit.logWithClient).toHaveBeenCalledWith(tx, expect.objectContaining({ action: 'layout.field.added', entityId: 'f-new' }));
  });

  it('writes the audit row in the field transaction, so a failed audit fails the add', async () => {
    const { service, tx, audit } = harness();
    audit.logWithClient.mockRejectedValueOnce(new Error('audit down'));
    await expect(service.addField(OPERATOR, 'l-1', NEW, META)).rejects.toThrow('audit down');
    expect(tx.assetField.create).toHaveBeenCalledTimes(1);
    expect(audit.logWithClient).toHaveBeenCalledWith(tx, expect.objectContaining({ action: 'layout.field.added' }));
  });

  it('returns a live field with the same slug untouched instead of adding one', async () => {
    const { service, tx, audit } = harness();
    const result = await service.addField(OPERATOR, 'l-1', { ...NEW, slug: 'hostname' }, META);
    expect(result).toMatchObject({ created: false, field: { id: 'f-1' } });
    expect(tx.assetField.create).not.toHaveBeenCalled();
    expect(tx.assetLayout.updateMany).not.toHaveBeenCalled();
    expect(audit.log).not.toHaveBeenCalled();
    expect(audit.logWithClient).not.toHaveBeenCalled();
  });

  it('gives up with a conflict when the layout keeps changing', async () => {
    const { service, tx } = harness((s) => {
      s.version += 1;
    });
    await expect(service.addField(OPERATOR, 'l-1', NEW, META)).rejects.toThrow(/layout changed/);
    expect(tx.assetField.create).not.toHaveBeenCalled();
  });

  it('rejects an invalid slug before touching the database', async () => {
    const { service, tx } = harness();
    await expect(service.addField(OPERATOR, 'l-1', { ...NEW, slug: 'Bad Slug!' }, META)).rejects.toThrow();
    expect(tx.assetLayout.findUnique).not.toHaveBeenCalled();
  });
});

/**
 * The search index holds choice *labels* for DROPDOWN/MULTISELECT values
 * (slug → label), so a changed choice list must rebuild every asset on the
 * layout, the same as a visibility flip or a removed field. Other option
 * edits leave the indexed text alone and must not pay for a reindex.
 */
describe('AssetLayoutsService.saveFields search reindex', () => {
  const META = { ip: '203.0.113.1', userAgent: 'jest' };
  const CHOICES_BEFORE = { choices: [{ slug: 'dell', label: 'Dell' }] };
  const CHOICES_AFTER = { choices: [{ slug: 'dell', label: 'Dell Technologies' }] };

  function harness(existing: MockFieldRow) {
    const tx = {
      assetField: { updateMany: jest.fn(), update: jest.fn(), create: jest.fn() },
      assetLayout: {
        updateMany: jest.fn(async ({ where }: { where: { version?: number } }) => ({
          count: where.version === makeLayoutRow([existing]).version ? 1 : 0,
        })),
        findUniqueOrThrow: jest.fn(async () => makeLayoutRow([existing])),
      },
      $executeRaw: jest.fn(async (_s: TemplateStringsArray, ..._v: unknown[]) => 0),
      $queryRaw: jest.fn(async (_s: TemplateStringsArray, ..._v: unknown[]) => [] as unknown[]),
    };
    const prisma = {
      assetLayout: { findUnique: jest.fn(async () => makeLayoutRow([existing])) },
      assetFieldValue: { findMany: jest.fn(async () => []) },
      $transaction: jest.fn(async (fn: (t: typeof tx) => unknown, _opts?: object) => fn(tx)),
    };
    const audit = { log: jest.fn() };
    const registry = { get: () => ({ optionsSchema: { safeParse: () => ({ success: true }) } }) };
    const searchIndex = { reindexLayout: jest.fn().mockResolvedValue(0) };
    const service = new AssetLayoutsService(
      prisma as never,
      audit as never,
      registry as never,
      searchIndex as never,
    );
    return { service, searchIndex, tx, audit, prisma };
  }

  function save(service: AssetLayoutsService, field: MockFieldRow, options: Record<string, unknown>) {
    const { archivedAt: _archivedAt, position: _position, ...rest } = field;
    return service.saveFields(
      OPERATOR,
      'l-1',
      { fields: [{ ...rest, options }] } as never,
      {},
      META,
    );
  }

  it.each(['DROPDOWN', 'MULTISELECT'])('reindexes the layout when a %s choice label changes', async (fieldType) => {
    const field = makeField({ fieldType, options: CHOICES_BEFORE });
    const { service, searchIndex } = harness(field);
    await save(service, field, CHOICES_AFTER);
    expect(searchIndex.reindexLayout).toHaveBeenCalledWith('l-1');
  });

  it.each([true, false])('keeps the stored client flag (%s) when a save does not name it', async (stored) => {
    const field = makeField({ visibleToClients: stored });
    const { service, searchIndex, tx } = harness(field);
    const { visibleToClients: _omit, ...unsaid } = field;
    await save(service, unsaid as never, field.options as never);
    // Left out, so a save that says nothing cannot write back a value it read.
    expect(tx.assetField.update.mock.calls[0]![0].data).not.toHaveProperty('visibleToClients');
    expect(searchIndex.reindexLayout).not.toHaveBeenCalled();
  });

  describe('client flag and layout version', () => {
    const VERSION = makeLayoutRow([]).version;
    const rowOf = (field: MockFieldRow, over: object = {}) => {
      const { archivedAt: _archivedAt, ...rest } = field;
      return { ...rest, position: 0, ...over };
    };
    const put = (service: AssetLayoutsService, fields: object[], version?: number) =>
      service.saveFields(OPERATOR, 'l-1', { fields, ...(version === undefined ? {} : { version }) } as never, {}, META);

    it('shows a field only for a save that sends the current version', async () => {
      const field = makeField({ visibleToClients: false });
      const current = harness(field);
      await put(current.service, [rowOf(field, { visibleToClients: true })], VERSION);
      expect(current.tx.assetField.update.mock.calls[0]![0].data.visibleToClients).toBe(true);

      // A builder from before the deploy sends its old values and no version.
      const old = harness(field);
      await put(old.service, [rowOf(field, { visibleToClients: true })]);
      expect(old.tx.assetField.update.mock.calls[0]![0].data).not.toHaveProperty('visibleToClients');
      expect(old.searchIndex.reindexLayout).not.toHaveBeenCalled();
    });

    it('creates a field hidden without a version, as asked with one', async () => {
      const field = makeField();
      const added = { name: 'Serial', slug: 'serial', fieldType: 'TEXT', position: 1, isRequired: false,
        isUniquePerCompany: false, isPrimary: false, showInTable: false, options: {}, visibleToClients: true };
      for (const version of [undefined, VERSION]) {
        const { service, tx } = harness(field);
        tx.assetField.create.mockImplementation(async ({ data }: { data: object }) => ({ id: 'f-new', ...data }));
        await put(service, [rowOf(field), added], version);
        expect(tx.assetField.create.mock.calls[0]![0].data.visibleToClients).toBe(version !== undefined);
      }
    });

    it('can hide a field without a version', async () => {
      const field = makeField({ visibleToClients: true });
      const { service, tx } = harness(field);
      await put(service, [rowOf(field, { visibleToClients: false })]);
      expect(tx.assetField.update.mock.calls[0]![0].data.visibleToClients).toBe(false);
    });

    const other = makeField({ id: 'f-9', name: 'Other', slug: 'other', visibleToClients: false });
    it.each([
      ['hides a shown field', true, (f: MockFieldRow) => [rowOf(f, { visibleToClients: false })], true],
      ['removes a shown field', true, () => [{ ...rowOf(other), id: undefined }], true],
      ['removes a hidden field', false, () => [{ ...rowOf(other), id: undefined }], false],
      ['shows a field', false, (f: MockFieldRow) => [rowOf(f, { visibleToClients: true })], false],
      ['changes neither', true, (f: MockFieldRow) => [rowOf(f)], false],
    ])('a save that %s (was shown: %s) blanks the public text in its transaction', async (_n, shown, fields, blanks) => {
      const field = makeField({ visibleToClients: shown });
      const { service, tx, searchIndex } = harness(field);
      tx.assetField.create.mockImplementation(async ({ data }: { data: object }) => ({ id: 'f-new', ...data }));
      // The rebuild fails, so only the transaction can have removed the text.
      searchIndex.reindexLayout.mockRejectedValue(new Error('down'));
      await put(service, fields(field), VERSION).catch((e: Error) => expect(e.message).toBe('down'));
      const calls = tx.$executeRaw.mock.calls;
      expect(calls).toHaveLength(blanks ? 1 : 0);
      if (!blanks) return;
      const [strings, ...values] = calls[0]!;
      const sql = strings.join('?').replace(/\s+/g, ' ').trim();
      expect(sql).toBe(
        `UPDATE "search_index" SET "body_public" = '' WHERE "entity_type" = 'asset' AND "layout_id" = ?::uuid AND "body_public" <> ''`,
      );
      expect(values).toEqual(['l-1']);
      // The rows are locked first, always in the same order.
      const [lockStrings, ...lockValues] = tx.$queryRaw.mock.calls[0]!;
      expect(lockStrings.join('?').replace(/\s+/g, ' ').trim()).toBe(
        `SELECT 1 FROM "search_index" WHERE "entity_type" = 'asset' AND "layout_id" = ?::uuid ` +
          `AND "body_public" <> '' ORDER BY "entity_id" FOR UPDATE`,
      );
      expect(lockValues).toEqual(['l-1']);
      expect(tx.$queryRaw.mock.invocationCallOrder[0]!).toBeLessThan(tx.$executeRaw.mock.invocationCallOrder[0]!);
    });

    it('gives the transaction time for a type with many assets, and does not wait long to start', async () => {
      const field = makeField();
      const { service, prisma } = harness(field);
      await put(service, [rowOf(field)], VERSION);
      expect(prisma.$transaction.mock.calls[0]![1]).toEqual({ timeout: 30_000, maxWait: 5_000 });
    });

    it.each([
      ['a transaction that ran out of time', { code: 'P2028' }],
      ['a write conflict', { code: 'P2034' }],
      ['a deadlock in a raw statement', { code: 'P2010', meta: { code: '40P01' } }],
      ['a lock that timed out', { code: 'P2010', meta: { code: '55P03' } }],
    ])('answers %s with a conflict to try again, and nothing after it runs', async (_n, shape) => {
      const field = makeField({ visibleToClients: true });
      const { service, prisma, audit, searchIndex } = harness(field);
      prisma.$transaction.mockRejectedValue(Object.assign(new Error('db'), shape));
      const error = await put(service, [rowOf(field, { visibleToClients: false })], VERSION).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(ConflictException);
      expect((error as ConflictException).getResponse()).toMatchObject({ error: 'LayoutBusy' });
      expect(audit.log).not.toHaveBeenCalled();
      expect(searchIndex.reindexLayout).not.toHaveBeenCalled();
    });

    it('does not call any other database error a conflict', async () => {
      const field = makeField();
      const { service, prisma } = harness(field);
      prisma.$transaction.mockRejectedValue(Object.assign(new Error('db'), { code: 'P2010', meta: { code: '42P01' } }));
      await expect(put(service, [rowOf(field)], VERSION)).rejects.toThrow('db');
    });

    it('refuses a stale version and writes nothing', async () => {
      const field = makeField();
      const { service, tx } = harness(field);
      await expect(put(service, [rowOf(field)], VERSION - 1)).rejects.toBeInstanceOf(ConflictException);
      expect(tx.assetField.update).not.toHaveBeenCalled();
      expect(tx.assetField.updateMany).not.toHaveBeenCalled();
    });

    it.each([VERSION, undefined])('guards the write on the version read (sent: %p), before any field write', async (version) => {
      const field = makeField();
      const { service, tx } = harness(field);
      tx.assetLayout.updateMany.mockResolvedValue({ count: 0 });
      await expect(put(service, [rowOf(field)], version)).rejects.toBeInstanceOf(ConflictException);
      expect(tx.assetLayout.updateMany).toHaveBeenCalledWith({
        where: { id: 'l-1', version: VERSION },
        data: { version: { increment: 1 } },
      });
      expect(tx.assetField.updateMany).not.toHaveBeenCalled();
    });
  });

  it('creates a new field hidden when a save does not name the flag, and audits the flag', async () => {
    const field = makeField();
    const { service, tx, audit } = harness(field);
    tx.assetField.create.mockImplementation(async ({ data }: { data: object }) => ({ id: 'f-new', ...data }));
    const row = { ...field, position: 0 };
    await service.saveFields(
      OPERATOR,
      'l-1',
      {
        fields: [
          row,
          { name: 'Serial', slug: 'serial', fieldType: 'TEXT', position: 1, isRequired: false,
            isUniquePerCompany: false, isPrimary: false, showInTable: false, options: {} },
        ],
      } as never,
      {},
      META,
    );
    expect(tx.assetField.create).toHaveBeenCalledWith(
      expect.objectContaining({ data: expect.objectContaining({ slug: 'serial', visibleToClients: false }) }),
    );
    expect(audit.log).toHaveBeenCalledWith(
      expect.objectContaining({
        action: 'layout.field.added',
        after: expect.objectContaining({ visibleToClients: false }),
      }),
    );
  });

  it('does not reindex when a non-choice field changes its options', async () => {
    const field = makeField({ fieldType: 'TEXT', options: { maxLength: 100 } });
    const { service, searchIndex } = harness(field);
    await save(service, field, { maxLength: 200 });
    expect(searchIndex.reindexLayout).not.toHaveBeenCalled();
  });

  it('does not reindex when the choices are unchanged', async () => {
    const field = makeField({ fieldType: 'DROPDOWN', options: CHOICES_BEFORE });
    const { service, searchIndex } = harness(field);
    await save(service, field, CHOICES_BEFORE);
    expect(searchIndex.reindexLayout).not.toHaveBeenCalled();
  });
});
