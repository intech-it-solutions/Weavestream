import { randomUUID } from 'node:crypto';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service.js';
import { clientRecordSql, clientRecordWhere, isShownToClients, newAssetShown } from './client-visibility.js';

/**
 * DB-backed proof that the three forms of the client rule (Prisma filter, row
 * check, SQL) give the same answer for every combination of portal, company
 * archive, record flag and record archive; that the search triggers of
 * migration 0104 follow the source rows; and that type rules are unique per
 * company and layout and go with either.
 *
 * Opt-in via `WEAVESTREAM_RUN_DB_INTEGRATION_TESTS=1`, like the other
 * `*.db.spec.ts` files. Run with:
 *   WEAVESTREAM_RUN_DB_INTEGRATION_TESTS=1 pnpm --filter @weavestream/api test client-visibility.db
 */
const describeIfDb =
  process.env.WEAVESTREAM_RUN_DB_INTEGRATION_TESTS === '1' ? describe : describe.skip;

const LAYOUT = 'c1e00000-0000-4000-8000-00000000d001';
const USER = 'c1e00000-0000-4000-8000-00000000a001';
const AT = new Date('2026-01-01T00:00:00Z');
const FLAGS = [true, false];
const companies = FLAGS.flatMap((portalEnabled) =>
  [null, AT].map((archivedAt) => ({ id: randomUUID(), portalEnabled, archivedAt })),
);
const companyIds = companies.map((c) => c.id);
const records = companies.flatMap((company) =>
  FLAGS.flatMap((visibleToClients) =>
    [null, AT].map((archivedAt) => ({ id: randomUUID(), company, visibleToClients, archivedAt })),
  ),
);

describeIfDb('client visibility (DB integration)', () => {
  const prisma = new PrismaService();

  async function cleanup() {
    await prisma.company.deleteMany({ where: { id: { in: companyIds } } });
    await prisma.assetLayout.deleteMany({ where: { id: LAYOUT } });
    await prisma.user.deleteMany({ where: { id: USER } });
  }

  beforeAll(async () => {
    await prisma.$connect();
    await cleanup();
    await prisma.user.create({
      data: { id: USER, email: 'client-visibility-spec@example.com', name: 'Spec', passwordHash: 'x', role: 'OPERATOR' },
    });
    await prisma.company.createMany({
      data: companies.map((c) => ({ ...c, name: 'Client Visibility Spec', slug: `client-visibility-${c.id}` })),
    });
    await prisma.assetLayout.create({
      data: { id: LAYOUT, name: 'Client Visibility Spec', slug: 'client-visibility-spec', icon: 'dns', color: '#0d7d72' },
    });
    const base = records.map((r) => ({
      id: r.id, companyId: r.company.id, visibleToClients: r.visibleToClients, archivedAt: r.archivedAt,
    }));
    await prisma.asset.createMany({ data: base.map((r) => ({ ...r, assetLayoutId: LAYOUT, name: 'Spec asset' })) });
    await prisma.article.createMany({
      data: base.map((r) => ({
        ...r, title: 'Spec', slug: `spec-${r.id}`, editorMode: 'markdown', markdownSource: 'x', contentPlaintext: 'x',
      })),
    });
    await prisma.password.createMany({
      data: base.map((r) => ({
        ...r, name: 'Spec', passwordCiphertext: 'not-a-real-ciphertext', createdBy: USER, updatedBy: USER,
      })),
    });
    await prisma.monitoredDomain.createMany({
      data: base.map((r) => ({ ...r, hostname: `${r.id}.example.com`, createdBy: USER })),
    });
  });

  afterAll(async () => {
    await cleanup();
    await prisma.$disconnect();
  });

  const expected = () =>
    records.filter((r) => isShownToClients(r)).map((r) => r.id).sort();
  const where = { companyId: { in: companyIds }, ...clientRecordWhere() };
  const select = { id: true } as const;

  it.each([
    ['assets', () => prisma.asset.findMany({ where, select })],
    ['articles', () => prisma.article.findMany({ where, select })],
    ['passwords', () => prisma.password.findMany({ where, select })],
    ['monitored_domains', () => prisma.monitoredDomain.findMany({ where, select })],
  ] as const)('%s: filter, row check and SQL agree on all 16 combinations', async (table, viaPrisma) => {
    expect(expected()).toHaveLength(1);
    const prismaIds = (await viaPrisma()).map((r) => r.id).sort();
    const sqlRows = await prisma.$queryRaw<Array<{ id: string }>>`
      SELECT t.id FROM ${Prisma.raw(table)} t
      WHERE t.company_id = ANY(${companyIds}::uuid[]) AND ${clientRecordSql('t')}`;
    expect(prismaIds).toEqual(expected());
    expect(sqlRows.map((r) => r.id).sort()).toEqual(expected());
  });

  it('the search row of an asset follows its flag, whatever writes the row', async () => {
    const shown = records.find((r) => isShownToClients(r))!;
    const companyId = shown.company.id;
    const key = { entityType_entityId: { entityType: 'asset', entityId: shown.id } };
    const flag = async () => (await prisma.searchIndex.findUnique({ where: key }))!.visibleToClients;
    await prisma.$executeRaw`
      INSERT INTO search_index (entity_type, entity_id, company_id, title, body_public, body_internal, visible_to_clients, updated_at)
      VALUES ('asset', ${shown.id}::uuid, ${companyId}::uuid, 'Spec', '', '', false, NOW())
      ON CONFLICT (entity_type, entity_id) DO UPDATE SET visible_to_clients = false`;
    expect(await flag()).toBe(true);
    await prisma.asset.updateMany({ where: { id: shown.id, companyId }, data: { visibleToClients: false } });
    expect(await flag()).toBe(false);
    await prisma.$executeRaw`UPDATE search_index SET visible_to_clients = true WHERE entity_id = ${shown.id}::uuid`;
    expect(await flag()).toBe(false);
    await prisma.asset.updateMany({ where: { id: shown.id, companyId }, data: { visibleToClients: true } });
    expect(await flag()).toBe(true);
  });

  it('a type rule is unique per company and layout, answers for that pair only and goes with the company', async () => {
    const [a, b] = [companyIds[0]!, companyIds[1]!];
    await prisma.clientVisibilityTypeRule.create({ data: { companyId: a, layoutId: LAYOUT, createdBy: USER } });
    await expect(
      prisma.clientVisibilityTypeRule.create({ data: { companyId: a, layoutId: LAYOUT } }),
    ).rejects.toMatchObject({ code: 'P2002' });
    expect(await newAssetShown(prisma, a, LAYOUT)).toBe(true);
    expect(await newAssetShown(prisma, b, LAYOUT)).toBe(false);
    const doomed = randomUUID();
    await prisma.company.create({ data: { id: doomed, name: 'Doomed', slug: `client-visibility-${doomed}` } });
    await prisma.clientVisibilityTypeRule.create({ data: { companyId: doomed, layoutId: LAYOUT } });
    await prisma.company.delete({ where: { id: doomed } });
    expect(await prisma.clientVisibilityTypeRule.count({ where: { companyId: doomed } })).toBe(0);
  });
});
