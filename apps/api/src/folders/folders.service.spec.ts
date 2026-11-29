import { tenantGuarded } from '../prisma/tenant-scope.testing.js';
import { FoldersService } from './folders.service.js';

const CO = '00000000-0000-4000-8000-0000000000c1';
const FOLDER = '00000000-0000-4000-8000-0000000000f1';
const META = { ip: '127.0.0.1', userAgent: 'jest' };

function build() {
  const folder = {
    id: FOLDER, companyId: CO, parentId: null, name: 'Runbooks', slug: 'runbooks', icon: null, position: 0,
    archivedAt: null as Date | null, createdAt: new Date(0), updatedAt: new Date(0),
  };
  const prisma = {
    folder: {
      findFirst: jest.fn(async () => folder),
      findFirstOrThrow: jest.fn(async () => ({ ...folder, archivedAt: new Date() })),
      count: jest.fn(async () => 0),
      updateMany: jest.fn(async (_: unknown) => ({ count: 1 })),
    },
    article: {
      count: jest.fn(async () => 2),
      updateMany: jest.fn(async (_: { data: Record<string, unknown> }) => ({ count: 2 })),
    },
    $transaction: jest.fn(async (ops: Array<Promise<unknown>>) => Promise.all(ops)),
  };
  const audit = { log: jest.fn(async (_: { after: unknown }) => undefined) };
  return { service: new FoldersService(tenantGuarded(prisma, [CO]) as never,audit as never), prisma, audit };
}

describe('archiving a folder with its articles', () => {
  it('clears their client flag, so a later sync cannot bring one back shown, and audits it', async () => {
    const { service, prisma, audit } = build();
    await service.archive({ id: 'op-1', role: 'OPERATOR' } as never, CO, FOLDER, { articles: 'archive' }, META);
    const { data } = prisma.article.updateMany.mock.calls[0]![0];
    expect(data).toMatchObject({ visibleToClients: false, revision: { increment: 1 } });
    expect(data.archivedAt).toBeInstanceOf(Date);
    expect(audit.log.mock.calls[0]![0].after).toMatchObject({ articlesHidden: true });
  });

  it('leaves the flag of articles it only moves out of the folder', async () => {
    const { service, prisma } = build();
    await service.archive({ id: 'op-1', role: 'OPERATOR' } as never, CO, FOLDER, { articles: 'unassign' }, META);
    expect(prisma.article.updateMany.mock.calls[0]![0].data).toEqual({ folderId: null });
  });
});
