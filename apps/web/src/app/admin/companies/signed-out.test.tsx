import { readdirSync } from 'node:fs';
import { join, relative } from 'node:path';

// Layouts and pages render in parallel, so a redirect in `/admin/layout.tsx`
// does not stop a page below it from reading data or writing it into the
// response. Every page and every `generateMetadata` in this tree must check
// sign-in itself. The fake API answers `/me` with 401 and everything else
// with rows, so a missing check shows up as a read.

jest.mock('next/headers', () => ({
  cookies: async () => ({ get: () => undefined, getAll: () => [], toString: (): string => '' }),
  headers: async () => new Headers(),
}));

// ESM-only or CSS, and not needed to reach the sign-in check.
jest.mock('marked', () => ({ Marked: class { use() {} }, marked: { use() {} } }));
jest.mock('../../../components/editor/editor.css', () => ({}));

const ID = '00000000-0000-4000-8000-000000000001';
const MARKER = 'ZZMARKERROW';

function find(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory()
      ? find(join(dir, e.name))
      : /^(page|layout)\.tsx$/.test(e.name)
        ? [join(dir, e.name)]
        : [],
  );
}

const files = find(__dirname);
const props = () => ({
  params: Promise.resolve({
    id: ID,
    assetId: ID,
    articleId: ID,
    passwordId: ID,
    domainId: ID,
    subnetId: ID,
    layoutSlug: 'acme',
  }),
  searchParams: Promise.resolve({}),
  children: null,
});

let reads: string[] = [];
let signedIn = false;

beforeEach(() => {
  reads = [];
  signedIn = false;
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const path = new URL(String(input)).pathname;
    reads.push(path);
    const signedOut = path.endsWith('/me') && !signedIn;
    const row = { id: ID, name: MARKER, title: MARKER, slug: 'acme' };
    return new Response(
      JSON.stringify(
        signedOut
          ? { status: 401, title: 'Unauthorized' }
          : { ...row, subnet: row, items: [row], rows: [row], nextCursor: null },
      ),
      { status: signedOut ? 401 : 200, headers: { 'content-type': 'application/json' } },
    );
  });
});
afterEach(() => jest.restoreAllMocks());

const dataReads = () => reads.filter((p) => !p.endsWith('/me'));

describe('company pages, signed out', () => {
  it('finds the pages', () => {
    expect(files.filter((f) => f.endsWith('page.tsx')).length).toBeGreaterThanOrEqual(20);
  });

  it.each(files.filter((f) => f.endsWith('page.tsx')).map((f) => [relative(__dirname, f)]))(
    '%s goes to /login before it reads anything',
    async (file) => {
      const mod = require(join(__dirname, file));
      await expect(mod.default(props())).rejects.toMatchObject({
        digest: expect.stringMatching(/^NEXT_REDIRECT;[^;]*;\/login;/),
      });
      expect(dataReads()).toEqual([]);
    },
  );

  it.each(
    files
      .filter((f) => typeof require(f).generateMetadata === 'function')
      .map((f) => [relative(__dirname, f)]),
  )('%s puts no record in the title', async (file) => {
    const mod = require(join(__dirname, file));
    const meta = await mod.generateMetadata(props());
    expect(JSON.stringify(meta)).not.toContain(MARKER);
    expect(dataReads()).toEqual([]);
  });

  it('the layout renders nothing and reads nothing', async () => {
    const mod = require('./[id]/layout');
    await expect(mod.default(props())).rejects.toMatchObject({
      digest: expect.stringMatching(/^NEXT_/),
    });
    expect(dataReads()).toEqual([]);
  });
});

// Without this, a check that always said no would pass everything above.
it('signed in, the company name is still the title', async () => {
  signedIn = true;
  const mod = require('./[id]/layout');
  expect(JSON.stringify(await mod.generateMetadata(props()))).toContain(MARKER);
});
