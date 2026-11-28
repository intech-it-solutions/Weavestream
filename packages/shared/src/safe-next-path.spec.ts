import { isHaloGoPath, nextQuery, safeNextPath } from './safe-next-path';

const UID = 'dxD8Ueeeemh4NVcpbl6FiTFOv5P09h5lCSWwz3p2l1M';

describe('safeNextPath', () => {
  it('accepts the consent page for an interaction id', () => {
    expect(safeNextPath(`/oauth/consent/${UID}`)).toBe(`/oauth/consent/${UID}`);
  });

  it.each([
    'https://evil.example/oauth/consent/' + UID,
    '//evil.example/oauth/consent/' + UID,
    '/\\evil.example',
    '\\\\evil.example',
    `/oauth/consent/${UID}/../../admin`,
    `/oauth/consent/../${UID}`,
    `/oauth/consent/${UID}?x=1`,
    `/oauth/consent/${UID}#x`,
    '/oauth/consent/short',
    '/admin',
    '/',
    '',
    'javascript:alert(1)',
  ])('rejects %s', (raw) => {
    expect(safeNextPath(raw)).toBeNull();
  });

  it.each(['/admin/go/halo/client/1', '/admin/go/halo/user/42', '/admin/go/halo/client/123456789012'])('accepts the Halo link %s', (raw) => {
    expect(safeNextPath(raw)).toBe(raw);
  });

  it.each([
    'https://evil.example/admin/go/halo/client/1',
    '//evil.example/admin/go/halo/client/1',
    '/\\evil.example/admin/go/halo/client/1',
    '///admin/go/halo/client/1',
    '/admin/go/halo/client/1/../../../../evil',
    '/admin/go/halo/client/..',
    '/admin/go/halo/client/1?next=//evil.example',
    '/admin/go/halo/client/1#x',
    '/admin/go/halo/client/1/',
    '/admin/go/halo/client/1\n',
    '\n/admin/go/halo/client/1',
    '/admin/go/halo/client/%31',
    '/admin/go/halo/client/1%2f..',
    '/admin/go/halo/client/abc',
    '/admin/go/halo/client/-1',
    '/admin/go/halo/client/1234567890123',
    '/admin/go/halo/client/\u0661',
    '/admin/go/halo/client/',
    '/admin/go/halo/site/1',
    '/admin/go/other/client/1',
    '/admin/go//halo/client/1',
    '/ADMIN/go/halo/client/1',
    '/admin/go/halo/client\\1',
    ' /admin/go/halo/client/1',
  ])('rejects the Halo look-alike %j', (raw) => {
    expect(safeNextPath(raw)).toBeNull();
  });

  it('rejects non-strings', () => {
    expect(safeNextPath(undefined)).toBeNull();
    expect(safeNextPath(['/oauth/consent/' + UID])).toBeNull();
  });

  it.each([
    [undefined],
    [null],
    [1],
    [true],
    [{}],
    [[]],
    [['/admin/go/halo/client/1']],
    [['/admin/go/halo/client/1', '/admin/go/halo/client/1']],
    [{ kind: 'client', id: '1' }],
    [new String('/admin/go/halo/client/1')],
    ['halo-client:1'],
    ['/admin/go/halo/constructor/1'],
    ['/admin/go/halo/__proto__/1'],
    ['/admin/go/halo/client/1\0'],
    ['/admin/go/halo/client/1.5'],
    ['/admin/go/halo/client/1e3'],
    ['/admin/go/halo/client/1:2'],
    ['/admin/go/halo/client/1,2'],
    ['/admin/go/halo/client/1&x=1'],
    ['/admin/go/halo/client%2F1'],
    ['/admin/go/halo/client/' + '1'.repeat(5000)],
    ['x'.repeat(5000)],
  ])('rejects %j as a Halo link', (raw) => {
    expect(safeNextPath(raw)).toBeNull();
  });
});

describe('a Halo link is accepted exactly when its kind and number are valid', () => {
  const kinds = ['client', 'user', 'site', 'Client', '', 'client/..', 'constructor'];
  const ids = ['0', '1', '007', '123456789012', '1234567890123', '', 'abc', '-1', '1 ', ' 1', '1\n', '%31', '١', '1/..', '1?x', '1#x', '1:2', '..'];
  const cases = kinds.flatMap((kind) => ids.map((id) => [kind, id] as const));

  it.each(cases)('%j %j', (kind, id) => {
    const path = `/admin/go/halo/${kind}/${id}`;
    const valid = /^(client|user)$/.test(kind) && /^[0-9]{1,12}$/.test(id);
    expect(isHaloGoPath(path)).toBe(valid);
    expect(safeNextPath(path)).toBe(valid ? path : null);
    // The API writes this query itself when it sends the browser to an MFA page.
    expect(nextQuery(path)).toBe(valid ? `?next=${encodeURIComponent(path)}` : '');
  });
});

describe('nextQuery', () => {
  it('encodes a valid path and drops anything else', () => {
    expect(nextQuery(`/oauth/consent/${UID}`)).toBe(`?next=${encodeURIComponent(`/oauth/consent/${UID}`)}`);
    expect(nextQuery('//evil.example')).toBe('');
    expect(nextQuery(null)).toBe('');
  });
});
