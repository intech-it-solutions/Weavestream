import { randomBytes } from 'node:crypto';
import { bootHarness, describeIfDb, leaks, type Actor, type Harness, type Res, type World } from './harness.js';

/** Password links, uploads, article HTML, body limits, odd JSON, SSRF and redirects. */
const APP = 'http://localhost:3000';
const IDP = 'https://idp.sr.example';

describeIfDb('links and untrusted input (DB integration, full app)', () => {
  let h: Harness;
  let a: World;
  let operator: Actor;
  let operatorId: string;
  let outsider: Actor;
  const base = () => `/companies/${a.company}`;

  beforeAll(async () => {
    h = await bootHarness();
    a = await h.seed('A', true);
    operatorId = (await h.createUser()).id;
    await h.grant(operatorId, a.company);
    operator = await h.session('operator', operatorId, { stepUp: true });
    const other = (await h.createUser({ role: 'CONTRACTOR' })).id;
    await h.grant(other, a.company);
    outsider = await h.session('colleague', other);
  }, 120_000);

  afterAll(async () => {
    await h?.close();
  }, 60_000);

  describe('password links', () => {
    const pub = (what: 'lookup' | 'reveal' | 'submit', body: unknown): Promise<Res> =>
      h.newActor('holder').call('POST', `/public/password-links/${what}`, { body });
    const create = async (body: Record<string, unknown>, by = operator) => {
      const res = await by.call('POST', `${base()}/passwords/${a.password}/share-links`, { body });
      expect(res.status).toBe(201);
      return { id: res.json.link.id as string, token: String(res.json.url).split('#')[1]!, text: res.text };
    };
    const share = (o: Record<string, unknown> = {}) => create({ kind: 'share', ...o });

    it('reveal once, then never again', async () => {
      const { token } = await share();
      const first = await pub('reveal', { token });
      expect(first.status).toBe(200);
      expect(first.text).toContain(a.secret);
      expect(first.headers.get('cache-control')).toContain('no-store');
      for (const what of ['reveal', 'lookup'] as const) {
        const again = await pub(what, { token });
        expect(again.status).toBe(404);
        expect(leaks(again.text, [a.secret, a.mark])).toEqual([]);
      }
    });

    it('10 simultaneous reveals of a 1-view link reveal once', async () => {
      const { id, token } = await share({ maxViews: 1 });
      const all = await Promise.all(Array.from({ length: 10 }, () => pub('reveal', { token })));
      expect(all.filter((r) => r.status === 200)).toHaveLength(1);
      expect(all.filter((r) => leaks(r.text, [a.secret]).length > 0)).toHaveLength(1);
      expect((await h.prisma.passwordShareLink.findUniqueOrThrow({ where: { id } })).viewCount).toBe(1);
    });

    it('every dead or made up link gives the same answer', async () => {
      const kill = async (data: Parameters<typeof h.prisma.passwordShareLink.update>[0]['data']) => {
        const l = await share();
        await h.prisma.passwordShareLink.update({ where: { id: l.id }, data });
        return l.token;
      };
      const used = await share();
      await pub('reveal', { token: used.token });
      const revoked = await share();
      const del = await operator.call('DELETE', `${base()}/passwords/${a.password}/share-links/${revoked.id}`);
      expect(del.status).toBe(200);
      const tokens = {
        expired: await kill({ createdAt: new Date(Date.now() - 7_200_000), expiresAt: new Date(Date.now() - 3_600_000) }),
        revoked: revoked.token,
        used: used.token,
        unknown: randomBytes(32).toString('base64url'),
        short: 'x',
        long: 'x'.repeat(200),
      };
      const answers = new Map<string, string[]>();
      for (const [name, token] of Object.entries(tokens)) {
        for (const what of ['reveal', 'lookup'] as const) {
          const r = await pub(what, { token });
          const key = `${what} ${r.status} ${r.text}`;
          answers.set(key, [...(answers.get(key) ?? []), name]);
        }
      }
      expect([...answers.keys()].map((k) => k.split(' ').slice(0, 2).join(' ')).sort()).toEqual(['lookup 404', 'reveal 404']);
    });

    it('refuse a malformed token without an error page', async () => {
      for (const token of [null, 1, {}, ['x'], { $ne: '' }]) {
        expect((await pub('reveal', { token })).status).toBe(400);
      }
      expect((await pub('reveal', { token: 'x'.repeat(30), extra: 1 })).status).toBe(400);
    });

    it('a request link returns nothing, works once, and takes only what was asked', async () => {
      const { token } = await create({ kind: 'request', fields: ['password'] });
      expect((await pub('reveal', { token })).status).toBe(404);
      expect(leaks((await pub('lookup', { token })).text, [a.mark, a.secret])).toEqual([]);
      const value = { token, password: 'Sent-Passw0rd!x' };
      expect((await pub('submit', { ...value, username: 'x' })).status).toBe(400);
      const before = await h.prisma.password.findUniqueOrThrow({ where: { id: a.password } });
      const sent = await Promise.all(Array.from({ length: 5 }, () => pub('submit', value)));
      expect(sent.filter((r) => r.status === 200)).toHaveLength(1);
      expect((await pub('submit', value)).status).toBe(404);
      // It waits for review: the stored password is untouched.
      expect(await h.prisma.password.findUniqueOrThrow({ where: { id: a.password } })).toEqual(before);
      expect((await pub('submit', { token: (await share()).token, password: 'x' })).status).toBe(404);
    }, 60_000);

    it('die with the access of the person who made them', async () => {
      const u = await h.createUser();
      await h.grant(u.id, a.company);
      const s = await h.session('leaver', u.id);
      const one = await create({ kind: 'share' }, s);
      await h.prisma.user.update({ where: { id: u.id }, data: { isActive: false } });
      expect((await pub('reveal', { token: one.token })).status).toBe(404);
      expect((await pub('lookup', { token: one.token })).status).toBe(404);
    });

    it('lists and audit rows never carry a token or a value', async () => {
      const { id, token } = await share();
      const list = await operator.call('GET', `${base()}/passwords/${a.password}/share-links`);
      expect(list.text).toContain(id);
      expect(leaks(list.text, [token, a.secret])).toEqual([]);
      const rows = await h.prisma.auditLog.findMany({ where: { companyId: a.company } });
      expect(rows.length).toBeGreaterThan(0);
      expect(leaks(JSON.stringify(rows), [token, a.secret])).toEqual([]);
    });
  });

  describe('uploads', () => {
    const init = (filename: string, mimeType: string, sizeBytes = 64, by = operator) =>
      by.call('POST', `${base()}/uploads/init`, { body: { filename, mimeType, sizeBytes } });
    const put = (id: string, data: string, by = operator) =>
      by.call('PUT', `${base()}/uploads/${id}/blob`, { raw: { data, type: 'application/octet-stream' } });
    const confirm = (uploadId: string, by = operator) => by.call('POST', `${base()}/uploads/confirm`, { body: { uploadId } });

    it('a file name never reaches outside its own folder', async () => {
      const bad: string[] = [];
      for (const name of [
        '../../../etc/passwd', '..\\..\\x.txt', '/etc/passwd', 'a\u0000b.txt', '..', '.', '....//x',
        '%2e%2e%2fx.txt', '..%2f..%2fx', 'x/../../y', 'C:\\x.txt', '\u2025/x', '..\u2215..\u2215x',
      ]) {
        const r = await init(name, 'text/plain');
        if (r.status >= 400 && r.status < 500) continue;
        const key = String(r.json?.storageKey);
        const own = new RegExp(`^${a.company}/uploads/${r.json?.uploadId}/[A-Za-z0-9._-]+$`);
        const last = key.split('/').pop()!;
        if (!own.test(key) || /^\.+$/.test(last)) bad.push(`${JSON.stringify(name)}: ${r.status} ${key}`);
      }
      expect(bad).toEqual([]);
    });

    it('a browser-active or disguised file is refused', async () => {
      for (const type of ['text/html', 'image/svg+xml', 'application/xhtml+xml', 'application/x-msdownload', 'TEXT/HTML', 'text/html; charset=utf-8']) {
        expect([type, (await init('x', type)).status]).toEqual([type, 415]);
      }
      const html = '<html><script>alert(1)</script></html>';
      for (const type of ['image/png', 'image/jpeg', 'application/pdf']) {
        const up = await init('x.png', type);
        expect(up.status).toBe(201);
        expect((await put(up.json.uploadId, html)).status).toBe(204);
        expect([type, (await confirm(up.json.uploadId)).status]).toEqual([type, 400]);
        expect(await h.prisma.upload.count({ where: { id: up.json.uploadId } })).toBe(0);
      }
    });

    it('text is served as a download, never rendered', async () => {
      const up = await init('x.txt', 'text/plain');
      expect((await put(up.json.uploadId, '<script>alert(1)</script>')).status).toBe(204);
      expect((await confirm(up.json.uploadId)).status).toBe(200);
      const got = await operator.call('GET', `${base()}/uploads/${up.json.uploadId}/image`);
      expect(got.status).toBe(200);
      expect(got.headers.get('content-disposition')).toMatch(/^attachment/);
      expect(got.headers.get('x-content-type-options')).toBe('nosniff');
      expect(got.headers.get('content-type')).toMatch(/^text\/plain/);
    });

    it('an upload session belongs to the person who opened it, and takes one body', async () => {
      const up = await init('x.txt', 'text/plain');
      expect((await put(up.json.uploadId, 'x', outsider)).status).toBe(403);
      expect((await put(up.json.uploadId, 'mine')).status).toBe(204);
      expect((await put(up.json.uploadId, 'again')).status).toBe(409);
      expect((await confirm(up.json.uploadId, outsider)).status).toBe(403);
      expect((await confirm(up.json.uploadId)).status).toBe(200);
    });

    it('more bytes than the limit are refused', async () => {
      expect((await init('x.txt', 'text/plain', 900 * 1024 * 1024)).status).toBe(413);
    });
  });

  describe('article HTML', () => {
    const DIRTY = [
      '<p>kept</p>',
      '<script>alert(1)</script>',
      '<img src=x onerror=alert(1)>',
      '<a href="javascript:alert(1)">a</a>',
      '<a href="jav&#x09;ascript:alert(1)">b</a>',
      '<a href=" &#14; javascript:alert(1)">c</a>',
      '<a href="vbscript:x">d</a>',
      '<a href="data:text/html;base64,PHNjcmlwdD4=">e</a>',
      '<svg/onload=alert(1)><animate onbegin=alert(1) /></svg>',
      '<math><mtext></mtext><mglyph><style><img src=x onerror=alert(1)></style></mglyph></math>',
      '<iframe srcdoc="<script>alert(1)</script>"></iframe>',
      '<iframe src="https://evil.example/"></iframe>',
      '<object data="x"></object><embed src="x"><form action="https://evil.example"><input></form>',
      '<base href="https://evil.example/"><meta http-equiv="refresh" content="0;url=https://evil.example">',
      '<p style="background:url(javascript:alert(1));position:fixed">f</p>',
      '<img src="x" srcset="https://evil.example/x 1x">',
      '<noscript><p title="</noscript><img src=x onerror=alert(1)>"></noscript>',
      '<template><script>alert(1)</script></template>',
    ].join('\n');
    const ACTIVE =
      /<\s*(script|svg|object|embed|form|input|base|meta|template|noscript|style|math)\b|<[^>]*\son\w+\s*=|javascript:|vbscript:|data:text|srcdoc|srcset|evil\.example|position\s*:\s*fixed/gi;

    it('is stored and served clean, on create, update and draft', async () => {
      const created = await operator.call('POST', `${base()}/articles`, {
        body: { title: 'sr html', editorMode: 'html', htmlSource: DIRTY },
      });
      expect(created.status).toBe(201);
      const id = created.json.id as string;
      const stored = async () =>
        JSON.stringify([
          (await h.prisma.article.findUniqueOrThrow({ where: { id } })).htmlSource,
          (await h.prisma.articleVersion.findMany({ where: { articleId: id } })).map((v) => v.htmlSource),
        ]);
      expect(await stored()).toContain('kept');
      expect((await stored()).match(ACTIVE)).toBeNull();
      for (const draft of [false, true]) {
        const upd = await operator.call('PATCH', `${base()}/articles/${id}`, { body: { htmlSource: `<p>kept ${draft}</p>${DIRTY}`, draft } });
        expect(upd.status).toBe(200);
        expect((await stored()).match(ACTIVE)).toBeNull();
      }
      const served = await operator.call('GET', `${base()}/articles/${id}`);
      expect(String(served.json.htmlSource).match(ACTIVE)).toBeNull();
    });

    it('link fields refuse script URLs', async () => {
      for (const url of ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'data:text/html,x', 'vbscript:x', ' javascript:alert(1)']) {
        const r = await operator.call('POST', `${base()}/passwords`, { body: { name: 'x', password: 'x', url } });
        expect([url, r.status]).toEqual([url, 400]);
      }
    });
  });

  describe('bodies', () => {
    it('an oversized JSON body is refused', async () => {
      const big = (mb: number) => JSON.stringify({ title: 'x', editorMode: 'html', htmlSource: 'x'.repeat(mb * 1024 * 1024) });
      const send = (who: Actor, path: string, mb: number) => who.call('POST', path, { raw: { data: big(mb), type: 'application/json' } });
      const got = {
        'signed in, ordinary route, 3 MB': (await send(operator, '/tags', 3)).status,
        'anonymous, article route, 3 MB': (await send(h.newActor('anonymous'), `${base()}/articles`, 3)).status,
        'signed in, article route, 19 MB': (await send(operator, `${base()}/articles`, 19)).status,
      };
      expect(got).toEqual({
        'signed in, ordinary route, 3 MB': 413,
        'anonymous, article route, 3 MB': 413,
        'signed in, article route, 19 MB': 413,
      });
    });

    it('malformed JSON is a client error', async () => {
      const r = await operator.call('POST', '/tags', { raw: { data: '{"name":', type: 'application/json' } });
      expect(r.status).toBe(400);
      expect(r.text).not.toMatch(/node_modules|\bat .*\.(js|ts):\d/);
    });

    it('prototype keys and extra authority fields change nothing', async () => {
      const keys = ['"__proto__":{"polluted":"yes","role":"SUPER_ADMIN"}', '"constructor":{"prototype":{"polluted":"yes"}}'];
      const before = await h.prisma.user.findUniqueOrThrow({ where: { id: operatorId } });
      for (const k of keys) {
        const routes: [string, string, string][] = [
          ['PATCH', '/me', `{"timezone":"Etc/UTC",${k}}`],
          ['PATCH', '/me', `{"searchDefaults":{"defaultGlobal":true,${k}}}`],
          ['PATCH', '/me/preferences', `{"uiTheme":"dark",${k}}`],
          ['POST', '/tags', `{"name":"sr-${h.run}-p",${k}}`],
          ['PATCH', `${base()}/assets/${a.asset}`, `{"name":"sr renamed","fieldValues":{${k}}}`],
        ];
        for (const [method, path, data] of routes) {
          const r = await operator.call(method, path, { raw: { data, type: 'application/json' } });
          expect([path, r.status < 500]).toEqual([path, true]);
          expect(r.text).not.toContain('polluted');
          expect(({} as Record<string, unknown>).polluted).toBeUndefined();
        }
      }
      const r = await operator.call('PATCH', '/me', {
        body: { name: 'sr', role: 'SUPER_ADMIN', globalAccess: 'FULL', platformCapabilities: ['USER_MANAGE'], isActive: true },
      });
      expect(r.status).toBeLessThan(500);
      const after = await h.prisma.user.findUniqueOrThrow({ where: { id: operatorId } });
      expect([after.role, after.globalAccess, after.platformCapabilities]).toEqual([
        before.role, before.globalAccess, before.platformCapabilities,
      ]);
      const asset = await h.prisma.assetFieldValue.findMany({ where: { assetId: a.asset } });
      expect(JSON.stringify(asset)).not.toContain('polluted');
      expect((await operator.call('GET', '/audit')).status).toBe(403);
    });
  });

  describe('server-side requests', () => {
    let hosts: string[];
    let settle: () => Promise<Actor>;

    beforeAll(() => {
      h.resolve = (host) => {
        if (host === 'localhost') return ['127.0.0.1', '::1'];
        if (host.startsWith('internal.')) return ['10.0.0.5'];
        if (host.startsWith('mapped.')) return ['::ffff:169.254.169.254'];
        if (host.startsWith('mixed.')) return ['93.184.216.34', '10.0.0.5'];
        return ['93.184.216.34'];
      };
      hosts = [
        new URL(h.canary.url).host,
        '127.0.0.1', '127.1', '2130706433', '0x7f000001', '0177.0.0.1', '0.0.0.0', 'localhost',
        '169.254.169.254', '10.1.2.3', '172.16.0.1', '192.168.1.1', '100.64.0.1',
        '[::1]', '[::]', '[::ffff:127.0.0.1]', '[::ffff:a9fe:a9fe]', '[fd00::1]', '[fe80::1]', '[64:ff9b::a9fe:a9fe]',
        // Other ways to write an IPv4 address inside an IPv6 one.
        '[2002:7f00:1::1]', '[2002:a9fe:a9fe::1]', '[::7f00:1]', '[64:ff9b:1::a9fe:a9fe]', '[fec0::1]',
        'internal.sr.example', 'mapped.sr.example', 'mixed.sr.example',
      ];
      // A fresh administrator per batch: these routes allow 10 calls a minute.
      settle = async () => h.session('admin', (await h.createUser({ role: 'SUPER_ADMIN' })).id, { stepUp: true });
    });

    const apis: Record<string, (who: Actor, url: string) => Promise<Res>> = {
      'AI connection test': (who, url) =>
        who.call('POST', '/settings/ai/test', { body: { provider: 'openai_compatible', baseUrl: url, apiKey: 'x', allowPrivateNetwork: false } }),
      'single sign-on test': (who, url) => who.call('POST', '/settings/sso/test', { body: { issuer: url } }),
      'custom API test': (who, url) =>
        who.call('POST', '/admin/integrations/custom-api/draft-test', {
          body: {
            section: 'organizations',
            secret: { token: 'x' },
            definition: {
              version: 1,
              baseUrl: url,
              auth: { method: 'bearer' },
              organizations: { mode: 'endpoint', request: { path: '/orgs' }, idPath: 'id', namePath: 'name' },
              resources: {},
            },
          },
        }),
      'custom API token URL': (who, url) =>
        who.call('POST', '/admin/integrations/custom-api/draft-test', {
          body: {
            section: 'organizations',
            secret: { clientId: 'x', clientSecret: 'x' },
            definition: {
              version: 1,
              baseUrl: 'https://public.sr.example',
              auth: { method: 'oauth_client_credentials', tokenUrl: url },
              organizations: { mode: 'endpoint', request: { path: '/orgs' }, idPath: 'id', namePath: 'name' },
              resources: {},
            },
          },
        }),
    };

    it.each(Object.keys(apis))('%s never contacts a private address', async (name) => {
      const reached: string[] = [];
      let who = await settle();
      for (const [i, host] of hosts.entries()) {
        if (i % 4 === 0) who = await settle();
        for (const scheme of name === 'AI connection test' ? ['http', 'https'] : ['https']) {
          const before = h.outbound.length;
          const r = await apis[name]!(who, `${scheme}://${host}`);
          const calls = h.outbound.slice(before).filter((c) => !c.includes('public.sr.example'));
          if (calls.length > 0) reached.push(`${scheme}://${host}: ${calls.join(', ')}`);
          if (r.status === 429) reached.push(`${host}: throttled, not tested`);
        }
      }
      expect(h.canary.hits).toEqual([]);
      expect(reached).toEqual([]);
    });

    it.each(Object.keys(apis))(
      '%s reaches a public address (control), and no redirect leads inside',
      async (name) => {
        const who = await settle();
        const before = h.outbound.length;
        await apis[name]!(who, 'https://public.sr.example');
        expect(h.outbound.slice(before).some((c) => c.includes('public.sr.example'))).toBe(true);
        const respond = h.respond;
        try {
          for (const to of ['http://169.254.169.254/latest', `${h.canary.url}/`, 'https://internal.sr.example/', 'http://[::1]/', 'file:///etc/passwd']) {
            h.respond = () => new Response(null, { status: 302, headers: { location: to } });
            const at = h.outbound.length;
            await apis[name]!(who, 'https://public.sr.example');
            const calls = h.outbound.slice(at).filter((c) => !c.includes('public.sr.example'));
            expect([to, calls]).toEqual([to, []]);
          }
        } finally {
          h.respond = respond;
        }
        expect(h.canary.hits).toEqual([]);
      },
    );

    it('the AI private-network option never opens the metadata address', async () => {
      const who = await settle();
      const before = h.outbound.length;
      for (const host of ['169.254.169.254', '[fe80::1]', '[::ffff:169.254.169.254]', 'mapped.sr.example']) {
        await who.call('POST', '/settings/ai/test', {
          body: { provider: 'openai_compatible', baseUrl: `http://${host}`, apiKey: 'x', allowPrivateNetwork: true },
        });
      }
      expect(h.outbound.slice(before)).toEqual([]);
    });

    it('only a settings manager may test a self-hosted AI address, and saving it needs step-up', async () => {
      // Operator decision 2026-12-01: self-hosted models may be tested without step-up.
      const body = { provider: 'openai_compatible', baseUrl: 'http://10.1.2.3', apiKey: 'x', allowPrivateNetwork: true };
      const tries = async (who: Actor) => {
        const before = h.outbound.length;
        const res = await who.call('POST', '/settings/ai/test', { body });
        return { status: res.status, out: h.outbound.slice(before) };
      };
      const other = await h.session('no settings right', (await h.createUser({ capabilities: ['USER_MANAGE'] })).id);
      expect(await tries(other)).toEqual({ status: 403, out: [] });
      const who = await h.session('settings', (await h.createUser({ capabilities: ['SETTINGS_MANAGE'] })).id);
      expect((await tries(who)).out).toEqual(['fetch http://10.1.2.3/models']);
      expect((await who.call('PATCH', '/settings/ai', { body: { allowPrivateNetwork: true } })).status).toBe(403);
    });

    it('a monitored domain is never an address or a URL', async () => {
      const accepted: unknown[] = [];
      for (const hostname of ['127.0.0.1', '[::1]', '::1', 'localhost', '10.0.0.1', 'http://x.example', 'x.example:22', 'u@x.example', 'x.example/y', '2130706433', '0x7f.1', '127.0x1']) {
        const r = await operator.call('POST', `${base()}/domains`, { body: { hostname } });
        if (r.status !== 400) accepted.push([hostname, r.status]);
      }
      expect(accepted).toEqual([]);
    });
  });
});

describeIfDb('redirect targets (DB integration, full app)', () => {
  let h: Harness;
  beforeAll(async () => {
    h = await bootHarness({
      SSO_OIDC_ISSUER: IDP,
      SSO_OIDC_CLIENT_ID: 'sr',
      SSO_OIDC_CLIENT_SECRET: randomBytes(16).toString('hex'),
    });
    h.respond = () =>
      new Response(
        JSON.stringify({ issuer: IDP, authorization_endpoint: `${IDP}/authorize`, token_endpoint: `${IDP}/token`, jwks_uri: `${IDP}/keys` }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
  }, 120_000);
  afterAll(async () => {
    await h?.close();
  }, 60_000);

  it('next= never leaves the site', async () => {
    const bad: string[] = [];
    for (const next of [
      'https://evil.example', '//evil.example', '/\\evil.example', '\\\\evil.example', '/%2f%2fevil.example', 'javascript:alert(1)',
      '/oauth/consent/abcdefghijklmnop/../../../evil.example', '/oauth/consent/abcdefghijklmnop?x=//evil.example',
      'http://localhost:3000@evil.example', '/\t/evil.example', '/admin', '/admin/../../evil.example',
    ]) {
      const browser = h.newActor('browser');
      const start = await browser.call('GET', `/auth/sso/login?next=${encodeURIComponent(next)}`);
      const to = new URL(start.headers.get('location')!);
      const state = to.searchParams.get('state')!;
      const end = await browser.call('GET', `/auth/sso/callback?error=access_denied&state=${state}`);
      const location = end.headers.get('location') ?? '';
      if (to.origin !== IDP || new URL(location, APP).origin !== APP || /evil|next=/.test(decodeURIComponent(location))) {
        bad.push(`${next}: ${to.origin} then ${location}`);
      }
    }
    expect(bad).toEqual([]);
    // Control: a page that may be returned to is kept.
    const browser = h.newActor('browser');
    const start = await browser.call('GET', '/auth/sso/login?next=%2Foauth%2Fconsent%2Fabcdefghijklmnop');
    const state = new URL(start.headers.get('location')!).searchParams.get('state')!;
    const end = await browser.call('GET', `/auth/sso/callback?error=access_denied&state=${state}`);
    expect(end.headers.get('location')).toContain('next=');
  });
});
