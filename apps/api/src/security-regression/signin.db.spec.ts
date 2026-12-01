import { randomBytes } from 'node:crypto';
import { TokenService } from '../auth/token.service.js';
import { EnvService } from '../config/env.service.js';
import { bootHarness, describeIfDb, PASSWORD, signCookie, totp, type Actor, type Harness } from './harness.js';

/**
 * Sign-in, session and token handling over real HTTP. Not covered: a forged
 * X-Forwarded-For from a peer outside the private ranges. Every peer here is
 * loopback, which the app trusts, so the refusal cannot be shown.
 */
const IDP = 'https://idp.sr.example';
const APP = 'http://localhost:3000';

describeIfDb('sign-in and sessions (DB integration, full app)', () => {
  let h: Harness;
  let admin: Actor;
  let cookieKey: string;

  beforeAll(async () => {
    h = await bootHarness({
      SSO_OIDC_ISSUER: IDP,
      SSO_OIDC_CLIENT_ID: 'sr',
      SSO_OIDC_CLIENT_SECRET: randomBytes(16).toString('hex'),
    });
    h.respond = (url) =>
      new Response(
        url === `${IDP}/.well-known/openid-configuration`
          ? JSON.stringify({
              issuer: IDP,
              authorization_endpoint: `${IDP}/authorize`,
              token_endpoint: `${IDP}/token`,
              jwks_uri: `${IDP}/keys`,
            })
          : '{}',
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    admin = await h.session('admin', (await h.createUser({ role: 'SUPER_ADMIN' })).id, { stepUp: true });
    cookieKey = h.app.get(EnvService, { strict: false }).values.COOKIE_SIGNING_KEY;
  }, 120_000);

  afterAll(async () => {
    await h?.close();
  }, 60_000);

  const me = async (a: Actor) => (await a.call('GET', '/auth/me')).status;
  const refresh = async (a: Actor) => (await a.call('POST', '/auth/refresh')).status;
  /** A second browser holding a copy of this one's cookies. */
  const copy = (a: Actor): Actor => {
    const out = h.newActor(`${a.name} copy`);
    for (const [k, v] of a.jar) out.jar.set(k, v);
    return out;
  };
  const login = async (email: string, password = PASSWORD, from = h.newActor('login')) => {
    if (!from.jar.has('ws_csrf')) await from.call('POST', '/auth/csrf');
    return { from, res: await from.call('POST', '/auth/login', { body: { email, password } }) };
  };
  const verify = (a: Actor, token: string) => a.call('POST', '/auth/mfa/verify', { body: { token } });

  describe('lockout', () => {
    it('locks an account on one address after 5 wrong passwords, and only there', async () => {
      const user = await h.createUser({ password: true, mfaDone: false });
      const attacker = h.newActor('attacker');
      for (let i = 0; i < 5; i++) {
        expect((await login(user.email, 'Wrong-Passw0rd!x', attacker)).res.status).toBe(401);
      }
      const locked = await login(user.email, PASSWORD, attacker);
      expect(locked.res.status).toBe(429);
      expect([...attacker.jar.keys()].filter((k) => k !== 'ws_csrf')).toEqual([]);
      // The owner on another address is not locked out by the attacker.
      expect((await login(user.email)).res.status).toBe(200);
    });

    it('answers the same for an unknown address as for a wrong password', async () => {
      const user = await h.createUser({ password: true });
      const known = (await login(user.email, 'Wrong-Passw0rd!x')).res;
      const unknown = (await login(`nobody@${h.run}.sr.example`, 'Wrong-Passw0rd!x')).res;
      expect([unknown.status, unknown.text]).toEqual([known.status, known.text]);
    });

    it('locks the second factor after 5 wrong codes', async () => {
      const user = await h.createUser({ password: true, mfaDone: false });
      const { secret } = await h.signIn('enrol', user.email);
      const { from } = await login(user.email);
      const right = totp(secret, 1);
      const wrong = Array.from({ length: 12 }, (_, i) => String(100_000 + i)).filter(
        (c) => ![-2, -1, 0, 1, 2].some((o) => totp(secret, o) === c),
      );
      for (let i = 0; i < 5; i++) expect((await verify(from, wrong[i]!)).status).toBe(401);
      expect((await verify(from, right)).status).toBe(429);
      expect(await me(from)).toBe(403);
    });
  });

  describe('second factor', () => {
    it('keeps a password-only session out until the code is given', async () => {
      const user = await h.createUser({ password: true, mfaDone: false });
      const { secret } = await h.signIn('enrol', user.email);
      const { from } = await login(user.email);
      for (const path of ['/auth/me', '/companies', '/me']) expect((await from.call('GET', path)).status).toBe(403);
      expect((await verify(from, totp(secret, 1))).status).toBe(200);
      expect(await me(from)).toBe(200);
    });

    it('refuses a code that was already used', async () => {
      const user = await h.createUser({ password: true, mfaDone: false });
      const { secret } = await h.signIn('enrol', user.email);
      const code = totp(secret, 1);
      expect((await verify((await login(user.email)).from, code)).status).toBe(200);
      const second = (await login(user.email)).from;
      expect((await verify(second, code)).status).toBe(401);
      expect(await me(second)).toBe(403);
    });

    it('lets exactly one of several simultaneous uses of a code through', async () => {
      const user = await h.createUser({ password: true, mfaDone: false });
      const { secret } = await h.signIn('enrol', user.email);
      const code = totp(secret, 1);
      const actors = await Promise.all([1, 2, 3, 4].map(async () => (await login(user.email)).from));
      const statuses = await Promise.all(actors.map(async (a) => (await verify(a, code)).status));
      expect(statuses.filter((s) => s === 200)).toHaveLength(1);
    });

    it('opens nothing but enrolment to an account that still owes it', async () => {
      const user = await h.createUser({ password: true, mfaDone: false });
      const { from } = await login(user.email);
      expect((await from.call('GET', '/companies')).status).toBe(403);
      expect((await from.call('GET', '/me')).status).toBe(403);
    });
  });

  describe('session end', () => {
    it('a logged out session is dead for every copy of its cookies', async () => {
      const user = await h.createUser();
      const a = await h.session('leaver', user.id);
      const stolen = copy(a);
      expect(await me(stolen)).toBe(200);
      expect((await a.call('POST', '/auth/logout')).status).toBe(200);
      expect(await me(stolen)).toBe(401);
      expect(await refresh(copy(stolen))).toBe(401);
    });

    it('deactivation ends sessions, refresh and API keys at once, and login', async () => {
      const user = await h.createUser({ password: true });
      const a = await h.session('leaver', user.id);
      const key = await h.apiKey('leaver key', user.id, { allowWrite: true });
      expect(await me(a)).toBe(200);
      expect((await key.call('GET', '/auth/me')).status).toBe(200);
      const res = await admin.call('PATCH', `/users/${user.id}`, { body: { isActive: false } });
      expect(res.status).toBe(200);
      const stolen = copy(a);
      expect(await me(a)).toBe(401);
      expect(await refresh(stolen)).toBe(401);
      expect((await key.call('GET', '/auth/me')).status).toBe(401);
      expect((await login(user.email)).res.status).toBe(401);
      // Reactivation must not bring any of them back.
      expect((await admin.call('PATCH', `/users/${user.id}`, { body: { isActive: true } })).status).toBe(200);
      expect((await key.call('GET', '/auth/me')).status).toBe(401);
      expect(await me(stolen)).toBe(401);
    });

    it('reuse of a retired refresh token revokes the whole session', async () => {
      const a = await h.session('refresher', (await h.createUser()).id);
      const thief = copy(a);
      expect(await refresh(a)).toBe(200);
      // Past the grace for two tabs refreshing at once.
      await h.prisma.session.update({ where: { id: a.sessionId }, data: { rotatedAt: new Date(Date.now() - 60_000) } });
      for (const k of [...thief.jar.keys()]) if (k.endsWith('_access')) thief.jar.delete(k);
      expect(await refresh(thief)).toBe(401);
      expect(await me(a)).toBe(401);
    });

    it('a refresh without its CSRF token is refused', async () => {
      const a = await h.session('refresher', (await h.createUser()).id);
      expect((await a.call('POST', '/auth/refresh', { csrf: null })).status).toBe(403);
    });
  });

  describe('CSRF', () => {
    const writes: [string, string, unknown][] = [
      ['POST', '/tags', { name: 'sr-test' }],
      ['PATCH', '/me', { name: 'changed' }],
      ['POST', '/me/sessions/revoke-others', {}],
      ['POST', '/auth/logout', {}],
      ['DELETE', '/me/api-keys/00000000-0000-4000-8000-000000000000', undefined],
      ['PUT', '/me/recent-companies/00000000-0000-4000-8000-000000000000', undefined],
    ];

    it('state-changing routes refuse a missing, wrong or self-made token', async () => {
      const a = await h.session('browser', (await h.createUser()).id);
      const real = a.jar.get('ws_csrf')!;
      const results: string[] = [];
      for (const [method, path, body] of writes) {
        for (const [what, csrf, cookie] of [
          ['missing', null, real],
          ['wrong', 'x'.repeat(real.length), real],
          // Double submit of a value the attacker made up (cookie planted too).
          ['self-made', 'bm9uY2U.c2ln', 'bm9uY2U.c2ln'],
        ] as const) {
          a.jar.set('ws_csrf', cookie);
          const { status } = await a.call(method, path, { body, csrf });
          if (status !== 403) results.push(`${method} ${path} ${what}: ${status}`);
        }
      }
      a.jar.set('ws_csrf', real);
      expect(results).toEqual([]);
      expect(await me(a)).toBe(200);
    });

    it('login refuses a request without a token', async () => {
      const user = await h.createUser({ password: true });
      const a = h.newActor('login');
      const res = await a.call('POST', '/auth/login', { body: { email: user.email, password: PASSWORD } });
      expect(res.status).toBe(403);
      expect(a.jar.size).toBe(0);
    });
  });

  describe('cookies', () => {
    it('refuses a tampered, unsigned or self-signed session cookie', async () => {
      const user = await h.createUser();
      const other = await h.createUser({ role: 'SUPER_ADMIN' });
      const good = await h.session('browser', user.id);
      const tokens = h.app.get(TokenService, { strict: false });
      const name = [...good.jar.keys()].find((k) => k.endsWith('_access'))!;
      const value = good.jar.get(name)!;
      const jwt = await tokens.issueAccessToken({ sub: user.id, sid: good.sessionId, role: 'OPERATOR' });
      const [, payload] = jwt.split('.') as [string, string, string];
      const forged = { ...JSON.parse(Buffer.from(payload, 'base64url').toString()), sub: other.id, role: 'SUPER_ADMIN' };
      const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
      const cases: Record<string, string> = {
        'last character changed': value.slice(0, -1) + (value.endsWith('A') ? 'B' : 'A'),
        'raw JWT, not signed as a cookie': jwt,
        'signed with another key': signCookie(jwt, 'another-key'),
        'JWT with another subject': signCookie(jwt.replace(payload, enc(forged)), cookieKey),
        'JWT with alg none': signCookie(`${enc({ alg: 'none' })}.${enc(forged)}.`, cookieKey),
        'JWT with no signature': signCookie(jwt.split('.').slice(0, 2).join('.') + '.', cookieKey),
        empty: 's%3A',
      };
      const accepted: string[] = [];
      for (const [what, cookie] of Object.entries(cases)) {
        const a = h.newActor(what);
        a.jar.set(name, cookie);
        const status = await me(a);
        if (status !== 401) accepted.push(`${what}: ${status}`);
      }
      expect(accepted).toEqual([]);
    });

    it('a session id that belongs to another user does not carry that user', async () => {
      const user = await h.createUser();
      const other = await h.createUser({ role: 'SUPER_ADMIN' });
      const good = await h.session('browser', user.id);
      const revoked = await h.session('other', other.id);
      await h.prisma.session.update({ where: { id: revoked.sessionId }, data: { revokedAt: new Date() } });
      expect(await me(good)).toBe(200);
      expect(await me(revoked)).toBe(401);
    });

    it('session cookies are HttpOnly and SameSite', async () => {
      const user = await h.createUser({ password: true, mfaDone: false });
      const { res } = await login(user.email);
      const set = res.headers.getSetCookie().filter((c) => /session/i.test(c.split('=')[0]!));
      expect(set).toHaveLength(2);
      for (const c of set) expect(c).toMatch(/HttpOnly.*SameSite=Lax/i);
    });
  });

  describe('single sign-on callback', () => {
    const signedIn = (a: Actor) => [...a.jar.keys()].some((k) => /session/i.test(k));

    it('refuses a missing flow, a missing or wrong state, and an edited flow cookie', async () => {
      const start = async () => {
        const a = h.newActor('sso');
        const res = await a.call('GET', '/auth/sso/login');
        expect(res.status).toBe(302);
        const state = new URL(res.headers.get('location')!).searchParams.get('state')!;
        return { a, state };
      };
      const before = h.outbound.length;
      const bad: string[] = [];
      const check = async (what: string, a: Actor, query: string) => {
        const res = await a.call('GET', `/auth/sso/callback?${query}`);
        const to = res.headers.get('location') ?? '';
        if (res.status !== 302 || !to.startsWith(`${APP}/login?sso_error=`) || signedIn(a)) {
          bad.push(`${what}: ${res.status} ${to}`);
        }
      };
      await check('no flow cookie', h.newActor('sso'), 'code=x&state=y');
      await check('no state', (await start()).a, 'code=x');
      await check('wrong state', (await start()).a, 'code=x&state=wrong');
      await check('repeated state', (await start()).a, 'code=x&state=a&state=b');
      const one = await start();
      const two = await start();
      await check('state of another browser', one.a, `code=x&state=${two.state}`);
      const edited = await start();
      const cookie = [...edited.a.jar.keys()].find((k) => k.includes('sso_flow'))!;
      edited.a.jar.set(cookie, edited.a.jar.get(cookie)!.replace('login', 'stepup'));
      await check('edited flow cookie', edited.a, `code=x&state=${edited.state}`);
      expect(bad).toEqual([]);
      // The code was never sent to the provider for any of them.
      expect(h.outbound.slice(before).filter((u) => u.includes('/token'))).toEqual([]);
    });
  });

  describe('invites', () => {
    const invite = async (): Promise<{ id: string; token: string }> => {
      const res = await admin.call('POST', '/users', {
        body: { email: `i-${randomBytes(6).toString('hex')}@${h.run}.sr.example`, name: 'sr', role: 'CONTRACTOR' },
      });
      expect(res.status).toBe(201);
      return { id: res.json.user.id, token: String(res.json.setupUrl).split('/').pop()! };
    };
    const accept = async (token: string) =>
      (await h.newActor('invitee').call('POST', '/auth/accept-invite', { body: { token, password: PASSWORD } })).status;
    const valid = async (token: string) => (await h.newActor('invitee').call('GET', `/auth/invite/${token}`)).json?.valid;

    it('work once', async () => {
      const { token } = await invite();
      expect(await valid(token)).toBe(true);
      expect(await accept(token)).toBe(200);
      expect(await accept(token)).toBe(400);
      expect(await valid(token)).toBe(false);
    });

    it('work once even for simultaneous redemptions', async () => {
      const { token } = await invite();
      const statuses = await Promise.all([1, 2, 3].map(() => accept(token)));
      expect(statuses.filter((s) => s === 200)).toHaveLength(1);
    });

    it('die when a new one is issued, when they expire, and when made up', async () => {
      const { id, token } = await invite();
      const again = await admin.call('POST', `/users/${id}/invite`);
      expect(again.status).toBe(200);
      expect(await accept(token)).toBe(400);
      const next = String(again.json.setupUrl).split('/').pop()!;
      await h.prisma.userSetupToken.updateMany({ where: { userId: id }, data: { expiresAt: new Date(Date.now() - 1000) } });
      expect(await accept(next)).toBe(400);
      expect(await accept(randomBytes(32).toString('base64url'))).toBe(400);
    });
  });
});
