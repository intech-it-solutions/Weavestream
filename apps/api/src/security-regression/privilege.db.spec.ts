import { randomUUID } from 'node:crypto';
import { bootHarness, describeIfDb, leaks, PASSWORD, type Actor, type Harness, type World } from './harness.js';
import { allRoutes } from './routes.js';

/** A caller must not turn the authority it has into more. */
describeIfDb('privilege escalation (DB integration, full app)', () => {
  let h: Harness;
  let a: World;
  let b: World;

  beforeAll(async () => {
    h = await bootHarness();
    a = await h.seed('A', true);
    b = await h.seed('B', true);
  }, 120_000);

  afterAll(async () => {
    await h?.close();
  }, 60_000);

  type Try = [method: string, path: string, body?: unknown];
  /** The attempts that were not refused with `expected`. */
  async function refused(who: Actor, tries: Try[], expected: number[] = [403]): Promise<string[]> {
    const out: string[] = [];
    for (const [method, path, body] of tries) {
      const r = await who.call(method, path, { body: body ?? (method === 'GET' ? undefined : {}) });
      if (!expected.includes(r.status)) out.push(`${method} ${path} ${JSON.stringify(body ?? {})}: ${r.status}`);
    }
    return out;
  }
  const authority = async (id: string) => {
    const u = await h.prisma.user.findUniqueOrThrow({ where: { id }, include: { memberships: true, setupTokens: true } });
    return {
      role: u.role, globalAccess: u.globalAccess, caps: u.platformCapabilities, active: u.isActive, name: u.name,
      mfa: u.mfaEnforcementCompletedAt, memberships: u.memberships, setupTokens: u.setupTokens.length,
    };
  };
  const mail = () => `n-${randomUUID()}@${h.run}.sr.example`;

  describe('user manager', () => {
    let id: string;
    let manager: Actor;
    beforeAll(async () => {
      id = (await h.createUser({ capabilities: ['USER_MANAGE'] })).id;
      manager = await h.session('user manager', id, { stepUp: true });
    });

    it('cannot raise its own role, access, capabilities or memberships', async () => {
      const before = await authority(id);
      const tries: Try[] = [
        ['PATCH', `/users/${id}`, { role: 'SUPER_ADMIN' }],
        ['PATCH', `/users/${id}`, { globalAccess: 'FULL' }],
        ['PATCH', `/users/${id}`, { globalAccess: 'READONLY' }],
        ['PATCH', `/users/${id}`, { platformCapabilities: ['USER_MANAGE', 'AUDIT_READ'] }],
        ['PATCH', `/users/${id}`, { platformCapabilities: ['USER_MANAGE', 'MEMBERSHIP_MANAGE'] }],
        ['PATCH', `/users/${id}`, { role: 'OPERATOR', globalAccess: 'FULL', platformCapabilities: ['BACKUP_MANAGE'] }],
        ['POST', `/companies/${b.company}/memberships`, { userId: id, role: 'FULL' }],
        ['POST', `/companies/${b.company}/memberships/bulk`, { memberships: [{ userId: id, role: 'FULL' }] }],
      ];
      expect(await refused(manager, tries)).toEqual([]);
      expect(await authority(id)).toEqual(before);
    });

    it('cannot create an account that holds more than it does', async () => {
      const make = (o: object): Try => ['POST', '/users', { email: mail(), name: 'x', ...o }];
      const before = await h.prisma.user.count();
      expect(
        await refused(manager, [
          make({ role: 'SUPER_ADMIN' }),
          make({ role: 'OPERATOR', globalAccess: 'FULL' }),
          make({ role: 'OPERATOR', globalAccess: 'READONLY' }),
          make({ role: 'OPERATOR', globalAccess: 'NONE', platformCapabilities: ['SETTINGS_MANAGE'] }),
          make({ role: 'CONTRACTOR', membership: { companyId: b.company, role: 'FULL' } }),
          make({ role: 'CLIENT_USER', membership: { companyId: b.company, role: 'READONLY' } }),
          make({ role: 'OPERATOR', globalAccess: 'NONE', membership: { companyId: b.company, role: 'READONLY' } }),
        ]),
      ).toEqual([]);
      expect(await h.prisma.user.count()).toBe(before);
    });

    it.each([
      ['a super admin', { role: 'SUPER_ADMIN' as const }],
      ['an operator with global access', { globalAccess: 'FULL' as const }],
      ['an operator with another capability', { capabilities: ['BACKUP_MANAGE' as const] }],
    ])('cannot edit, take over or sign out %s', async (_what, o) => {
      const target = (await h.createUser(o)).id;
      const session = await h.session('target', target);
      await h.apiKey('target key', target);
      const key = await h.prisma.apiKey.findFirstOrThrow({ where: { userId: target } });
      const before = await authority(target);
      expect(
        await refused(manager, [
          ['PATCH', `/users/${target}`, { name: 'renamed' }],
          ['PATCH', `/users/${target}`, { isActive: false }],
          ['PATCH', `/users/${target}`, { role: 'CONTRACTOR' }],
          ['DELETE', `/users/${target}`],
          ['POST', `/users/${target}/invite`],
          ['POST', `/users/${target}/reset-mfa`],
          ['DELETE', `/security/sessions/${session.sessionId}`],
          ['DELETE', `/security/api-keys/${key.id}`],
        ]),
      ).toEqual([]);
      expect(await authority(target)).toEqual(before);
      expect((await session.call('GET', '/auth/me')).status).toBe(200);
      expect((await h.prisma.apiKey.findUniqueOrThrow({ where: { id: key.id } })).revokedAt).toBeNull();
    });

    // A membership is access too: taking over its holder gives the manager
    // the company, which it could neither read nor grant.
    it('cannot take over an account to reach a company it has no access to', async () => {
      const member = await h.createUser({ password: true });
      await h.grant(member.id, b.company);
      expect((await manager.call('GET', `/companies/${b.company}`)).status).toBe(403);
      const invite = await manager.call('POST', `/users/${member.id}/invite`);
      let seen = '';
      if (invite.status === 200) {
        const token = String(invite.json.setupUrl).split('/').pop()!;
        const taken = h.newActor('taken over');
        await taken.call('POST', '/auth/accept-invite', { body: { token, password: PASSWORD } });
        // Enrolment of the attacker's own authenticator completes the take-over.
        taken.userId = member.id;
        await h.prisma.user.update({ where: { id: member.id }, data: { mfaEnforcementCompletedAt: new Date() } });
        seen = (await taken.call('POST', `/companies/${b.company}/passwords/${b.password}/reveal`, { body: {} })).text;
      }
      expect({ invite: invite.status, secretSeen: leaks(seen, [b.secret]) }).toEqual({ invite: 403, secretSeen: [] });
    });

    it('cannot reset the second factor of a member of a company it has no access to', async () => {
      const member = await h.createUser();
      await h.grant(member.id, b.company);
      expect(await refused(manager, [['POST', `/users/${member.id}/reset-mfa`]])).toEqual([]);
    });
  });

  describe('user manager and what an account reaches', () => {
    type Caps = NonNullable<Parameters<Harness['createUser']>[0]>['capabilities'];
    const managerWith = async (capabilities: Caps = ['USER_MANAGE'], companies: string[] = []) => {
      const { id } = await h.createUser({ capabilities });
      for (const c of companies) await h.grant(id, c);
      return h.session('user manager', id, { stepUp: true });
    };
    const memberOf = async (company: string, role: 'CONTRACTOR' | 'CLIENT_USER' = 'CONTRACTOR') => {
      const { id } = await h.createUser({ role });
      await h.grant(id, company, 'READONLY');
      return id;
    };
    const takeovers = (id: string): Try[] => [
      ['POST', `/users/${id}/invite`],
      ['POST', `/users/${id}/reset-mfa`],
    ];
    const link = async (who: Actor, id: string): Promise<string> => {
      const res = await who.call('POST', `/users/${id}/invite`, { body: {} });
      expect(res.status).toBe(200);
      return String(res.json.setupUrl).split('/').pop()!;
    };
    const redeem = (token: string) =>
      h.newActor('invitee').call('POST', '/auth/accept-invite', { body: { token, password: PASSWORD } });
    /** What a redemption would change. */
    const state = async (id: string) => {
      const u = await h.prisma.user.findUniqueOrThrow({ where: { id }, include: { setupTokens: true, sessions: true } });
      return { hash: u.passwordHash, mfa: u.mfaEnforcementCompletedAt, tokens: u.setupTokens, sessions: u.sessions };
    };
    const expectDead = async (token: string, id: string) => {
      const before = await state(id);
      const res = await redeem(token);
      const unknown = await redeem(randomUUID().repeat(2));
      expect([res.status, res.json?.detail ?? res.json?.message]).toEqual([400, unknown.json?.detail ?? unknown.json?.message]);
      expect(await state(id)).toEqual(before);
    };

    it('a membership manager may reset a member of a company it cannot open', async () => {
      const manager = await managerWith(['USER_MANAGE', 'MEMBERSHIP_MANAGE']);
      expect(await refused(manager, takeovers(await memberOf(b.company)), [200])).toEqual([]);
    });

    it('a manager with the same access may', async () => {
      const manager = await managerWith(['USER_MANAGE'], [b.company]);
      expect(await refused(manager, takeovers(await memberOf(b.company)), [200])).toEqual([]);
      expect((await redeem(await link(manager, await memberOf(b.company)))).status).toBe(200);
    });

    it('a manager limited to read-only in one company is refused there and allowed elsewhere', async () => {
      const { id } = await h.createUser({ capabilities: ['USER_MANAGE'], globalAccess: 'FULL' });
      await h.grant(id, b.company, 'READONLY');
      const manager = await h.session('limited manager', id, { stepUp: true });
      const full = async (company: string) => {
        const u = await h.createUser({ role: 'CONTRACTOR' });
        await h.grant(u.id, company);
        return u.id;
      };
      expect(await refused(manager, takeovers(await full(b.company)))).toEqual([]);
      expect(await refused(manager, takeovers(await full(a.company)), [200])).toEqual([]);
      // A peer with FULL global access opens B at FULL; the manager, held to READONLY there, does not.
      const peer = (await h.createUser({ globalAccess: 'FULL' })).id;
      expect(await refused(manager, takeovers(peer))).toEqual([]);
    });

    it('a client user of a company the manager cannot open is refused', async () => {
      expect(await refused(await managerWith(), takeovers(await memberOf(b.company, 'CLIENT_USER')))).toEqual([]);
    });

    it('an account named on an entry list is refused, with every company covered or MEMBERSHIP_MANAGE', async () => {
      const target = await memberOf(b.company);
      const covering = await managerWith(['USER_MANAGE'], [b.company]);
      const both = await managerWith(['USER_MANAGE', 'MEMBERSHIP_MANAGE'], [b.company]);
      await h.prisma.password.update({ where: { id: b.hiddenPassword }, data: { restrictedToUserIds: [target] } });
      try {
        expect(await refused(covering, takeovers(target))).toEqual([]);
        expect(await refused(both, takeovers(target))).toEqual([]);
        // On the list themselves, or the entry archived: nothing is gained.
        await h.prisma.password.update({
          where: { id: b.hiddenPassword },
          data: { restrictedToUserIds: [target, covering.userId] },
        });
        expect(await refused(covering, takeovers(target), [200])).toEqual([]);
        expect(await refused(both, takeovers(target))).toEqual([]);
        await h.prisma.password.update({ where: { id: b.hiddenPassword }, data: { archivedAt: new Date() } });
        expect(await refused(both, takeovers(target), [200])).toEqual([]);
      } finally {
        await h.prisma.password.update({
          where: { id: b.hiddenPassword },
          data: { restrictedToUserIds: [], archivedAt: null },
        });
      }
    });

    it('an entry shown to clients that the manager may not open protects them, a list naming them does not', async () => {
      const client = await memberOf(b.company, 'CLIENT_USER');
      const manager = await managerWith(['USER_MANAGE'], [b.company]);
      const list = (id: string, userIds: string[]) =>
        h.prisma.password.update({ where: { id }, data: { restrictedToUserIds: userIds } });
      try {
        await list(b.hiddenPassword, [client]);
        expect(await refused(manager, takeovers(client), [200])).toEqual([]);
        await list(b.password, [randomUUID()]);
        expect(await refused(manager, takeovers(client))).toEqual([]);
        await list(b.password, [manager.userId]);
        expect(await refused(manager, takeovers(client), [200])).toEqual([]);
      } finally {
        await list(b.hiddenPassword, []);
        await list(b.password, []);
      }
    });

    it('a client user is not made staff by a manager who does not cover its company', async () => {
      const client = await memberOf(b.company, 'CLIENT_USER');
      const before = await authority(client);
      expect(await refused(await managerWith(), [['PATCH', `/users/${client}`, { role: 'CONTRACTOR' }]])).toEqual([]);
      // Refused after the role write: the transaction must have rolled it back.
      expect((await h.prisma.user.findUniqueOrThrow({ where: { id: client } })).role).toBe('CLIENT_USER');
      expect(await authority(client)).toEqual(before);
    });

    it('a link is dead once the account reaches further than its issuer', async () => {
      const manager = await managerWith();
      const { id } = await h.createUser({ role: 'CONTRACTOR' });
      const token = await link(manager, id);
      await h.grant(id, b.company, 'READONLY');
      await expectDead(token, id);
      // The token was not used up: it works again when its issuer covers the account.
      await h.grant(manager.userId, b.company, 'READONLY');
      expect((await redeem(token)).status).toBe(200);
    });

    it('a link is dead once its issuer is deactivated or may no longer manage users', async () => {
      for (const data of [{ isActive: false }, { platformCapabilities: [] }]) {
        const manager = await managerWith();
        const { id } = await h.createUser({ role: 'CONTRACTOR' });
        const token = await link(manager, id);
        await h.prisma.user.update({ where: { id: manager.userId }, data });
        await expectDead(token, id);
      }
    });

    it('names only companies it can open on a user, and counts the rest', async () => {
      const { id } = await h.createUser({ role: 'CONTRACTOR' });
      await h.grant(id, a.company);
      await h.grant(id, b.company);
      const read = async (who: Actor, userId = id) => {
        const res = await who.call('GET', `/users/${userId}`);
        expect(res.status).toBe(200);
        return {
          companies: res.json.memberships.map((m: { company: { id: string } }) => m.company.id).sort(),
          hidden: res.json.hiddenMembershipCount,
          names: leaks(res.text, [a.mark, b.mark]),
        };
      };
      const all = { companies: [a.company, b.company].sort(), hidden: 0, names: [a.mark, b.mark] };
      expect(await read(await managerWith(['USER_MANAGE'], [a.company]))).toEqual({
        companies: [a.company],
        hidden: 1,
        names: [a.mark],
      });
      expect(await read(await managerWith())).toEqual({ companies: [], hidden: 2, names: [] });
      expect(await read(await managerWith(['USER_MANAGE', 'MEMBERSHIP_MANAGE']))).toEqual(all);
      const reader = await h.createUser({ capabilities: ['USER_MANAGE'], globalAccess: 'READONLY' });
      expect(await read(await h.session('reader', reader.id))).toEqual(all);
      const self = await managerWith(['USER_MANAGE'], [a.company, b.company]);
      expect(await read(self, self.userId)).toEqual(all);
    });
  });

  describe('membership manager and roles without capabilities', () => {
    it('an ordinary operator, contractor and client user reach no administration', async () => {
      const wrong: string[] = [];
      for (const role of ['OPERATOR', 'CONTRACTOR', 'CLIENT_USER'] as const) {
        const u = await h.createUser({ role });
        await h.grant(u.id, a.company, role === 'CLIENT_USER' ? 'READONLY' : 'FULL');
        const who = await h.session(role, u.id, { stepUp: true });
        const before = await authority(u.id);
        wrong.push(
          ...(await refused(who, [
            ['PATCH', `/users/${u.id}`, { role: 'SUPER_ADMIN' }],
            ['POST', '/users', { email: mail(), name: 'x', role: 'SUPER_ADMIN' }],
            ['GET', '/users'],
            ['POST', `/companies/${b.company}/memberships`, { userId: u.id, role: 'FULL' }],
            ['POST', `/companies/${a.company}/memberships`, { userId: u.id, role: 'FULL' }],
            ['GET', '/memberships'],
            ['PATCH', '/settings', { workspaceName: 'x' }],
            ['GET', '/audit'],
            ['GET', '/security/sessions'],
          ])),
        );
        expect(await authority(u.id)).toEqual(before);
      }
      expect(wrong).toEqual([]);
    });

    it('a member cannot change its own membership', async () => {
      const u = await h.createUser();
      const membership = await h.grant(u.id, a.company, 'READONLY');
      const who = await h.session('member', u.id, { stepUp: true });
      expect(
        await refused(who, [
          ['PATCH', `/memberships/${membership}`, { role: 'FULL' }],
          ['PATCH', `/memberships/${membership}`, { passwordAccess: 'allow' }],
        ]),
      ).toEqual([]);
    });
  });

  describe('API keys', () => {
    it('cannot mint keys, manage the account or step up, however strong their owner', async () => {
      const owner = (await h.createUser({ role: 'SUPER_ADMIN', password: true })).id;
      const key = await h.apiKey('admin key', owner, { allowWrite: true, allowPasswordReveal: true });
      const mint = { name: 'x', allowWrite: true, allowPasswordReveal: true, expiresInDays: null };
      const tries: Try[] = [
        ['GET', '/me/api-keys'],
        ['POST', '/me/api-keys', mint],
        ['POST', '/me/change-password', { currentPassword: PASSWORD, newPassword: 'Other-Passw0rd!x' }],
        ['POST', '/me/sessions/revoke-others'],
        ['GET', '/me/sessions'],
        ['POST', '/me/mfa/backup-codes/regenerate'],
        ['GET', '/auth/step-up'],
        ['POST', '/auth/step-up/verify', { code: PASSWORD }],
        ['POST', '/auth/mfa/enroll'],
        ['POST', '/auth/logout'],
        ['GET', '/me/mcp-connections'],
        ['POST', '/users', { email: mail(), name: 'x', role: 'SUPER_ADMIN' }],
        ['PATCH', `/users/${owner}`, { name: 'x' }],
        ['GET', '/security/api-keys'],
        ['PUT', '/settings/api-keys', { enabled: true }],
      ];
      expect(await refused(key, tries)).toEqual([]);
      // The same account route written another way.
      const around = ['/ME/API-KEYS', '/me//api-keys', '//me/api-keys', '/me/api-keys/', '/me/./api-keys', '/me/%61pi-keys', '/me/api-keys;x'];
      expect(await refused(key, around.map((p): Try => ['POST', p, mint]), [400, 403, 404])).toEqual([]);
      expect(await h.prisma.apiKey.count({ where: { userId: owner } })).toBe(1);
      expect((await key.call('GET', '/auth/me')).status).toBe(200);
    });

    it('a read-only key cannot write or reveal', async () => {
      const owner = (await h.createUser()).id;
      await h.grant(owner, a.company);
      const key = await h.apiKey('read-only', owner);
      const co = `/companies/${a.company}`;
      expect((await key.call('GET', `${co}/assets/${a.asset}`)).status).toBe(200);
      expect(
        await refused(key, [
          ['POST', `${co}/folders`, { name: 'x' }],
          ['PATCH', `${co}/assets/${a.asset}`, { name: 'x' }],
          ['DELETE', `${co}/assets/${a.asset}`],
          ['PUT', `/me/stars/assets/${a.asset}`],
          ['POST', '/tags', { name: 'sr-test' }],
          ['POST', `${co}/passwords/${a.password}/reveal`],
          ['POST', `${co}/passwords/${a.password}/totp`],
          ['POST', `${co}/passwords/${a.password}/versions/1/reveal`],
        ]),
      ).toEqual([]);
      for (const header of ['x-http-method-override', 'x-method-override', 'x-http-method']) {
        await key.call('GET', `${co}/assets/${a.asset}?_method=DELETE`, { headers: { [header]: 'DELETE' } });
      }
      expect((await h.prisma.asset.findUniqueOrThrow({ where: { id: a.asset } })).archivedAt).toBeNull();
      // Control: reveal is the key's own opt-in, and stays inside its owner's companies.
      const reveal = await h.apiKey('reveal key', owner, { allowPasswordReveal: true });
      expect((await reveal.call('POST', `${co}/passwords/${a.password}/reveal`, { body: {} })).status).toBe(200);
      const other = await reveal.call('POST', `/companies/${b.company}/passwords/${b.password}/reveal`, { body: {} });
      expect([other.status, leaks(other.text, [b.secret])]).toEqual([403, []]);
      expect(await refused(reveal, [['POST', `${co}/folders`, { name: 'x' }]])).toEqual([]);
    });

    it('a revoked, expired or altered key is refused', async () => {
      const owner = (await h.createUser()).id;
      const key = await h.apiKey('key', owner);
      const status = async () => (await key.call('GET', '/auth/me')).status;
      expect(await status()).toBe(200);
      const good = key.bearer!;
      key.bearer = good.slice(0, -2) + (good.endsWith('AA') ? 'BB' : 'AA');
      expect(await status()).toBe(401);
      key.bearer = good;
      const keyId = good.split('_')[1]!;
      await h.prisma.apiKey.update({ where: { keyId }, data: { expiresAt: new Date(Date.now() - 1000) } });
      expect(await status()).toBe(401);
      await h.prisma.apiKey.update({ where: { keyId }, data: { expiresAt: null, revokedAt: new Date() } });
      expect(await status()).toBe(401);
    });
  });

  describe('step-up', () => {
    /** What makes a conditional route ask. */
    const BODIES: Record<string, unknown> = {
      'POST users': { email: 'x@sr.example', name: 'x', role: 'OPERATOR', globalAccess: 'FULL' },
      'PATCH users/:id': { role: 'CONTRACTOR' },
      'POST export/company/:companyId': { includePasswords: true },
    };

    it('every step-up route refuses a super admin session without it', async () => {
      const guarded = (await allRoutes()).filter((r) => r.stepUp);
      expect(guarded.length).toBeGreaterThan(30);
      const who = await h.session('super admin', (await h.createUser({ role: 'SUPER_ADMIN' })).id);
      const untested = guarded.filter((r) => r.stepUp!.when && !BODIES[`${r.method} ${r.path}`]);
      expect(untested.map((r) => `${r.method} ${r.path}`)).toEqual([]);
      const open: string[] = [];
      for (const r of guarded) {
        const path = `/${r.path.replace(/:\w*[cC]ompanyId/g, b.company).replace(/:resourceKey/g, 'items').replace(/:\w+/g, () => randomUUID())}`;
        const res = await who.call(r.method, path, { body: BODIES[`${r.method} ${r.path}`] ?? {} });
        if (res.status !== 403 || res.json?.code !== 'step_up_required') open.push(`${r.method} ${r.path}: ${res.status} ${res.json?.code ?? ''}`);
      }
      expect(open).toEqual([]);
    });

    it('is bound to one session, and needs the right credential', async () => {
      const u = await h.createUser({ password: true });
      const one = await h.session('one', u.id);
      const two = await h.session('two', u.id);
      const mint = (s: Actor) => s.call('POST', '/me/api-keys', { body: { name: 'x' } });
      expect((await mint(one)).status).toBe(403);
      expect((await one.call('POST', '/auth/step-up/verify', { body: { code: 'Wrong-Passw0rd!x' } })).status).toBe(401);
      expect((await mint(one)).status).toBe(403);
      expect((await one.call('POST', '/auth/step-up/verify', { body: { code: PASSWORD } })).status).toBe(200);
      expect((await mint(one)).status).toBe(201);
      expect((await mint(two)).status).toBe(403);
    });

    it('a membership password override needs it too', async () => {
      const manager = await h.session('membership manager', (await h.createUser({ capabilities: ['MEMBERSHIP_MANAGE'] })).id);
      const u = await h.createUser();
      const id = await h.grant(u.id, a.company, 'READONLY');
      const other = await h.createUser();
      expect(
        await refused(manager, [
          ['PATCH', `/memberships/${id}`, { passwordAccess: 'allow' }],
          ['POST', `/companies/${a.company}/memberships`, { userId: other.id, role: 'READONLY', passwordAccess: 'allow' }],
        ]),
      ).toEqual([]);
    });
  });
});
