import { ForbiddenException } from '@nestjs/common';
import { assertActorCoversAccountReach, assertSetupLinkIssuerStillCovers } from './account-reach.js';

const ACTOR = 'actor-1';
const TARGET = 'target-1';
const X = '00000000-0000-4000-8000-0000000000c1';
const Y = '00000000-0000-4000-8000-0000000000c2';

interface Person {
  role?: string;
  globalAccess?: string | null;
  platformCapabilities?: string[];
  isActive?: boolean;
  memberships?: Array<Record<string, unknown>>;
}

const held = (companyId: string, over: Record<string, unknown> = {}) => ({
  companyId,
  role: 'FULL',
  expiresAt: null,
  revokedAt: null,
  passwordAccess: 'inherit',
  ...over,
});

function setup(
  actor: Person | null,
  target: Person | null,
  o: { policy?: { passwordAccessMode: string; passwordAccessUserIds: string[] } | null; found?: boolean } = {},
) {
  const rowOf = (id: string, p: Person | null) =>
    p && { id, role: 'OPERATOR', globalAccess: null, platformCapabilities: [], isActive: true, ...p };
  const people: Record<string, Person | null> = { [ACTOR]: actor, [TARGET]: target };
  const tx = {
    user: {
      findUnique: jest.fn(async ({ where }: { where: { id: string } }) => rowOf(where.id, people[where.id] ?? null)),
    },
    membership: {
      findMany: jest.fn(async ({ where }: { where: { userId: string } }) => people[where.userId]?.memberships ?? []),
    },
    systemSetting: {
      findUnique: jest.fn().mockResolvedValue(
        o.policy === undefined ? { passwordAccessMode: 'all_users', passwordAccessUserIds: [] } : o.policy,
      ),
    },
    $queryRaw: jest.fn().mockResolvedValue(o.found ? [{ found: 1 }] : []),
  };
  return {
    tx,
    run: (role = 'OPERATOR', actorId = ACTOR) =>
      assertActorCoversAccountReach(tx as never, { id: actorId, role: role as never }, TARGET),
    sql: () => {
      const q = tx.$queryRaw.mock.calls[0]![0] as { strings: string[]; values: unknown[] };
      return { text: q.strings.join('?').replace(/\s+/g, ' '), values: q.values };
    },
  };
}

const only = (...ids: string[]) => ({ passwordAccessMode: 'selected_users', passwordAccessUserIds: ids });
const MM = ['USER_MANAGE', 'MEMBERSHIP_MANAGE'];
const MANAGER: Person = { globalAccess: 'NONE', platformCapabilities: ['USER_MANAGE'] };
const allowed = async (s: ReturnType<typeof setup>) => expect(await s.run()).toBeUndefined();
const refused = async (s: ReturnType<typeof setup>) => {
  const err = await s.run().catch((e: unknown) => e);
  expect(err).toBeInstanceOf(ForbiddenException);
  expect((err as Error).message).toBe('Cannot act on an account that holds access you do not hold');
};

describe('assertActorCoversAccountReach', () => {
  describe('who is judged', () => {
    it('skips a SUPER_ADMIN and the account itself, without a read', async () => {
      const s = setup(null, null);
      await expect(s.run('SUPER_ADMIN')).resolves.toBeUndefined();
      await expect(s.run('OPERATOR', TARGET)).resolves.toBeUndefined();
      expect(s.tx.user.findUnique).not.toHaveBeenCalled();
    });

    it.each<[string, Person | null]>([
      ['gone', null],
      ['deactivated', { ...MANAGER, isActive: false }],
      ['a client user by now', { ...MANAGER, role: 'CLIENT_USER' }],
      ['of an unknown role', { ...MANAGER, role: 'SOMETHING_NEW' }],
    ])('refuses an actor who is %s', async (_what, actor) => refused(setup(actor, {})));

    it.each<[string, Person | null]>([
      ['missing', null],
      ['a super admin', { role: 'SUPER_ADMIN' }],
    ])('refuses a target that is %s', async (_what, target) => refused(setup(MANAGER, target)));

    it('reads the actor from the transaction, not from the request', async () => {
      const s = setup({ ...MANAGER, globalAccess: 'NONE' }, { memberships: [held(X)] });
      const stale = { id: ACTOR, role: 'OPERATOR', globalAccess: 'FULL', platformCapabilities: MM };
      await expect(assertActorCoversAccountReach(s.tx as never, stale as never, TARGET)).rejects.toThrow(
        ForbiddenException,
      );
    });

    it('allows an account that reaches nothing', async () => allowed(setup(MANAGER, {})));
  });

  describe('A. company reach', () => {
    it.each<[string, Person, Person]>([
      ['no access', MANAGER, { memberships: [held(X)] }],
      ['access to another company only', { ...MANAGER, memberships: [held(Y)] }, { memberships: [held(X)] }],
      ['a lower level', { ...MANAGER, memberships: [held(X, { role: 'READONLY' })] }, { memberships: [held(X)] }],
      ['lower global access', { ...MANAGER, globalAccess: 'READONLY' }, { memberships: [held(X)] }],
      ['global access limited there by a membership', { ...MANAGER, globalAccess: 'FULL', memberships: [held(X, { role: 'READONLY' })] }, { memberships: [held(X)] }],
      ['equal global access, limited in a company the target is not a member of', { ...MANAGER, globalAccess: 'FULL', memberships: [held(X, { role: 'READONLY' })] }, { globalAccess: 'FULL' }],
      ['one company of two', { ...MANAGER, memberships: [held(X)] }, { memberships: [held(X), held(Y)] }],
      ['an expired membership', { ...MANAGER, memberships: [held(X, { expiresAt: new Date(0) })] }, { memberships: [held(X)] }],
      ['a global access left on another role', { ...MANAGER, role: 'CONTRACTOR', globalAccess: 'FULL' }, { memberships: [held(X)] }],
    ])('refuses an actor with %s', async (_what, actor, target) => refused(setup(actor, target)));

    it.each<[string, Person, Person]>([
      ['an equal membership', { ...MANAGER, memberships: [held(X)] }, { memberships: [held(X)] }],
      ['a higher membership', { ...MANAGER, memberships: [held(X)] }, { memberships: [held(X, { role: 'READONLY' })] }],
      ['global access', { ...MANAGER, globalAccess: 'FULL' }, { memberships: [held(X)] }],
      ['global access limited by a membership, to the limited level', { ...MANAGER, globalAccess: 'FULL', memberships: [held(X, { role: 'READONLY' })] }, { memberships: [held(X, { role: 'READONLY' })] }],
      ['global access limited by a membership elsewhere', { ...MANAGER, globalAccess: 'FULL', memberships: [held(X, { role: 'READONLY' })] }, { memberships: [held(Y)] }],
      ['global access whose limiting membership expired', { ...MANAGER, globalAccess: 'FULL', memberships: [held(X, { role: 'READONLY', expiresAt: new Date(0) })] }, { memberships: [held(X)] }],
      ['equal global access and the same limit', { ...MANAGER, globalAccess: 'FULL', memberships: [held(X, { role: 'READONLY' })] }, { globalAccess: 'FULL', memberships: [held(X, { role: 'READONLY' })] }],
      ['equal global access, limited to what the target also has', { ...MANAGER, globalAccess: 'FULL', memberships: [held(X, { role: 'READONLY' })] }, { globalAccess: 'READONLY' }],
      ['a lower row on a client user, who is read-only whatever it says', { ...MANAGER, memberships: [held(X, { role: 'READONLY' })] }, { role: 'CLIENT_USER', memberships: [held(X)] }],
      ['a membership above global access', { ...MANAGER, globalAccess: 'READONLY', memberships: [held(X)] }, { memberships: [held(X)] }],
      ['MEMBERSHIP_MANAGE', { ...MANAGER, platformCapabilities: MM }, { memberships: [held(X)] }],
    ])('allows an actor with %s', async (_what, actor, target) => allowed(setup(actor, target)));

    it('ignores a target membership that expired or was revoked', async () => {
      const gone = [held(X, { expiresAt: new Date(0) }), held(Y, { revokedAt: new Date(0) })];
      await allowed(setup(MANAGER, { memberships: gone }));
    });

    it('covers a client user the same way', async () => {
      const client = { role: 'CLIENT_USER', memberships: [held(X, { role: 'READONLY' })] };
      await refused(setup(MANAGER, client));
      await allowed(setup({ ...MANAGER, memberships: [held(X, { role: 'READONLY' })] }, client));
    });
  });

  describe('B. entries without their own list', () => {
    const full: Person = { ...MANAGER, globalAccess: 'FULL' };
    const policyOff = only();

    it.each<[string, Person, Person, ReturnType<typeof only> | undefined]>([
      ['the target is on the global list, for a company they share', full, { memberships: [held(X)] }, only(TARGET)],
      ['the target is on the global list, with global access', full, { globalAccess: 'READONLY' }, only(TARGET)],
      ['the target has an allow override', full, { memberships: [held(X, { passwordAccess: 'allow' })] }, policyOff],
      ['the actor has a deny override', { ...full, memberships: [held(X, { passwordAccess: 'deny' })] }, { memberships: [held(X)] }, undefined],
      ['the actor has a deny override and the target global access', { ...full, memberships: [held(X, { passwordAccess: 'deny' })] }, { globalAccess: 'FULL' }, undefined],
      ['the target has a global access left on another role', full, { role: 'CONTRACTOR', globalAccess: 'READONLY' }, only(TARGET)],
    ])('refuses when %s', async (_what, actor, target, policy) => refused(setup(actor, target, { policy })));

    it.each<[string, Person, Person, ReturnType<typeof only> | undefined]>([
      ['both are on the global list', full, { globalAccess: 'FULL' }, only(ACTOR, TARGET)],
      ['neither can open them', full, { memberships: [held(X)] }, policyOff],
      ['the target is denied', full, { memberships: [held(X, { passwordAccess: 'deny' })] }, only(TARGET)],
      ['the actor has the same override', { ...full, memberships: [held(X, { passwordAccess: 'allow' })] }, { memberships: [held(X)] }, only(TARGET)],
      ['both are denied', { ...full, memberships: [held(X, { passwordAccess: 'deny' })] }, { globalAccess: 'FULL', memberships: [held(X, { passwordAccess: 'deny' })] }, undefined],
      ['a listed target reaches no company', MANAGER, {}, only(TARGET)],
    ])('allows when %s', async (_what, actor, target, policy) => allowed(setup(actor, target, { policy })));

    it('MEMBERSHIP_MANAGE skips the company overrides', async () => {
      const manager = { ...MANAGER, platformCapabilities: MM };
      await allowed(setup(manager, { memberships: [held(X, { passwordAccess: 'allow' })] }, { policy: policyOff }));
      await allowed(setup({ ...manager, memberships: [held(X, { passwordAccess: 'deny' })] }, { memberships: [held(X)] }));
    });

    it('MEMBERSHIP_MANAGE does not skip the global list, whatever the target reaches today', async () => {
      const manager = { ...MANAGER, platformCapabilities: MM };
      await refused(setup(manager, { memberships: [held(X)] }, { policy: only(TARGET) }));
      await refused(setup(manager, {}, { policy: only(TARGET) }));
      await allowed(setup(manager, { memberships: [held(X)] }, { policy: only(ACTOR, TARGET) }));
    });

    it('reads the policy from the transaction, and a missing row as the default', async () => {
      const s = setup(full, { globalAccess: 'FULL' }, { policy: null });
      await allowed(s);
      expect(s.tx.systemSetting.findUnique).toHaveBeenCalledTimes(1);
    });
  });

  describe('B. entries shown to client users', () => {
    const client: Person = { role: 'CLIENT_USER', memberships: [held(X, { role: 'READONLY' })] };
    const member: Person = { ...MANAGER, memberships: [held(X)] };

    it('refuses when one is closed to the actor, MEMBERSHIP_MANAGE or not', async () => {
      await refused(setup(member, client, { found: true }));
      await refused(setup({ ...member, platformCapabilities: MM }, client, { found: true }));
    });

    it('asks for unarchived shown entries of the companies reached, closed to the actor by their list', async () => {
      const s = setup(member, client);
      await allowed(s);
      const { text, values } = s.sql();
      expect(text).toContain('p.archived_at IS NULL AND p.visible_to_clients = TRUE');
      expect(text).toContain('NOT (?::uuid = ANY(p.restricted_to_user_ids))');
      expect(text).toContain('OR (FALSE)');
      expect(values).toEqual([X, ACTOR]);
    });

    it('adds the companies whose other entries the actor may not open', async () => {
      const s = setup({ ...member, memberships: [held(X, { passwordAccess: 'deny' })] }, client);
      await allowed(s);
      expect(s.sql().text).toContain('cardinality(p.restricted_to_user_ids) = 0 AND p.company_id IN (?::uuid)');
      expect(s.sql().values).toEqual([X, ACTOR, X]);
    });

    it('a list naming the client user does not count, nor does the global list', async () => {
      const s = setup(member, client, { policy: only(TARGET, ACTOR) });
      await allowed(s);
      expect(s.sql().values).not.toContain(TARGET);
      expect(s.tx.$queryRaw).toHaveBeenCalledTimes(1);
    });

    it('asks nothing for a client user without a company', async () => {
      const s = setup(member, { role: 'CLIENT_USER' }, { found: true });
      await allowed(s);
      expect(s.tx.$queryRaw).not.toHaveBeenCalled();
    });
  });

  describe('C. entries with their own list', () => {
    const contractor: Person = { role: 'CONTRACTOR', memberships: [held(X)] };
    const member: Person = { ...MANAGER, memberships: [held(X)] };

    it('refuses when one lists the target only, MEMBERSHIP_MANAGE or not', async () => {
      await refused(setup(member, contractor, { found: true }));
      await refused(setup({ ...member, platformCapabilities: MM }, contractor, { found: true }));
    });

    it('asks for unarchived entries in the companies the target reaches', async () => {
      const s = setup(member, contractor);
      await allowed(s);
      const { text, values } = s.sql();
      expect(text).toContain('p.archived_at IS NULL AND ?::uuid = ANY(p.restricted_to_user_ids) AND NOT (?::uuid = ANY(p.restricted_to_user_ids)) AND p.company_id IN (?::uuid)');
      expect(values).toEqual([TARGET, ACTOR, X]);
    });

    it.each<[string, Person, Person]>([
      ['a target with global access', { ...MANAGER, globalAccess: 'READONLY' }, { globalAccess: 'READONLY' }],
      ['an actor who could add the target to any company', { ...MANAGER, platformCapabilities: MM }, { role: 'CONTRACTOR' }],
    ])('asks in every company for %s', async (_what, actor, target) => {
      const s = setup(actor, target);
      await allowed(s);
      expect(s.sql().text).not.toContain('company_id');
      expect(s.sql().values).toEqual([TARGET, ACTOR]);
    });

    it('asks nothing when the target reaches no company', async () => {
      const s = setup(MANAGER, { role: 'CONTRACTOR' }, { found: true });
      await allowed(s);
      expect(s.tx.$queryRaw).not.toHaveBeenCalled();
    });
  });
});

describe('assertSetupLinkIssuerStillCovers', () => {
  const run = (issuer: Person | null, target: Person | null, issuerId: string | null = ACTOR) =>
    assertSetupLinkIssuerStillCovers(setup(issuer, target).tx as never, issuerId, TARGET);

  it.each<[string, Person]>([
    ['a user manager', MANAGER],
    ['a super admin', { role: 'SUPER_ADMIN' }],
  ])('accepts %s who covers the account', async (_what, issuer) => {
    await expect(run(issuer, {})).resolves.toBeUndefined();
  });

  it('accepts a super admin whatever the account holds', async () => {
    await expect(run({ role: 'SUPER_ADMIN' }, { role: 'SUPER_ADMIN' })).resolves.toBeUndefined();
  });

  it('refuses when there is no issuer', async () => {
    await expect(run(MANAGER, {}, null)).rejects.toBeInstanceOf(ForbiddenException);
  });

  it.each<[string, Person | null, Person | null]>([
    ['the issuer is gone', null, {}],
    ['the issuer is inactive', { ...MANAGER, isActive: false }, {}],
    ['an inactive super admin issued it', { role: 'SUPER_ADMIN', isActive: false }, {}],
    ['the issuer may not manage users', { ...MANAGER, platformCapabilities: ['MEMBERSHIP_MANAGE'] }, {}],
    ['the issuer is a client user', { ...MANAGER, role: 'CLIENT_USER' }, {}],
    ['the account is gone', MANAGER, null],
    ['the account holds more', MANAGER, { platformCapabilities: ['AUDIT_READ'] }],
    ['the account reaches further', MANAGER, { memberships: [held(X)] }],
  ])('refuses when %s', async (_what, issuer, target) => {
    await expect(run(issuer, target)).rejects.toBeInstanceOf(ForbiddenException);
  });
});
