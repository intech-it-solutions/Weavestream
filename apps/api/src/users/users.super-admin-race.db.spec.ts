import { randomUUID } from 'node:crypto';
import { BadRequestException, ConflictException, ForbiddenException } from '@nestjs/common';
import { UsersService } from './users.service.js';
import { AuthService } from '../auth/auth.service.js';
import { fakeSsoConfig } from '../sso/sso-config.fake.js';
import { SetupTokenService } from './setup-token.service.js';
import { lockUserForAuthorityChange, lockUserForDelegatedMint } from '../auth/revoke-api-keys.js';
import { assertActorMayManageOwner } from '../rbac/actor-authority.js';
import { PrismaService } from '../prisma/prisma.service.js';
import type { AuthedUser } from '../common/current-user.decorator.js';
import { FULL_PASSWORD_ACCESS } from '../passwords/password-access-policy.js';

/**
 * DB-backed proof for the two super-admin races that mocks cannot show:
 *
 *  1. Two super admins each demote the other at the same moment. Locking only
 *     the target row lets both see "another active super admin exists" and
 *     both commit, leaving none. The roster lock must make exactly one fail.
 *  2. A non-super-admin re-issues a setup link while the target is promoted to
 *     super admin. The role must be judged on the locked row, and a promotion
 *     must void open links, so no live link issued by the non-super-admin
 *     survives on the super admin.
 *  3. Accepting a setup link while that link is re-issued, or while the user
 *     is promoted. Accept, re-issue and promotion all take the user row first
 *     and the token row second, so none may fail with a deadlock (40P01).
 *
 * Needs a database with NO other active super admin, so the "last two" claim
 * is true; the suite refuses to run otherwise rather than pass vacuously.
 *
 * Opt-in via `WEAVESTREAM_RUN_DB_INTEGRATION_TESTS=1` (same gating as
 * `users.authority-race.db.spec.ts`). Run locally with:
 *   WEAVESTREAM_RUN_DB_INTEGRATION_TESTS=1 pnpm --filter @weavestream/api test -- users.super-admin-race
 */
const describeIfDb =
  process.env.WEAVESTREAM_RUN_DB_INTEGRATION_TESTS === '1' ? describe : describe.skip;

const SA_ONE = '5bc00000-0000-4000-8000-0000000ac001';
const SA_TWO = '5bc00000-0000-4000-8000-0000000ac002';
const OPERATOR = '5bc00000-0000-4000-8000-0000000ac003';
const TARGET = '5bc00000-0000-4000-8000-0000000ac004';
const ALL_IDS = [SA_ONE, SA_TWO, OPERATOR, TARGET];
const META = { ip: '127.0.0.1', userAgent: 'db-spec' };

function actorOf(
  id: string,
  role: AuthedUser['role'],
  overrides: Partial<AuthedUser> = {},
): AuthedUser {
  return {
    id,
    email: `${id}@example.com`,
    role,
    globalAccess: null,
    platformCapabilities: [],
    sessionId: '5bc00000-0000-4000-8000-0000000ac0f1',
    mfaEnforcementCompletedAt: null,
    mfaPending: false,
    passwordAccess: FULL_PASSWORD_ACCESS,
    ...overrides,
  };
}

const SUPER_ONE = actorOf(SA_ONE, 'SUPER_ADMIN');
const SUPER_TWO = actorOf(SA_TWO, 'SUPER_ADMIN');
const OPERATOR_ACTOR = actorOf(OPERATOR, 'OPERATOR', {
  globalAccess: 'READONLY',
  platformCapabilities: ['USER_MANAGE'],
});

describeIfDb('super-admin roster and setup-link races (DB)', () => {
  const prisma = new PrismaService();
  const audit = {
    log: jest.fn().mockResolvedValue(undefined),
    logWithClient: jest.fn().mockResolvedValue(undefined),
  };
  const setupTokens = new SetupTokenService(prisma, {
    values: { APP_URL: 'https://weavestream.example' },
  } as never);
  const users = new UsersService(
    prisma,
    audit as never,
    { invalidate: jest.fn().mockResolvedValue(undefined) } as never,
    setupTokens,
  );

  const auth = new AuthService(
    prisma,
    { hash: jest.fn().mockResolvedValue('not-a-real-hash'), verify: jest.fn() } as never,
    {
      mintRefreshToken: () => ({ token: 'refresh', hash: `hash-${randomUUID()}` }),
      issueAccessToken: jest.fn().mockResolvedValue('access-jwt'),
    } as never,
    {} as never,
    {} as never,
    {} as never,
    {} as never,
    { values: { SESSION_MAX_AGE_DAYS: 30 } } as never,
    audit as never,
    setupTokens,
    fakeSsoConfig(),
  );

  /** Resolves once some backend is waiting on a lock held by `holderPid`. */
  async function untilBlockedBy(holderPid: number): Promise<void> {
    for (let i = 0; i < 100; i++) {
      const [row] = await prisma.$queryRaw<Array<{ n: number }>>`
        SELECT count(*)::int AS n FROM pg_stat_activity
        WHERE ${holderPid}::int = ANY(pg_blocking_pids(pid))
      `;
      if ((row?.n ?? 0) > 0) return;
      await new Promise((r) => setTimeout(r, 20));
    }
    throw new Error(`nothing ever blocked on backend ${holderPid}`);
  }

  async function backendPid(tx: { $queryRaw: PrismaService['$queryRaw'] }): Promise<number> {
    const [row] = await tx.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid() AS pid`;
    return row!.pid;
  }

  const activeSuperAdmins = (): Promise<number> =>
    prisma.user.count({ where: { role: 'SUPER_ADMIN', isActive: true } });

  beforeAll(async () => {
    await prisma.$connect();
    const strangers = await prisma.user.count({
      where: { role: 'SUPER_ADMIN', isActive: true, id: { notIn: ALL_IDS } },
    });
    if (strangers > 0) {
      throw new Error(
        'users.super-admin-race needs a database with no other active SUPER_ADMIN; use a dedicated test database',
      );
    }
    await prisma.user.createMany({
      data: [
        { id: SA_ONE, email: `${SA_ONE}@example.com`, name: 'Race SA One', role: 'SUPER_ADMIN' },
        { id: SA_TWO, email: `${SA_TWO}@example.com`, name: 'Race SA Two', role: 'SUPER_ADMIN' },
        {
          id: OPERATOR,
          email: `${OPERATOR}@example.com`,
          name: 'Race Operator',
          role: 'OPERATOR',
          globalAccess: 'READONLY',
          platformCapabilities: ['USER_MANAGE'],
        },
        { id: TARGET, email: `${TARGET}@example.com`, name: 'Race Target', role: 'CLIENT_USER' },
      ],
    });
  });

  beforeEach(async () => {
    await prisma.userSetupToken.deleteMany({ where: { userId: { in: ALL_IDS } } });
    await prisma.user.update({
      where: { id: SA_ONE },
      data: { role: 'SUPER_ADMIN', isActive: true, deactivatedAt: null },
    });
    await prisma.user.update({
      where: { id: SA_TWO },
      data: { role: 'SUPER_ADMIN', isActive: true, deactivatedAt: null },
    });
    await prisma.user.update({
      where: { id: TARGET },
      data: {
        role: 'CLIENT_USER',
        globalAccess: null,
        platformCapabilities: [],
        isActive: true,
        deactivatedAt: null,
        passwordHash: null,
        mfaEnabled: false,
      },
    });
  });

  afterAll(async () => {
    await prisma.userSetupToken.deleteMany({ where: { userId: { in: ALL_IDS } } });
    await prisma.user.deleteMany({ where: { id: { in: ALL_IDS } } });
    await prisma.$disconnect();
  });

  it('lets exactly one of two concurrent demotions of the last two super admins through', async () => {
    expect(await activeSuperAdmins()).toBe(2);

    const results = await Promise.allSettled([
      users.update(SUPER_ONE, SA_TWO, { role: 'CLIENT_USER' }, META),
      users.update(SUPER_TWO, SA_ONE, { role: 'CLIENT_USER' }, META),
    ]);

    const fulfilled = results.filter((r) => r.status === 'fulfilled');
    const rejected = results.filter(
      (r): r is PromiseRejectedResult => r.status === 'rejected',
    );
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(rejected[0]!.reason).toBeInstanceOf(ConflictException);
    expect((rejected[0]!.reason as ConflictException).getStatus()).toBe(409);
    expect(await activeSuperAdmins()).toBe(1);
  });

  it('lets exactly one of two concurrent deactivations through', async () => {
    const results = await Promise.allSettled([
      users.update(SUPER_ONE, SA_TWO, { isActive: false }, META),
      users.update(SUPER_TWO, SA_ONE, { isActive: false }, META),
    ]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    const rejected = results.filter(
      (r): r is PromiseRejectedResult => r.status === 'rejected',
    );
    expect(rejected[0]!.reason).toBeInstanceOf(ConflictException);
    expect(await activeSuperAdmins()).toBe(1);
  });

  it('refuses a re-issue that was queued behind a promotion, and issues no link', async () => {
    let commitPromotion!: () => void;
    const mayCommit = new Promise<void>((r) => (commitPromotion = r));
    let promotionPid!: (pid: number) => void;
    const promotionLocked = new Promise<number>((r) => (promotionPid = r));

    // A promotion in flight: the target row is locked and already SUPER_ADMIN.
    const promotion = prisma.$transaction(
      async (tx) => {
        await lockUserForAuthorityChange(tx, TARGET);
        promotionPid(await backendPid(tx));
        await tx.user.update({ where: { id: TARGET }, data: { role: 'SUPER_ADMIN' } });
        await mayCommit;
      },
      { timeout: 15_000 },
    );

    const holder = await promotionLocked;
    const reissue = users.reissueInvite(OPERATOR_ACTOR, TARGET, META);
    // Settle the rejection handler now so an early rejection is not unhandled.
    const outcome = reissue.then(
      () => 'issued' as const,
      (e: unknown) => e,
    );
    await untilBlockedBy(holder);
    commitPromotion();
    await promotion;

    expect(await outcome).toBeInstanceOf(ForbiddenException);
    expect(await prisma.userSetupToken.count({ where: { userId: TARGET } })).toBe(0);
  });

  it('leaves no unconsumed link on a user promoted while a non-super-admin re-issues', async () => {
    const results = await Promise.allSettled([
      users.update(SUPER_ONE, TARGET, { role: 'SUPER_ADMIN' }, META),
      users.reissueInvite(OPERATOR_ACTOR, TARGET, META),
    ]);

    // The promotion always wins eventually; the re-issue either ran first (and
    // was voided by the promotion) or was refused.
    expect(results[0]!.status).toBe('fulfilled');
    const reissue = results[1]!;
    if (reissue.status === 'rejected') {
      expect(reissue.reason).toBeInstanceOf(ForbiddenException);
    }
    const target = await prisma.user.findUniqueOrThrow({ where: { id: TARGET } });
    expect(target.role).toBe('SUPER_ADMIN');
    const live = await prisma.userSetupToken.count({
      where: { userId: TARGET, consumedAt: null, createdBy: OPERATOR },
    });
    expect(live).toBe(0);
  });

  /**
   * Each outcome of a settled race must be a clean one. A deadlock surfaces
   * as a Prisma error carrying 40P01; a clean loser is a BadRequest (its link
   * was consumed or voided first) or a Forbidden (refused by role).
   */
  function expectNoDeadlock(result: PromiseSettledResult<unknown>): void {
    if (result.status === 'fulfilled') return;
    expect(String(result.reason)).not.toMatch(/deadlock|40P01/i);
    expect(
      result.reason instanceof BadRequestException ||
        result.reason instanceof ForbiddenException,
    ).toBe(true);
  }

  const ROUNDS = 10;

  it('never deadlocks when a setup link is accepted while it is re-issued', async () => {
    for (let i = 0; i < ROUNDS; i++) {
      const { token } = await setupTokens.issue(TARGET, OPERATOR);
      const results = await Promise.allSettled([
        auth.acceptInvite(token, 'a-long-enough-password', '127.0.0.1', 'db-spec'),
        users.reissueInvite(OPERATOR_ACTOR, TARGET, META),
      ]);
      results.forEach(expectNoDeadlock);
      // Re-issue never loses to a deadlock; it only fails by refusal, and
      // against an ordinary user it is not refused.
      expect(results[1]!.status).toBe('fulfilled');
    }
  });

  it('never deadlocks when a setup link is accepted while the user is promoted', async () => {
    for (let i = 0; i < ROUNDS; i++) {
      await prisma.user.update({
        where: { id: TARGET },
        data: { role: 'CLIENT_USER', passwordHash: null },
      });
      const { token } = await setupTokens.issue(TARGET, OPERATOR);
      const results = await Promise.allSettled([
        auth.acceptInvite(token, 'a-long-enough-password', '127.0.0.1', 'db-spec'),
        users.update(SUPER_ONE, TARGET, { role: 'SUPER_ADMIN' }, META),
      ]);
      results.forEach(expectNoDeadlock);
      expect(results[1]!.status).toBe('fulfilled');
      // Whichever won, no link issued before the promotion is still usable.
      expect(
        await prisma.userSetupToken.count({ where: { userId: TARGET, consumedAt: null } }),
      ).toBe(0);
    }
  });

  it('refuses a re-issue that was queued behind a raise above the issuer', async () => {
    await prisma.user.update({ where: { id: TARGET }, data: { role: 'OPERATOR', globalAccess: 'NONE' } });
    let commitRaise!: () => void;
    const mayCommit = new Promise<void>((r) => (commitRaise = r));
    let raisePid!: (pid: number) => void;
    const raiseLocked = new Promise<number>((r) => (raisePid = r));
    const raise = prisma.$transaction(
      async (tx) => {
        await lockUserForAuthorityChange(tx, TARGET);
        raisePid(await backendPid(tx));
        await tx.user.update({ where: { id: TARGET }, data: { platformCapabilities: ['SETTINGS_MANAGE'] } });
        await mayCommit;
      },
      { timeout: 15_000 },
    );
    const holder = await raiseLocked;
    const outcome = users.reissueInvite(OPERATOR_ACTOR, TARGET, META).then(
      () => 'issued' as const,
      (e: unknown) => e,
    );
    await untilBlockedBy(holder);
    commitRaise();
    await raise;

    expect(await outcome).toBeInstanceOf(ForbiddenException);
    expect(await prisma.userSetupToken.count({ where: { userId: TARGET } })).toBe(0);
  });

  it('a raise voids links issued by others or by no one, and keeps the raising admin\'s own', async () => {
    await prisma.user.update({ where: { id: TARGET }, data: { role: 'OPERATOR', globalAccess: 'NONE' } });
    const token = (tokenHash: string, createdBy: string | null) => ({
      userId: TARGET,
      tokenHash: `raise-spec-${tokenHash}-${randomUUID()}`,
      expiresAt: new Date(Date.now() + 3_600_000),
      createdBy,
    });
    await prisma.userSetupToken.createMany({
      data: [token('operator', OPERATOR), token('nobody', null), token('raiser', SA_ONE)],
    });
    await users.update(SUPER_ONE, TARGET, { globalAccess: 'FULL' }, META);
    const live = await prisma.userSetupToken.findMany({
      where: { userId: TARGET, consumedAt: null },
      select: { createdBy: true },
    });
    expect(live).toEqual([{ createdBy: SA_ONE }]);
  });

  it('refuses an admin revocation that was queued behind a raise of the owner', async () => {
    await prisma.user.update({ where: { id: TARGET }, data: { role: 'OPERATOR', globalAccess: 'NONE' } });
    let commitRaise!: () => void;
    const mayCommit = new Promise<void>((r) => (commitRaise = r));
    let raisePid!: (pid: number) => void;
    const raiseLocked = new Promise<number>((r) => (raisePid = r));
    const raise = prisma.$transaction(
      async (tx) => {
        await lockUserForAuthorityChange(tx, TARGET);
        raisePid(await backendPid(tx));
        await tx.user.update({ where: { id: TARGET }, data: { globalAccess: 'FULL' } });
        await mayCommit;
      },
      { timeout: 15_000 },
    );
    const holder = await raiseLocked;
    const outcome = prisma
      .$transaction((tx) => assertActorMayManageOwner(tx, OPERATOR_ACTOR, TARGET), { timeout: 15_000 })
      .then(
        () => 'allowed' as const,
        (e: unknown) => e,
      );
    await untilBlockedBy(holder);
    commitRaise();
    await raise;
    expect(await outcome).toBeInstanceOf(ForbiddenException);
  });

  it('two admins can re-invite each other at the same time', async () => {
    // One holds its target's row; the other's re-invite writes a link naming
    // that same user as its issuer. It must finish without waiting for them.
    let release!: () => void;
    const mayCommit = new Promise<void>((r) => (release = r));
    let locked!: () => void;
    const isLocked = new Promise<void>((r) => (locked = r));
    const holder = prisma.$transaction(
      async (tx) => {
        await lockUserForAuthorityChange(tx, SA_ONE);
        locked();
        await mayCommit;
      },
      { timeout: 15_000 },
    );
    await isLocked;
    const reissue = users.reissueInvite(SUPER_ONE, SA_TWO, META);
    let timer: NodeJS.Timeout | undefined;
    const outcome = await Promise.race([
      reissue.then(() => 'issued' as const),
      new Promise<'blocked'>((r) => (timer = setTimeout(() => r('blocked'), 3_000))),
    ]).finally(() => {
      clearTimeout(timer);
      release();
    });
    await holder;
    await reissue;
    expect(outcome).toBe('issued');

    for (let i = 0; i < ROUNDS; i++) {
      const results = await Promise.allSettled([
        users.reissueInvite(SUPER_ONE, SA_TWO, META),
        users.reissueInvite(SUPER_TWO, SA_ONE, META),
      ]);
      results.forEach(expectNoDeadlock);
      expect(results.map((r) => r.status)).toEqual(['fulfilled', 'fulfilled']);
    }
  });

  it('the row lock still excludes another authority change and a delegated mint', async () => {
    for (const second of [lockUserForAuthorityChange, lockUserForDelegatedMint]) {
      let release!: () => void;
      const mayCommit = new Promise<void>((r) => (release = r));
      let pid!: (p: number) => void;
      const holderPid = new Promise<number>((r) => (pid = r));
      const holder = prisma.$transaction(
        async (tx) => {
          await lockUserForAuthorityChange(tx, TARGET);
          pid(await backendPid(tx));
          await mayCommit;
        },
        { timeout: 15_000 },
      );
      const heldBy = await holderPid; // the lock is taken before the waiter starts
      const waiter = prisma.$transaction(async (tx) => void (await second(tx, TARGET)), { timeout: 15_000 });
      try {
        await untilBlockedBy(heldBy);
      } finally {
        release();
      }
      await Promise.all([holder, waiter]);
    }
  });

  it('a user leaving the client role loses links issued by others', async () => {
    await setupTokens.issue(TARGET, OPERATOR);
    await users.update(SUPER_ONE, TARGET, { role: 'CONTRACTOR' }, META);
    expect(await prisma.userSetupToken.count({ where: { userId: TARGET, consumedAt: null } })).toBe(0);
  });
});
