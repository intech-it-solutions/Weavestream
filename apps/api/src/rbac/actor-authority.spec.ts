import { ForbiddenException } from '@nestjs/common';
import {
  assertActorMayManageTarget,
  assertMayGrantOperatorAuthority,
} from './actor-authority.js';

const OPERATOR = {
  role: 'OPERATOR' as const,
  globalAccess: 'READONLY' as const,
  platformCapabilities: ['AUDIT_READ' as const],
};
const SUPER = { role: 'SUPER_ADMIN' as const, globalAccess: null, platformCapabilities: [] };

const target = (over: Record<string, unknown>) =>
  ({ role: 'CLIENT_USER', globalAccess: null, platformCapabilities: [], ...over }) as never;

describe('assertActorMayManageTarget', () => {
  it('refuses a non-SUPER_ADMIN acting on a SUPER_ADMIN', () => {
    expect(() => assertActorMayManageTarget(OPERATOR, target({ role: 'SUPER_ADMIN' }))).toThrow(ForbiddenException);
  });
  it('lets a non-SUPER_ADMIN act on every other role that holds no more than they do', () => {
    for (const role of ['OPERATOR', 'CONTRACTOR', 'CLIENT_USER'] as const) {
      expect(() => assertActorMayManageTarget(OPERATOR, target({ role }))).not.toThrow();
    }
  });
  it('lets a SUPER_ADMIN act on anyone', () => {
    expect(() => assertActorMayManageTarget(SUPER, target({ role: 'SUPER_ADMIN' }))).not.toThrow();
    expect(() =>
      assertActorMayManageTarget(
        SUPER,
        target({ role: 'OPERATOR', globalAccess: 'FULL', platformCapabilities: ['SETTINGS_MANAGE'] }),
      ),
    ).not.toThrow();
  });
  it('refuses a target that holds a platform capability the actor lacks, even one of several', () => {
    expect(() =>
      assertActorMayManageTarget(OPERATOR, target({ role: 'OPERATOR', platformCapabilities: ['AUDIT_READ', 'SETTINGS_MANAGE'] })),
    ).toThrow(ForbiddenException);
  });
  it('judges capabilities whatever the role: the permission resolver does too', () => {
    expect(() =>
      assertActorMayManageTarget(OPERATOR, target({ role: 'CONTRACTOR', platformCapabilities: ['SETTINGS_MANAGE'] })),
    ).toThrow(ForbiddenException);
  });
  it('refuses an OPERATOR whose globalAccess is above the actor', () => {
    expect(() => assertActorMayManageTarget(OPERATOR, target({ role: 'OPERATOR', globalAccess: 'FULL' }))).toThrow(
      ForbiddenException,
    );
  });
  it('counts a globalAccess left on a target of any role: other code honours it', () => {
    for (const role of ['CONTRACTOR', 'CLIENT_USER'] as const) {
      expect(() => assertActorMayManageTarget(OPERATOR, target({ role, globalAccess: 'FULL' }))).toThrow(
        ForbiddenException,
      );
      expect(() => assertActorMayManageTarget(OPERATOR, target({ role, globalAccess: 'READONLY' }))).not.toThrow();
    }
  });
  it('treats an actor with no globalAccess as NONE', () => {
    expect(() =>
      assertActorMayManageTarget({ ...OPERATOR, globalAccess: null }, target({ role: 'OPERATOR', globalAccess: 'READONLY' })),
    ).toThrow(ForbiddenException);
  });
  it('allows equal authority, so peers and self-service keep working', () => {
    expect(() => assertActorMayManageTarget(OPERATOR, target({ ...OPERATOR }))).not.toThrow();
  });
  it('allows lower authority', () => {
    expect(() => assertActorMayManageTarget(OPERATOR, target({ role: 'OPERATOR', globalAccess: 'NONE' }))).not.toThrow();
  });
});

describe('assertMayGrantOperatorAuthority', () => {
  it('lets a SUPER_ADMIN grant anything', () => {
    expect(() =>
      assertMayGrantOperatorAuthority(SUPER, {
        globalAccess: 'FULL',
        platformCapabilities: ['AUDIT_READ', 'TAG_MANAGE'],
      }),
    ).not.toThrow();
  });
  it('refuses a capability the actor does not hold', () => {
    expect(() =>
      assertMayGrantOperatorAuthority(OPERATOR, { platformCapabilities: ['TAG_MANAGE'] }),
    ).toThrow(ForbiddenException);
  });
  it('allows a capability the actor holds', () => {
    expect(() =>
      assertMayGrantOperatorAuthority(OPERATOR, { platformCapabilities: ['AUDIT_READ'] }),
    ).not.toThrow();
  });
  it('allows keeping a capability the target already holds, even if the actor lacks it', () => {
    expect(() =>
      assertMayGrantOperatorAuthority(
        OPERATOR,
        { platformCapabilities: ['TAG_MANAGE', 'AUDIT_READ'] },
        { role: 'OPERATOR', globalAccess: 'NONE', platformCapabilities: ['TAG_MANAGE'] },
      ),
    ).not.toThrow();
  });
  it('refuses raising globalAccess above the actor', () => {
    expect(() => assertMayGrantOperatorAuthority(OPERATOR, { globalAccess: 'FULL' })).toThrow(
      ForbiddenException,
    );
  });
  it('allows globalAccess at or below the actor', () => {
    expect(() => assertMayGrantOperatorAuthority(OPERATOR, { globalAccess: 'READONLY' })).not.toThrow();
    expect(() => assertMayGrantOperatorAuthority(OPERATOR, { globalAccess: 'NONE' })).not.toThrow();
  });
  it('allows an unchanged globalAccess above the actor', () => {
    expect(() =>
      assertMayGrantOperatorAuthority(
        OPERATOR,
        { globalAccess: 'FULL' },
        { role: 'OPERATOR', globalAccess: 'FULL', platformCapabilities: [] },
      ),
    ).not.toThrow();
  });
  it('ignores a leftover globalAccess on a target that is not an OPERATOR', () => {
    // It has no effect there, so promoting the account would be the grant.
    expect(() =>
      assertMayGrantOperatorAuthority(
        OPERATOR,
        { globalAccess: 'FULL' },
        { role: 'CONTRACTOR', globalAccess: 'FULL', platformCapabilities: [] },
      ),
    ).toThrow(/Cannot grant global access/);
  });
  it('treats an actor with no globalAccess as NONE', () => {
    const contractorLike = { role: 'OPERATOR' as const, globalAccess: null, platformCapabilities: [] };
    expect(() => assertMayGrantOperatorAuthority(contractorLike, { globalAccess: 'READONLY' })).toThrow(
      ForbiddenException,
    );
  });
  it('refuses setting a target above the actor even when the edit lowers it', () => {
    // Target is FULL, actor is NONE: READONLY is lower than FULL but still
    // above the actor's own level, so the actor cannot set it.
    const noneActor = { role: 'OPERATOR' as const, globalAccess: 'NONE' as const, platformCapabilities: [] };
    expect(() =>
      assertMayGrantOperatorAuthority(
        noneActor,
        { globalAccess: 'READONLY' },
        { role: 'OPERATOR', globalAccess: 'FULL', platformCapabilities: [] },
      ),
    ).toThrow(ForbiddenException);
    expect(() =>
      assertMayGrantOperatorAuthority(
        noneActor,
        { globalAccess: 'NONE' },
        { role: 'OPERATOR', globalAccess: 'FULL', platformCapabilities: [] },
      ),
    ).not.toThrow();
  });
});
