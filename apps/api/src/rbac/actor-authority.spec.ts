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

describe('assertActorMayManageTarget', () => {
  it('refuses a non-SUPER_ADMIN acting on a SUPER_ADMIN', () => {
    expect(() => assertActorMayManageTarget(OPERATOR, 'SUPER_ADMIN')).toThrow(ForbiddenException);
  });
  it('lets a non-SUPER_ADMIN act on every other role', () => {
    for (const role of ['OPERATOR', 'CONTRACTOR', 'CLIENT_USER'] as const) {
      expect(() => assertActorMayManageTarget(OPERATOR, role)).not.toThrow();
    }
  });
  it('lets a SUPER_ADMIN act on a SUPER_ADMIN', () => {
    expect(() => assertActorMayManageTarget(SUPER, 'SUPER_ADMIN')).not.toThrow();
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
        { globalAccess: 'NONE', platformCapabilities: ['TAG_MANAGE'] },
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
        { globalAccess: 'FULL', platformCapabilities: [] },
      ),
    ).not.toThrow();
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
        { globalAccess: 'FULL', platformCapabilities: [] },
      ),
    ).toThrow(ForbiddenException);
    expect(() =>
      assertMayGrantOperatorAuthority(
        noneActor,
        { globalAccess: 'NONE' },
        { globalAccess: 'FULL', platformCapabilities: [] },
      ),
    ).not.toThrow();
  });
});
