import { PASSWORD_ACCESS_HISTORY_ACTIONS as SHARED_ACTIONS } from '@weavestream/shared';
import { AUDIT_ACTIONS } from '../audit/audit-actions.js';
import {
  ACCESS_HISTORY_DEFAULT_LIMIT,
  ACCESS_HISTORY_MAX_LIMIT,
  PASSWORD_ACCESS_HISTORY_ACTIONS,
  accessHistoryVersion,
  accessHistoryVia,
  isStaffRole,
  parseAccessHistoryLimit,
  toAccessHistoryItem,
} from './password-access-history.js';

describe('isStaffRole', () => {
  it('admits SUPER_ADMIN and OPERATOR', () => {
    expect(isStaffRole('SUPER_ADMIN')).toBe(true);
    expect(isStaffRole('OPERATOR')).toBe(true);
  });

  it('refuses portal roles: CONTRACTOR and CLIENT_USER, and anything unknown', () => {
    expect(isStaffRole('CONTRACTOR')).toBe(false);
    expect(isStaffRole('CLIENT_USER')).toBe(false);
    expect(isStaffRole('')).toBe(false);
  });
});

describe('parseAccessHistoryLimit', () => {
  it('defaults to 25 when absent or not a number', () => {
    expect(ACCESS_HISTORY_DEFAULT_LIMIT).toBe(25);
    expect(parseAccessHistoryLimit(undefined)).toBe(25);
    expect(parseAccessHistoryLimit(Number.NaN)).toBe(25);
  });

  it('caps at 100 and floors at 1', () => {
    expect(ACCESS_HISTORY_MAX_LIMIT).toBe(100);
    expect(parseAccessHistoryLimit(500)).toBe(100);
    expect(parseAccessHistoryLimit(100)).toBe(100);
    expect(parseAccessHistoryLimit(0)).toBe(1);
    expect(parseAccessHistoryLimit(-7)).toBe(1);
  });

  it('keeps an in-range value and truncates fractions', () => {
    expect(parseAccessHistoryLimit(10)).toBe(10);
    expect(parseAccessHistoryLimit(12.9)).toBe(12);
  });
});

describe('accessHistoryVia', () => {
  it('is session for an interactive user request', () => {
    expect(accessHistoryVia({ apiKeyId: null, mcpConnectionId: null })).toBe('session');
  });

  it('is api-key when an API key performed the change', () => {
    expect(accessHistoryVia({ apiKeyId: 'key-1', mcpConnectionId: null })).toBe('api-key');
  });

  it('is mcp when a remote MCP connection performed the change, and wins over an API key', () => {
    expect(accessHistoryVia({ apiKeyId: null, mcpConnectionId: 'conn-1' })).toBe('mcp');
    expect(accessHistoryVia({ apiKeyId: 'key-1', mcpConnectionId: 'conn-1' })).toBe('mcp');
  });
});

describe('accessHistoryVersion', () => {
  it('reads version from a historical reveal', () => {
    expect(accessHistoryVersion(AUDIT_ACTIONS.password.revealed, { version: 3 })).toBe(3);
  });

  it('reads fromVersion from a version restore', () => {
    expect(
      accessHistoryVersion(AUDIT_ACTIONS.password.versionRestored, { fromVersion: 2 }),
    ).toBe(2);
    expect(
      accessHistoryVersion(AUDIT_ACTIONS.password.versionRestored, {
        fromVersion: 2,
        fields: ['username'],
      }),
    ).toBe(2);
  });

  it('returns undefined when the row does not record a version', () => {
    expect(accessHistoryVersion(AUDIT_ACTIONS.password.revealed, { includedTotpSecret: false })).toBeUndefined();
    expect(accessHistoryVersion(AUDIT_ACTIONS.password.revealed, null)).toBeUndefined();
    expect(accessHistoryVersion(AUDIT_ACTIONS.password.update, { changedFields: ['name'] })).toBeUndefined();
    expect(accessHistoryVersion(AUDIT_ACTIONS.password.revealed, { version: 'three' })).toBeUndefined();
    expect(accessHistoryVersion(AUDIT_ACTIONS.password.revealed, { version: 0 })).toBeUndefined();
  });
});

describe('PASSWORD_ACCESS_HISTORY_ACTIONS allowlist', () => {
  it('matches the shared wire contract exactly', () => {
    expect([...PASSWORD_ACCESS_HISTORY_ACTIONS].sort()).toEqual([...SHARED_ACTIONS].sort());
  });

  it('is exactly the six single-password actions, taken from the audit catalogue', () => {
    expect([...PASSWORD_ACCESS_HISTORY_ACTIONS].sort()).toEqual(
      [
        AUDIT_ACTIONS.password.create,
        AUDIT_ACTIONS.password.update,
        AUDIT_ACTIONS.password.revealed,
        AUDIT_ACTIONS.password.archive,
        AUDIT_ACTIONS.password.restore,
        AUDIT_ACTIONS.password.versionRestored,
      ].sort(),
    );
  });

  it('excludes folder actions and the pwned-check job', () => {
    const allowed: readonly string[] = PASSWORD_ACCESS_HISTORY_ACTIONS;
    expect(allowed).not.toContain(AUDIT_ACTIONS.password.folderCreate);
    expect(allowed).not.toContain(AUDIT_ACTIONS.password.folderUpdate);
    expect(allowed).not.toContain(AUDIT_ACTIONS.password.folderArchive);
    expect(allowed).not.toContain(AUDIT_ACTIONS.password.folderRestore);
    expect(allowed).not.toContain(AUDIT_ACTIONS.password.pwnedChecked);
  });
});

describe('toAccessHistoryItem', () => {
  const createdAt = new Date('2026-03-01T10:00:00.000Z');

  it('maps only the wire fields and never exposes before/after, ip or userAgent', () => {
    const item = toAccessHistoryItem({
      id: 'audit-1',
      action: AUDIT_ACTIONS.password.revealed,
      createdAt,
      apiKeyId: null,
      mcpConnectionId: null,
      after: { version: 2, includedTotpSecret: true, reason: 'ticket 12' },
      actor: { id: 'user-1', name: 'Ops' },
    });
    expect(item).toEqual({
      id: 'audit-1',
      action: 'password.revealed',
      createdAt,
      actor: { id: 'user-1', name: 'Ops' },
      via: 'session',
      version: 2,
    });
    expect(Object.keys(item).sort()).toEqual(['actor', 'action', 'createdAt', 'id', 'via', 'version'].sort());
    expect(JSON.stringify(item)).not.toContain('ticket 12');
  });

  it('omits version when the row records none', () => {
    const item = toAccessHistoryItem({
      id: 'audit-2',
      action: AUDIT_ACTIONS.password.create,
      createdAt,
      apiKeyId: 'key-1',
      mcpConnectionId: null,
      after: { changedFields: ['name'] },
      actor: { id: 'user-1', name: 'Ops' },
    });
    expect(item).not.toHaveProperty('version');
    expect(item.via).toBe('api-key');
  });

  it('returns a null actor when the acting user has been deleted', () => {
    const item = toAccessHistoryItem({
      id: 'audit-3',
      action: AUDIT_ACTIONS.password.archive,
      createdAt,
      apiKeyId: null,
      mcpConnectionId: null,
      after: { archivedAt: createdAt },
      actor: null,
    });
    expect(item.actor).toBeNull();
  });
});
