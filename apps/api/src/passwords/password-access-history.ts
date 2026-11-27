import { AUDIT_ACTIONS } from '../audit/audit-actions.js';
import type { PasswordAccessHistoryAction, PasswordAccessVia } from '@weavestream/shared';

/**
 * Access history for one password: the pure parts. The query and the
 * per-password access check live in `PasswordsService.listAccessHistory`;
 * everything here is data-shaping that has no database or request in it,
 * so the security-relevant rules (what is listed, what leaves the server)
 * are unit-testable on their own.
 */

/**
 * Staff are SUPER_ADMIN and OPERATOR. CONTRACTOR and CLIENT_USER are portal
 * roles: they never see who has touched a credential, so the history is
 * withheld from them entirely.
 */
export function isStaffRole(role: string): boolean {
  return role === 'SUPER_ADMIN' || role === 'OPERATOR';
}

export const ACCESS_HISTORY_DEFAULT_LIMIT = 25;
export const ACCESS_HISTORY_MAX_LIMIT = 100;

/**
 * The single-password actions that appear in the history. Folder actions
 * and the pwned-check job concern no one password, so they are excluded.
 * Typed as the wire action union, so an action the web contract does not
 * know cannot be listed here. The spec pins this list to the shared one.
 */
export const PASSWORD_ACCESS_HISTORY_ACTIONS: readonly PasswordAccessHistoryAction[] = [
  AUDIT_ACTIONS.password.create,
  AUDIT_ACTIONS.password.update,
  AUDIT_ACTIONS.password.revealed,
  AUDIT_ACTIONS.password.archive,
  AUDIT_ACTIONS.password.restore,
  AUDIT_ACTIONS.password.versionRestored,
];

/** Clamp a requested page size. Absent or non-numeric falls back to the default. */
export function parseAccessHistoryLimit(raw: number | undefined): number {
  if (raw === undefined || !Number.isFinite(raw)) return ACCESS_HISTORY_DEFAULT_LIMIT;
  return Math.min(Math.max(Math.trunc(raw), 1), ACCESS_HISTORY_MAX_LIMIT);
}

/**
 * Who made the change, from the audit row's own columns. A remote MCP
 * connection is checked first: a request authenticated through one is
 * labelled as MCP even if an API key id is also present.
 */
export function accessHistoryVia(row: {
  apiKeyId: string | null;
  mcpConnectionId: string | null;
}): PasswordAccessVia {
  if (row.mcpConnectionId) return 'mcp';
  if (row.apiKeyId) return 'api-key';
  return 'session';
}

function isVersionNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1;
}

function readAfterField(after: unknown, key: string): unknown {
  if (typeof after !== 'object' || after === null) return undefined;
  return (after as Record<string, unknown>)[key];
}

/**
 * The version a row is about, when it records one: a historical reveal
 * stores `after.version`; a version restore stores `after.fromVersion`.
 * Other rows (for example an edit) record no version and return undefined.
 */
export function accessHistoryVersion(action: string, after: unknown): number | undefined {
  if (action === AUDIT_ACTIONS.password.revealed) {
    const version = readAfterField(after, 'version');
    return isVersionNumber(version) ? version : undefined;
  }
  if (action === AUDIT_ACTIONS.password.versionRestored) {
    const version = readAfterField(after, 'fromVersion');
    return isVersionNumber(version) ? version : undefined;
  }
  return undefined;
}

export interface AccessHistoryAuditRow {
  id: string;
  action: string;
  createdAt: Date;
  apiKeyId: string | null;
  mcpConnectionId: string | null;
  /** Read only to derive `version`. Never returned. */
  after: unknown;
  actor: { id: string; name: string } | null;
}

/** Server-side shape. `createdAt` is a Date; the HTTP layer serialises it. */
export interface SerializedPasswordAccessHistoryItem {
  id: string;
  action: PasswordAccessHistoryAction;
  createdAt: Date;
  actor: { id: string; name: string } | null;
  via: PasswordAccessVia;
  version?: number;
}

function isAccessHistoryAction(value: string): value is PasswordAccessHistoryAction {
  const allowed: readonly string[] = PASSWORD_ACCESS_HISTORY_ACTIONS;
  return allowed.includes(value);
}

/**
 * Map one audit row to the wire item. Only the fields listed on the
 * contract leave the server: `before`, `after`, `ip` and `userAgent` are
 * read or ignored, never copied. An action outside the allowlist is a
 * query bug, so it throws rather than being passed through.
 */
export function toAccessHistoryItem(row: AccessHistoryAuditRow): SerializedPasswordAccessHistoryItem {
  if (!isAccessHistoryAction(row.action)) {
    throw new Error(`unexpected audit action in password access history: ${row.action}`);
  }
  const version = accessHistoryVersion(row.action, row.after);
  return {
    id: row.id,
    action: row.action,
    createdAt: row.createdAt,
    actor: row.actor ? { id: row.actor.id, name: row.actor.name } : null,
    via: accessHistoryVia(row),
    ...(version !== undefined ? { version } : {}),
  };
}
