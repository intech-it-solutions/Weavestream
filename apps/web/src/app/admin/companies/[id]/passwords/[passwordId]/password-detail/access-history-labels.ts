import type { PasswordAccessHistoryItem, PasswordAccessVia } from '@weavestream/shared';

/**
 * Plain-English copy for one access-history row. Kept out of the panel so
 * the wording has one home and can be read without rendering anything.
 */

/** What happened, in the reader's words. */
export function accessEventLabel(item: PasswordAccessHistoryItem): string {
  switch (item.action) {
    case 'password.revealed':
      return item.version !== undefined ? `Revealed version ${item.version}` : 'Revealed password';
    case 'password.created':
      return 'Created';
    case 'password.updated':
      return 'Edited';
    case 'password.archived':
      return 'Archived';
    case 'password.restored':
      return 'Restored';
    case 'password.version.restored':
      return item.version !== undefined ? `Restored version ${item.version}` : 'Restored a version';
  }
}

/** Who did it: the actor's name, or a plain label once the user has been deleted. */
export function accessActorLabel(item: PasswordAccessHistoryItem): string {
  return item.actor ? item.actor.name : 'Deleted user';
}

const VIA_LABEL: Record<Exclude<PasswordAccessVia, 'session'>, string> = {
  'api-key': 'via API key',
  mcp: 'via MCP',
};

/**
 * "Ops · via API key", or just the name for an interactive session. The
 * suffix is appended only when the change did not come from a browser
 * session, so a plain edit reads as a plain edit.
 */
export function accessWhoLabel(item: PasswordAccessHistoryItem): string {
  const who = accessActorLabel(item);
  if (item.via === 'session') return who;
  return `${who} · ${VIA_LABEL[item.via]}`;
}
