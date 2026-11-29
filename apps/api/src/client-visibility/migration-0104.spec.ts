import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const sql = readFileSync(
  join(__dirname, '../../../../packages/db/prisma/migrations/0104_client_default_deny/migration.sql'),
  'utf8',
);
const statements = sql
  .replace(/--.*$/gm, '')
  .split(';')
  .map((s) => s.replace(/\s+/g, ' ').trim())
  .filter(Boolean);
const tablesOf = (s: string) => [...s.matchAll(/"(\w+)"/g)].map((m) => m[1]!);

describe('migration 0104 locks', () => {
  it('runs in one transaction that gives up quickly instead of queueing the application behind it', () => {
    expect(statements[0]).toBe('BEGIN');
    expect(statements.at(-1)).toBe('COMMIT');
    expect(statements[1]).toMatch(/^SET LOCAL lock_timeout = '[1-5]s'$/);
  });

  it('takes every exclusive lock up front, before it changes anything', () => {
    const lock = statements.findIndex((s) => s.startsWith('LOCK TABLE') && s.endsWith('ACCESS EXCLUSIVE MODE'));
    expect(lock).toBe(2);
    const locked = tablesOf(statements[lock]!);
    const altered = statements.filter((s) => s.startsWith('ALTER TABLE')).map((s) => tablesOf(s)[0]!);
    const existing = altered.filter((t) => t !== 'client_visibility_type_rules');
    expect(new Set(locked)).toEqual(new Set([...existing, 'search_index']));
    // Records before the search index before companies: the order a record
    // write takes them in (the row, its search row, its company key).
    expect(locked.indexOf('search_index')).toBe(locked.length - 2);
    expect(locked.at(-1)).toBe('companies');
    // What the new foreign keys need, for the same reason.
    expect(statements[3]).toBe('LOCK TABLE "asset_layouts", "users" IN SHARE ROW EXCLUSIVE MODE');
    expect(statements.slice(0, 4).some((s) => /^(ALTER|CREATE|UPDATE)/.test(s))).toBe(false);
  });

  it('says how to recover from a failed run and to stop the writers', () => {
    expect(sql).toContain('migrate resolve --rolled-back 0104_client_default_deny');
    expect(sql).toMatch(/stop the worker/i);
    expect(sql).not.toMatch(/can be run again/);
    // The api container restarts on the failure, so nothing can be run inside it.
    expect(sql).toMatch(/one-off\s+(-- )?container of the new api image/);
    expect(sql).toContain('cd /app/packages/db && ./node_modules/.bin/prisma migrate resolve');
    expect(sql).toMatch(/operator's yes/);
    expect(sql).not.toMatch(/Nothing is correct or fast/);
  });
});
