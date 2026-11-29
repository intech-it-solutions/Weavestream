import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { isClientUser, meTabIdsFor } from './roles';

const APP = join(__dirname, '..', 'app');

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

describe('closed features for client users', () => {
  it('recognises only the client role', () => {
    expect(isClientUser({ role: 'CLIENT_USER' })).toBe(true);
    expect(isClientUser({ role: 'CONTRACTOR' })).toBe(false);
  });

  it('hides API keys and AI connections from a client user only', () => {
    expect(meTabIdsFor('CLIENT_USER')).toEqual([
      'profile',
      'memberships',
      'appearance',
      'security',
      'sessions',
    ]);
    expect(meTabIdsFor('CONTRACTOR')).toEqual(
      expect.arrayContaining(['api-keys', 'ai-connections']),
    );
  });

  // Every web route handler either serves static files or forwards to the API
  // with the caller's own credentials, where the client guard decides. A new
  // handler must be reviewed against that before it is added here.
  it('lists every web route handler', () => {
    expect(
      walk(APP)
        .filter((f) => f.endsWith('route.ts'))
        .map((f) => relative(APP, f))
        .sort(),
    ).toEqual([
      '.well-known/oauth-authorization-server/route.ts',
      '.well-known/oauth-protected-resource/[[...path]]/route.ts',
      'admin/go/halo/client/[haloClientId]/route.ts',
      'admin/go/halo/user/[haloUserId]/route.ts',
      'api/[...path]/route.ts',
      'health/[...path]/route.ts',
      'health/route.ts',
      'm/[[...slug]]/route.ts',
      'mcp/route.ts',
    ]);
  });

  it('never calls a closed endpoint from a portal page without checking the role', () => {
    const portal = join(APP, 'portal');
    const unguarded = walk(portal)
      .filter((f) => f.endsWith('.tsx') && !f.endsWith('.test.tsx'))
      .filter((f) => {
        const s = readFileSync(f, 'utf8');
        return /\b(listSubnets|getSubnetDetail)\(/.test(s) && !s.includes('isClientUser(me)');
      });
    expect(unguarded.map((f) => relative(portal, f))).toEqual([]);
  });
});
