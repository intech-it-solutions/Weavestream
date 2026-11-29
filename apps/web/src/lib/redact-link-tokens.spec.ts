import { redactLinkTokens } from './redact-link-tokens';

// Fictional sentinel, deliberately not realistic. Do not "fix" it.
const TOKEN = 'SENTINEL-LINK-TOKEN-NOT-REAL';

describe('redactLinkTokens', () => {
  it.each([
    `/auth/invite/${TOKEN}`,
    `/auth/invite/${TOKEN}?x=1`,
    `/AUTH/Invite/${TOKEN}`,
    `/public/password-links/${TOKEN}`,
    `/public/password-links/${TOKEN}/reveal`,
    `/setup/${TOKEN}`,
    `GET http://api:4000/api/v1/auth/invite/${TOKEN} failed`,
    `see "/setup/${TOKEN}".`,
  ])('removes the token from: %s', (text) => {
    const out = redactLinkTokens(text);
    expect(out).not.toContain(TOKEN);
    expect(out).toContain('[redacted]');
  });

  it('keeps the real public-link sub-routes and unrelated paths', () => {
    for (const text of [
      '/public/password-links/lookup',
      '/public/password-links/reveal?x=1',
      '/auth/accept-invite',
      '/auth/invite',
      '/mfa/setup',
      '/auth/mfa/setup',
      '/setup',
      '/companies/abc/assets?limit=5',
    ]) {
      expect(redactLinkTokens(text)).toBe(text);
    }
  });
});

describe('redactLinkTokens: cost', () => {
  const fill = (unit: string) => unit.repeat(Math.ceil((64 * 1024) / unit.length));

  it.each<[string, string]>([
    ['slashes', fill('/')],
    ['slashes after a prefix', `/auth${fill('/')}x`],
    ['/auth// repeats', fill('/auth//')],
    ['/auth/invite repeats', fill('/auth/invite')],
    ['/public// repeats', fill('/public//')],
    ['/public/password-links repeats', fill('/public/password-links')],
    ['kept sub-route repeats', fill('/public/password-links/lookup/')],
    ['/setup repeats', fill('/setup')],
    ['//setup repeats', fill('//setup//')],
    ['percent-encoded', fill('%2Fauth%2F%2F')],
  ])('handles 64 KB of %s in linear time', (_name, text) => {
    const started = performance.now();
    redactLinkTokens(text);
    expect(performance.now() - started).toBeLessThan(500);
  });
});
