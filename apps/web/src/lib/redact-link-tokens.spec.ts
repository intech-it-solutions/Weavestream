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
