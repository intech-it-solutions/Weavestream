import {
  isPublicLinkPath,
  PUBLIC_LINK_PATH_PLACEHOLDER,
  redactPublicLinkPath,
} from './redact-public-link-path.js';

// An obviously fictional token-shaped string. Do not "fix" it into a real one.
const FAKE_TOKEN = 'FAKE-TOKEN-do-not-use-0123456789abcdefghijklmnopq';

describe('redactPublicLinkPath', () => {
  it.each(['lookup', 'reveal', 'submit'])('keeps the real route %s', (route) => {
    expect(redactPublicLinkPath(`/api/v1/public/password-links/${route}`)).toBe(
      `/api/v1/public/password-links/${route}`,
    );
  });

  it('drops the query string of a public-link request', () => {
    expect(redactPublicLinkPath(`/api/v1/public/password-links/lookup?token=${FAKE_TOKEN}`)).toBe(
      '/api/v1/public/password-links/lookup',
    );
  });

  it.each([
    `/api/v1/public/password-links/${FAKE_TOKEN}`,
    `/api/v1/public/password-links/${FAKE_TOKEN}/reveal`,
    `/api/v1/public/password-links/${FAKE_TOKEN}/submit?x=1`,
    `/api/v1/PUBLIC/Password-Links/${FAKE_TOKEN}`,
    `/api/v1//public//password-links//${FAKE_TOKEN}`,
    `/api/v1/public%2Fpassword-links%2F${FAKE_TOKEN}`,
    `/api/v1/public/password-links/%72eveal/${FAKE_TOKEN}`,
    `/public/password-links/reveal/${FAKE_TOKEN}`,
  ])('rewrites a token in the path: %s', (target) => {
    const out = redactPublicLinkPath(target);
    expect(out).not.toContain(FAKE_TOKEN);
    expect(out).toContain(PUBLIC_LINK_PATH_PLACEHOLDER);
  });

  it('leaves unrelated paths and the query of other routes alone', () => {
    expect(redactPublicLinkPath('/api/v1/companies/abc/passwords')).toBe('/api/v1/companies/abc/passwords');
    expect(redactPublicLinkPath('/api/v1/health?verbose=1')).toBe('/api/v1/health?verbose=1');
    expect(redactPublicLinkPath('/api/v1/public/password-links-other/x')).toBe(
      '/api/v1/public/password-links-other/x',
    );
  });

  it('passes undefined through', () => {
    expect(redactPublicLinkPath(undefined)).toBeUndefined();
  });

  it('does not throw on malformed percent-encoding', () => {
    expect(redactPublicLinkPath('/api/v1/public/password-links/%zz')).toContain(PUBLIC_LINK_PATH_PLACEHOLDER);
    expect(redactPublicLinkPath('/api/%zz')).toBe('/api/%zz');
  });
});

describe('isPublicLinkPath', () => {
  it('recognises the public link family only', () => {
    expect(isPublicLinkPath('/api/v1/public/password-links/reveal')).toBe(true);
    expect(isPublicLinkPath(`/api/v1/public/password-links/${FAKE_TOKEN}`)).toBe(true);
    expect(isPublicLinkPath('/api/v1/public/setup/abc')).toBe(false);
    expect(isPublicLinkPath(undefined)).toBe(false);
  });
});
