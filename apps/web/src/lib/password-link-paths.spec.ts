import { isPasswordLinkApiPath, isPasswordLinkPagePath, isPasswordLinkPath } from './password-link-paths';

describe('isPasswordLinkPath', () => {
  it.each([
    '/s',
    '/r',
    '/s/anything',
    '/r/anything',
    '/api/v1/public/password-links/lookup',
    '/api/v1/public/password-links/reveal',
    '/api/v1/public/password-links/submit',
    '/api/v1/public/password-links',
    '/API/V1/Public/Password-Links/reveal',
    '//api/v1//public//password-links/reveal',
  ])('matches %s', (p) => {
    expect(isPasswordLinkPath(p)).toBe(true);
  });

  it.each([
    '/settings',
    '/sa',
    '/robots.txt',
    '/api/v1/passwords',
    '/api/v1/public/other',
    '/api/v1/public/password-links-extra',
    '/admin/public/password-links',
  ])('does not match %s', (p) => {
    expect(isPasswordLinkPath(p)).toBe(false);
  });

  it('separates pages from API paths', () => {
    expect(isPasswordLinkPagePath('/api/v1/public/password-links/reveal')).toBe(false);
    expect(isPasswordLinkApiPath('/s')).toBe(false);
  });
});
