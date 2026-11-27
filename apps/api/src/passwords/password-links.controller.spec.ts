import { HEADERS_METADATA, PATH_METADATA, VERSION_METADATA } from '@nestjs/common/constants.js';
import { IS_PUBLIC_KEY, SKIP_CSRF_KEY } from '../common/public.decorator.js';
import { INTERACTIVE_ONLY_KEY } from '../auth/interactive-only.decorator.js';
import { REQUIRE_PERMISSION_KEY } from '../rbac/require-permission.decorator.js';
import {
  PasswordLinksController,
  PublicPasswordLinksController,
} from './password-links.controller.js';

/**
 * Pins the security-relevant decorators on both controllers. Dropping one
 * (making a route public, un-throttled, reachable by an API key, or cacheable)
 * must fail a test, not pass review unnoticed.
 */

const meta = (key: string, target: object) => Reflect.getMetadata(key, target);

describe('PasswordLinksController (staff)', () => {
  const proto = PasswordLinksController.prototype;

  it('is versioned and nested under the company-scoped password', () => {
    expect(meta(PATH_METADATA, PasswordLinksController)).toBe('companies/:companyId/passwords/:id/share-links');
    expect(meta(VERSION_METADATA, PasswordLinksController)).toBe('1');
  });

  it.each(['create', 'list', 'revoke'] as const)(
    '%s is authenticated, company-scoped, interactive-only and not public',
    (method) => {
      expect(meta(IS_PUBLIC_KEY, proto[method])).toBeUndefined();
      expect(meta(INTERACTIVE_ONLY_KEY, proto[method])).toBe(true);
      expect(meta(REQUIRE_PERMISSION_KEY, proto[method])).toEqual({
        action: 'password.read',
        companyIdFrom: 'params.companyId',
      });
    },
  );

  it('create is throttled to 20 per minute', () => {
    expect(meta('THROTTLER:LIMITglobal', proto.create)).toBe(20);
    expect(meta('THROTTLER:TTLglobal', proto.create)).toBe(60_000);
  });
});

describe('PublicPasswordLinksController (anonymous)', () => {
  const proto = PublicPasswordLinksController.prototype;

  it('is versioned under public/password-links', () => {
    expect(meta(PATH_METADATA, PublicPasswordLinksController)).toBe('public/password-links');
    expect(meta(VERSION_METADATA, PublicPasswordLinksController)).toBe('1');
  });

  it.each([
    ['meta', 30],
    ['reveal', 10],
    ['submit', 10],
  ] as const)('%s is public, throttled to %i per minute and uncacheable', (method, limit) => {
    expect(meta(IS_PUBLIC_KEY, proto[method])).toBe(true);
    // No cookie authority exists on these routes; see the controller comment.
    expect(meta(SKIP_CSRF_KEY, proto[method])).toBe(true);
    expect(meta('THROTTLER:LIMITglobal', proto[method])).toBe(limit);
    expect(meta('THROTTLER:TTLglobal', proto[method])).toBe(60_000);
    const headers = meta(HEADERS_METADATA, proto[method]) as Array<{ name: string; value: string }>;
    const byName = Object.fromEntries(headers.map((h) => [h.name, h.value]));
    expect(byName['Cache-Control']).toBe('no-store');
    expect(byName['Referrer-Policy']).toBe('no-referrer');
    expect(byName['X-Robots-Tag']).toMatch(/noindex/);
    expect(meta(INTERACTIVE_ONLY_KEY, proto[method])).toBeUndefined();
  });

  it('passes the token, body and request meta to the service', async () => {
    const links = {
      publicMeta: jest.fn().mockResolvedValue({ kind: 'request' }),
      publicReveal: jest.fn().mockResolvedValue({ password: 'p' }),
      publicSubmit: jest.fn().mockResolvedValue({ ok: true }),
    };
    const c = new PublicPasswordLinksController(links as never);
    const req = { headers: { 'user-agent': 'jest' }, ip: '203.0.113.9', socket: {} } as never;
    await c.meta('tok');
    await c.reveal('tok', req);
    await c.submit('tok', { password: 'x' }, req);
    expect(links.publicMeta).toHaveBeenCalledWith('tok');
    expect(links.publicReveal).toHaveBeenCalledWith('tok', { ip: '203.0.113.9', userAgent: 'jest' });
    expect(links.publicSubmit).toHaveBeenCalledWith('tok', { password: 'x' }, { ip: '203.0.113.9', userAgent: 'jest' });
  });
});
