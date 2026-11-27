import { RequestMethod } from '@nestjs/common';
import {
  HEADERS_METADATA,
  METHOD_METADATA,
  PATH_METADATA,
  VERSION_METADATA,
} from '@nestjs/common/constants.js';
import { IS_PUBLIC_KEY, SKIP_CSRF_KEY } from '../common/public.decorator.js';
import { INTERACTIVE_ONLY_KEY } from '../auth/interactive-only.decorator.js';
import { REQUIRE_PERMISSION_KEY } from '../rbac/require-permission.decorator.js';
import { VAULT_REVEAL_KEY } from '../auth/vault-reveal.decorator.js';
import {
  PasswordLinksController,
  PasswordSubmissionsController,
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
    ['lookup', 30],
    ['reveal', 10],
    ['submit', 10],
  ] as const)('%s is a public POST, throttled to %i per minute and uncacheable', (method, limit) => {
    expect(meta(IS_PUBLIC_KEY, proto[method])).toBe(true);
    // The token is in the JSON body, so every route is a POST on a fixed path.
    expect(meta(METHOD_METADATA, proto[method])).toBe(RequestMethod.POST);
    expect(meta(PATH_METADATA, proto[method])).toBe(method);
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

  it('has no route that takes the token in the path or query string (H1)', () => {
    const names = Object.getOwnPropertyNames(proto).filter((n) => n !== 'constructor');
    expect(names.sort()).toEqual(['lookup', 'reveal', 'submit']);
    for (const n of names) {
      const path = meta(PATH_METADATA, (proto as unknown as Record<string, object>)[n]!) as string;
      expect(path).not.toContain(':');
    }
  });

  it('passes the body token, fields and request meta to the service', async () => {
    const links = {
      publicMeta: jest.fn().mockResolvedValue({ kind: 'request' }),
      publicReveal: jest.fn().mockResolvedValue({ password: 'p' }),
      publicSubmit: jest.fn().mockResolvedValue({ ok: true }),
    };
    const c = new PublicPasswordLinksController(links as never);
    const req = { headers: { 'user-agent': 'jest' }, ip: '203.0.113.9', socket: {} } as never;
    await c.lookup({ token: 'tok' });
    await c.reveal({ token: 'tok' }, req);
    await c.submit({ token: 'tok', password: 'x' }, req);
    expect(links.publicMeta).toHaveBeenCalledWith('tok');
    expect(links.publicReveal).toHaveBeenCalledWith('tok', { ip: '203.0.113.9', userAgent: 'jest' });
    expect(links.publicSubmit).toHaveBeenCalledWith(
      { token: 'tok', password: 'x' },
      { ip: '203.0.113.9', userAgent: 'jest' },
    );
  });
});

describe('PasswordSubmissionsController (staff review queue)', () => {
  const proto = PasswordSubmissionsController.prototype;

  it('is versioned and nested under the company-scoped password', () => {
    expect(meta(PATH_METADATA, PasswordSubmissionsController)).toBe(
      'companies/:companyId/passwords/:id/submissions',
    );
    expect(meta(VERSION_METADATA, PasswordSubmissionsController)).toBe('1');
  });

  it.each([
    ['list', 'password.write'],
    ['reveal', 'password.reveal'],
    ['accept', 'password.write'],
    ['reject', 'password.write'],
  ] as const)('%s is authenticated, interactive-only, not public and needs %s', (method, action) => {
    expect(meta(IS_PUBLIC_KEY, proto[method])).toBeUndefined();
    expect(meta(INTERACTIVE_ONLY_KEY, proto[method])).toBe(true);
    expect(meta(REQUIRE_PERMISSION_KEY, proto[method])).toEqual({
      action,
      companyIdFrom: 'params.companyId',
    });
  });

  it('reveal is a vault reveal: throttled, uncacheable and denied to API keys', () => {
    expect(meta(VAULT_REVEAL_KEY, proto.reveal)).toBe(true);
    expect(meta('THROTTLER:LIMITglobal', proto.reveal)).toBe(30);
    expect(meta('THROTTLER:TTLglobal', proto.reveal)).toBe(60_000);
    const headers = meta(HEADERS_METADATA, proto.reveal) as Array<{ name: string; value: string }>;
    expect(headers.find((h) => h.name === 'Cache-Control')?.value).toBe('no-store');
  });

  it.each(['accept', 'reject'] as const)('%s is throttled', (method) => {
    expect(meta('THROTTLER:LIMITglobal', proto[method])).toBe(30);
  });
});
