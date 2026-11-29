import { ForbiddenException, RequestMethod } from '@nestjs/common';
import { METHOD_METADATA, PATH_METADATA } from '@nestjs/common/constants';
import { APP_GUARD, Reflector } from '@nestjs/core';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { AppModule } from '../app.module.js';
import { AuthGuard } from '../auth/guards/auth.guard.js';
import { IS_PUBLIC_KEY } from '../common/public.decorator.js';
import { ClientAccessGuard } from './client-access.guard.js';
import { ClientAllowed, CLIENT_ALLOWED_KEY } from './client-allowed.decorator.js';
import { AuthedOnly } from './require-permission.decorator.js';

/**
 * Every route a CLIENT_USER may call. Anything not listed is refused to them.
 * Adding a line here opens a route to people outside the organisation: the
 * handler must read through the client visibility rules first.
 */
const CLIENT_ALLOWED_ROUTES = [
  'GET auth/me',
  'GET auth/sso/step-up',
  'GET auth/step-up',
  'GET companies',
  'GET companies/:companyId/articles',
  'GET companies/:companyId/articles/:id',
  'GET companies/:companyId/articles/by-slug/:slug',
  'GET companies/:companyId/assets',
  'GET companies/:companyId/assets/:id',
  'GET companies/:companyId/assets/counts-by-layout',
  'GET companies/:companyId/domains',
  'GET companies/:companyId/domains/:id',
  'GET companies/:companyId/folders',
  'GET companies/:companyId/folders/:id',
  'GET companies/:companyId/folders/tree',
  'GET companies/:companyId/password-folders',
  'GET companies/:companyId/passwords',
  'GET companies/:companyId/passwords/:id',
  'GET companies/:companyId/photos',
  'GET companies/:companyId/uploads',
  'GET companies/:companyId/uploads/:id',
  'GET companies/:companyId/uploads/:id/download',
  'GET companies/:companyId/uploads/:id/image',
  'GET companies/:companyId/uploads/:id/thumbnail',
  'GET companies/:id',
  'GET layouts',
  'GET layouts/:id',
  'GET me',
  'GET me/recent-companies',
  'GET me/sessions',
  'GET search',
  'GET settings',
  'PATCH me',
  'PATCH me/preferences',
  'POST auth/logout',
  'POST auth/mfa/enroll',
  'POST auth/step-up/verify',
  'POST companies/:companyId/passwords/:id/reveal',
  'POST companies/:companyId/passwords/:id/totp',
  'POST me/change-password',
  'POST me/mfa/backup-codes/regenerate',
  'POST me/sessions/revoke-others',
  'PUT me/recent-companies/:id',
];

/** Routes with no signed-in user at all. A new one must be reviewed here. */
const PUBLIC_ROUTES = [
  // The OAuth provider (not a Nest handler behind this route) and the MCP
  // endpoint authenticate tokens themselves and refuse client users: see
  // `oauth-provider.service.spec.ts` and `mcp-access-token.guard.spec.ts`.
  'ALL mcp',
  'ALL oauth/*path',
  'GET auth/invite/:token',
  'GET auth/sso/callback',
  'GET auth/sso/config',
  'GET auth/sso/login',
  'GET health',
  'GET ip-rules/active',
  'GET mcp/resource-metadata',
  'GET oauth-consent/:uid',
  'POST auth/accept-invite',
  'POST auth/csrf',
  'POST auth/login',
  'POST auth/mfa/verify',
  'POST auth/refresh',
  'POST ip-rules/blocked-report',
  'POST mcp',
  'POST public/password-links/lookup',
  'POST public/password-links/reveal',
  'POST public/password-links/submit',
  'POST public/ui-prefs',
];

type Ctor = { new (...args: never[]): unknown; prototype: Record<string, unknown> };
interface Route {
  name: string;
  controller: Ctor;
  handler: object;
  isPublic: boolean;
  clientAllowed: boolean;
}

async function controllersOf(root: unknown): Promise<Set<Ctor>> {
  const seen = new Set<unknown>();
  const out = new Set<Ctor>();
  const visit = async (entry: unknown): Promise<void> => {
    let mod = await entry;
    if (mod && typeof mod === 'object' && 'forwardRef' in mod) {
      mod = (mod as { forwardRef: () => unknown }).forwardRef();
    }
    if (!mod || seen.has(mod)) return;
    seen.add(mod);
    const dynamic = typeof mod === 'object' ? (mod as Record<string, unknown>) : null;
    const type = dynamic ? dynamic.module : mod;
    for (const c of [
      ...((Reflect.getMetadata('controllers', type as object) as Ctor[] | undefined) ?? []),
      ...((dynamic?.controllers as Ctor[] | undefined) ?? []),
    ]) {
      out.add(c);
    }
    for (const i of [
      ...((Reflect.getMetadata('imports', type as object) as unknown[] | undefined) ?? []),
      ...((dynamic?.imports as unknown[] | undefined) ?? []),
    ]) {
      await visit(i);
    }
  };
  await visit(root);
  return out;
}

const asPaths = (p: unknown): string[] => (Array.isArray(p) ? p : [p ?? '']) as string[];
const trim = (p: string) => p.replace(/^\/+|\/+$/g, '');

async function allRoutes(): Promise<Route[]> {
  const reflector = new Reflector();
  const routes: Route[] = [];
  for (const controller of await controllersOf(AppModule)) {
    // Inherited handlers are routes too, so the whole chain is walked.
    const members = new Map<string, unknown>();
    for (
      let proto: object | null = controller.prototype;
      proto && proto !== Object.prototype;
      proto = Object.getPrototypeOf(proto) as object | null
    ) {
      for (const [n, d] of Object.entries(Object.getOwnPropertyDescriptors(proto))) {
        if (!members.has(n)) members.set(n, d.value);
      }
    }
    for (const handler of members.values()) {
      if (typeof handler !== 'function') continue;
      const method = Reflect.getMetadata(METHOD_METADATA, handler) as RequestMethod | undefined;
      if (method === undefined) continue;
      for (const base of asPaths(Reflect.getMetadata(PATH_METADATA, controller))) {
        for (const sub of asPaths(Reflect.getMetadata(PATH_METADATA, handler))) {
          routes.push({
            name: `${RequestMethod[method]} ${[trim(base), trim(sub)].filter(Boolean).join('/')}`,
            controller,
            handler,
            isPublic:
              reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [handler as never, controller as never]) ===
              true,
            clientAllowed: Reflect.getMetadata(CLIENT_ALLOWED_KEY, handler) === true,
          });
        }
      }
    }
  }
  return routes;
}

function ctx(controller: unknown, handler: unknown, user: unknown) {
  return {
    switchToHttp: () => ({ getRequest: () => ({ user }) }),
    getHandler: () => handler,
    getClass: () => controller,
  } as never;
}

const guard = new ClientAccessGuard(new Reflector());
const client = { id: 'u-1', role: 'CLIENT_USER' };

describe('client route allow list', () => {
  let routes: Route[];
  beforeAll(async () => {
    routes = await allRoutes();
  });

  it('finds every controller in the source tree', () => {
    const walk = (dir: string): string[] =>
      readdirSync(dir).flatMap((f) => {
        const p = join(dir, f);
        return statSync(p).isDirectory() ? walk(p) : [p];
      });
    const declared = walk(join(__dirname, '..'))
      .filter((f) => f.endsWith('.ts') && !f.endsWith('.spec.ts'))
      .flatMap((f) => {
        const source = readFileSync(f, 'utf8');
        return [...source.matchAll(/^@Controller\([\s\S]*?^export class (\w+)/gm)].map((m) => m[1]);
      });
    const registered = new Set(routes.map((r) => (r.controller as unknown as { name: string }).name));
    expect(declared.length).toBeGreaterThan(40);
    expect(declared.filter((c) => !registered.has(c!))).toEqual([]);
    expect(routes.length).toBeGreaterThan(250);
  });

  it('allows exactly the written list', () => {
    expect([...new Set(routes.filter((r) => r.clientAllowed).map((r) => r.name))].sort()).toEqual(
      [...CLIENT_ALLOWED_ROUTES].sort(),
    );
  });

  it('leaves exactly the written list public', () => {
    expect([...new Set(routes.filter((r) => r.isPublic).map((r) => r.name))].sort()).toEqual(
      [...PUBLIC_ROUTES].sort(),
    );
  });

  it('never marks a public route as client-allowed', () => {
    expect(routes.filter((r) => r.isPublic && r.clientAllowed).map((r) => r.name)).toEqual([]);
  });

  it('refuses a client user on every other route', () => {
    const open: string[] = [];
    for (const r of routes) {
      if (r.isPublic || r.clientAllowed) continue;
      try {
        guard.canActivate(ctx(r.controller, r.handler, client));
        open.push(r.name);
      } catch (err) {
        expect(err).toBeInstanceOf(ForbiddenException);
      }
    }
    expect(open).toEqual([]);
  });

  // Named, so a rename cannot drop one of these out of the enumeration unseen.
  it.each([
    'GET settings/sso',
    'PATCH settings/sso',
    'POST settings/sso/test',
    'GET auth/sso/link',
    'DELETE auth/sso/link',
    'GET auth/sso/link/status',
    'GET companies/:companyId/assets/:id/versions',
    'GET companies/:companyId/assets/:id/versions/:version',
    'POST companies/:companyId/assets/:id/versions/:version/restore',
    'POST companies/:companyId/assets/:id/versions/redact',
    'GET companies/:companyId/assets/export',
    'POST export/company/:companyId',
    'GET export/job/:jobId',
    'GET export/job/:jobId/download',
    'GET alerts',
    'GET alerts/:id',
    'POST alerts/:id/test',
  ])('%s exists and is closed to a client user', (name) => {
    const found = routes.filter((r) => r.name === name);
    expect(found).toHaveLength(1);
    const { controller, handler, isPublic } = found[0]!;
    expect(isPublic).toBe(false);
    expect(() => guard.canActivate(ctx(controller, handler, client))).toThrow(ForbiddenException);
  });

  it('refuses an API key or AI connection of a client user on every non-public route', () => {
    for (const marker of [{ apiKeyId: 'k-1' }, { mcpConnectionId: 'c-1' }]) {
      const open = routes.filter((r) => {
        if (r.isPublic) return false;
        try {
          return guard.canActivate(ctx(r.controller, r.handler, { ...client, ...marker }));
        } catch {
          return false;
        }
      });
      expect(open.map((r) => r.name)).toEqual([]);
    }
  });

  it('runs globally, after authentication', () => {
    const guards = (
      Reflect.getMetadata('providers', AppModule) as Array<{ provide?: unknown; useClass?: unknown }>
    )
      .filter((p) => p.provide === APP_GUARD)
      .map((p) => p.useClass);
    expect(guards.indexOf(ClientAccessGuard)).toBeGreaterThan(guards.indexOf(AuthGuard));
  });

  it('main.ts mounts no request handler outside the Nest router', () => {
    const source = readFileSync(join(__dirname, '..', 'main.ts'), 'utf8');
    const mounted = [...source.matchAll(/\bapp\.use\(\s*(\w+)/g)].map((m) => m[1]);
    expect(mounted).toEqual(['helmet', 'cookieParser', 'compression', 'articleWriteBodyParser']);
    expect(source.match(/getInstance\(\)\.\w+/g)).toBeNull();
    expect(source.match(/app\.(get|post|put|patch|delete|all)\(['"`]/g)).toBeNull();
  });
});

describe('ClientAccessGuard', () => {
  @ClientAllowed()
  class ClassMarked {
    open(): void {}
  }
  class Plain {
    @ClientAllowed()
    allowed(): void {}
    @AuthedOnly()
    authedOnly(): void {}
    bare(): void {}
  }
  const p = Plain.prototype;

  it('lets a client user through a marked route only', () => {
    expect(guard.canActivate(ctx(Plain, p.allowed, client))).toBe(true);
    expect(() => guard.canActivate(ctx(Plain, p.bare, client))).toThrow(ForbiddenException);
    expect(() => guard.canActivate(ctx(Plain, p.authedOnly, client))).toThrow(ForbiddenException);
  });

  it('ignores a marker on the class, so a new handler is never opened by accident', () => {
    expect(() =>
      guard.canActivate(ctx(ClassMarked, ClassMarked.prototype.open, client)),
    ).toThrow(ForbiddenException);
  });

  it.each(['SUPER_ADMIN', 'OPERATOR', 'CONTRACTOR'])('does not restrict %s', (role) => {
    expect(guard.canActivate(ctx(Plain, p.bare, { id: 'u', role }))).toBe(true);
  });

  it.each([undefined, null, '', 'client_user', 'PARTNER'])('refuses the unknown role %p', (role) => {
    expect(() => guard.canActivate(ctx(Plain, p.bare, { id: 'u', role }))).toThrow(ForbiddenException);
    expect(() => guard.canActivate(ctx(Plain, p.allowed, { id: 'u', role }))).toThrow(
      ForbiddenException,
    );
  });

  it('refuses a request with no user on a non-public route', () => {
    expect(() => guard.canActivate(ctx(Plain, p.allowed, undefined))).toThrow(ForbiddenException);
  });
});
