import type { TenantContext } from '@weavestream/shared';
import { assertTenantScope } from './tenant-scoped-models.js';

/**
 * A fake Prisma client whose calls first pass the real tenant rule, as they do
 * in PrismaService: a query the middleware would refuse fails the spec too.
 * `$transaction` callbacks get a guarded client as well. One fake has one
 * guarded client, so a spec can check which client a call was given.
 */
const guarded = new WeakMap<object, object>();

export function tenantGuarded<T extends object>(prisma: T, companyIds: string[]): T {
  const known = guarded.get(prisma);
  if (known) return known as T;
  const proxy = guard(prisma, companyIds);
  guarded.set(prisma, proxy);
  return proxy;
}

function guard<T extends object>(prisma: T, companyIds: string[]): T {
  const ctx: TenantContext = {
    userId: 'guarded', role: 'CLIENT_USER', email: 'guarded@example.com',
    allowedCompanyIds: companyIds, isSuperAdmin: false, globalAccess: null, requestId: 'spec',
  } as unknown as TenantContext;
  const guardModel = (name: string, model: object): object =>
    new Proxy(model, {
      get(target, action, self) {
        const fn: unknown = Reflect.get(target, action, self);
        if (typeof fn !== 'function' || typeof action !== 'string') return fn;
        return async (args: Record<string, unknown> = {}) => {
          assertTenantScope({ model: name[0]!.toUpperCase() + name.slice(1), action, args }, ctx);
          return fn.call(target, args) as unknown;
        };
      },
    });
  return new Proxy(prisma, {
    get(target, key, self) {
      const value: unknown = Reflect.get(target, key, self);
      if (key === '$transaction' && typeof value === 'function') {
        return (work: unknown, ...rest: unknown[]) =>
          value.call(
            target,
            typeof work === 'function' ? (tx: object) => work(tenantGuarded(tx, companyIds)) : work,
            ...rest,
          ) as unknown;
      }
      if (typeof key !== 'string' || key.startsWith('$') || !value || typeof value !== 'object') return value;
      return guardModel(key, value);
    },
  });
}
