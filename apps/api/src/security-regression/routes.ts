import { RequestMethod } from '@nestjs/common';
import { METHOD_METADATA, PATH_METADATA, ROUTE_ARGS_METADATA } from '@nestjs/common/constants';
import { Reflector } from '@nestjs/core';
import { z } from 'zod';
import { AppModule } from '../app.module.js';
import { REQUIRE_STEP_UP_KEY, type RequireStepUpMetadata } from '../auth/step-up/require-step-up.decorator.js';
import { IS_PUBLIC_KEY } from '../common/public.decorator.js';
import { REQUIRE_PERMISSION_KEY, type RequirePermissionMetadata } from '../rbac/require-permission.decorator.js';

/** Test-only: every HTTP route of `AppModule`, read from Nest metadata. */

type Ctor = { new (...args: never[]): unknown; prototype: Record<string, unknown>; name: string };

export interface Route {
  method: string;
  /** With `:params`, no leading slash, no prefix. */
  path: string;
  isPublic: boolean;
  permission?: RequirePermissionMetadata;
  schema?: z.ZodType;
  /** Present on step-up routes; `when` makes it depend on the request. */
  stepUp?: RequireStepUpMetadata;
}

async function controllersOf(root: unknown): Promise<Set<Ctor>> {
  const seen = new Set<unknown>();
  const out = new Set<Ctor>();
  const visit = async (entry: unknown): Promise<void> => {
    let mod = await entry;
    if (mod && typeof mod === 'object' && 'forwardRef' in mod) mod = (mod as { forwardRef: () => unknown }).forwardRef();
    if (!mod || seen.has(mod)) return;
    seen.add(mod);
    const dynamic = typeof mod === 'object' ? (mod as Record<string, unknown>) : null;
    const type = (dynamic ? dynamic.module : mod) as object;
    const list = (key: string) => [
      ...((Reflect.getMetadata(key, type) as unknown[] | undefined) ?? []),
      ...((dynamic?.[key] as unknown[] | undefined) ?? []),
    ];
    for (const c of list('controllers')) out.add(c as Ctor);
    for (const i of list('imports')) await visit(i);
  };
  await visit(root);
  return out;
}

const asPaths = (p: unknown): string[] => (Array.isArray(p) ? p : [p ?? '']) as string[];
const trim = (p: string) => p.replace(/^\/+|\/+$/g, '');

/** The Zod schema behind `@Body(new ZodBody(schema))`, if the handler has one. */
function bodySchema(controller: Ctor, name: string): z.ZodType | undefined {
  const args = (Reflect.getMetadata(ROUTE_ARGS_METADATA, controller, name) ?? {}) as Record<
    string,
    { data?: unknown; pipes?: unknown[] }
  >;
  for (const [key, arg] of Object.entries(args)) {
    if (!key.startsWith('3:')) continue; // RouteParamtypes.BODY
    for (const pipe of arg.pipes ?? []) {
      const schema = (pipe as { schema?: unknown } | null)?.schema;
      if (schema instanceof z.ZodType) return schema;
    }
  }
  return undefined;
}

export async function allRoutes(): Promise<Route[]> {
  const reflector = new Reflector();
  const routes: Route[] = [];
  for (const controller of await controllersOf(AppModule)) {
    // Inherited handlers are routes too, so the whole chain is walked.
    const members = new Map<string, unknown>();
    for (let proto: object | null = controller.prototype; proto && proto !== Object.prototype; ) {
      for (const [n, d] of Object.entries(Object.getOwnPropertyDescriptors(proto))) {
        if (!members.has(n)) members.set(n, d.value);
      }
      proto = Object.getPrototypeOf(proto) as object | null;
    }
    for (const [name, handler] of members) {
      if (typeof handler !== 'function') continue;
      const method = Reflect.getMetadata(METHOD_METADATA, handler) as RequestMethod | undefined;
      if (method === undefined) continue;
      const on = [handler as never, controller as never];
      for (const base of asPaths(Reflect.getMetadata(PATH_METADATA, controller))) {
        for (const sub of asPaths(Reflect.getMetadata(PATH_METADATA, handler))) {
          routes.push({
            method: method === RequestMethod.ALL ? 'POST' : RequestMethod[method]!,
            path: [trim(base), trim(sub)].filter(Boolean).join('/'),
            isPublic: reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, on) === true,
            permission: reflector.getAllAndOverride<RequirePermissionMetadata | undefined>(REQUIRE_PERMISSION_KEY, on),
            schema: bodySchema(controller, name),
            stepUp: reflector.getAllAndOverride<RequireStepUpMetadata | undefined>(REQUIRE_STEP_UP_KEY, on),
          });
        }
      }
    }
  }
  return routes;
}
