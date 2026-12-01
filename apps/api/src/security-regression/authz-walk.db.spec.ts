import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { PERMISSIONS } from '../rbac/permissions.js';
import { bootHarness, describeIfDb, leaks, type Actor, type Harness, type Res, type World } from './harness.js';
import { allRoutes, type Route } from './routes.js';

/**
 * Every route of the app, called by every kind of caller with another
 * company's ids. Routes come from Nest metadata (the method of
 * `rbac/client-access.guard.spec.ts`), so a new route is covered the day it is
 * added. All findings are collected and reported in one table at the end.
 */

// ---------------------------------------------------------------- bodies

type Js = {
  type?: string | string[];
  format?: string;
  pattern?: string;
  const?: unknown;
  enum?: unknown[];
  anyOf?: Js[];
  oneOf?: Js[];
  allOf?: Js[];
  properties?: Record<string, Js>;
  required?: string[];
  items?: Js;
  minItems?: number;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  exclusiveMinimum?: number;
};

const options = (s: Js): Js[] => (s.anyOf ?? s.oneOf ?? [s]).filter((o) => o.type !== 'null');
const isUuid = (s: Js): boolean =>
  options(s).some((o) => (o.type === 'string' && o.format === 'uuid') || (o.type === 'array' && !!o.items && isUuid(o.items)));

const TEXTS = ['sr-test', 'sr', '#336699', '0 3 * * *', '10.9.0.0/24', '10.9.0.9', 'sr.example.com', 'A1b2C3d4E5f6G7h8I9j0K1l2', '1.2.3'];

/** A value for one JSON schema node. `id` fills a uuid by its property name. */
function sample(s: Js, key: string, id: (key: string) => string, mailDomain: string): unknown {
  if (s.const !== undefined) return s.const;
  if (s.enum) return s.enum[0];
  if (s.anyOf || s.oneOf) return sample(options(s)[0] ?? {}, key, id, mailDomain);
  if (s.allOf) {
    const parts = s.allOf.map((p) => sample(p, key, id, mailDomain));
    return parts.every((p) => p && typeof p === 'object') ? Object.assign({}, ...parts) : parts[0];
  }
  switch (Array.isArray(s.type) ? s.type[0] : s.type) {
    case 'object': {
      const props = Object.entries(s.properties ?? {});
      const picked = props.filter(([k, p]) => s.required?.includes(k) || isUuid(p));
      // An all-optional update refuses `{}`: give it one harmless text field.
      if (picked.length === 0) {
        const named = props.find(([k]) => ['name', 'title', 'label', 'notes', 'reason'].includes(k)) ?? props[0];
        if (named) picked.push(named);
      }
      return Object.fromEntries(picked.map(([k, p]) => [k, sample(p, k, id, mailDomain)]));
    }
    case 'array':
      return s.items && ((s.minItems ?? 0) > 0 || isUuid(s.items)) ? [sample(s.items, key, id, mailDomain)] : [];
    case 'string': {
      if (s.format === 'uuid') return id(key);
      if (s.format === 'email') return `x-${randomUUID()}@${mailDomain}`;
      if (s.format === 'date-time') return new Date(Date.now() + 86_400_000).toISOString();
      if (s.format === 'uri' || /url$/i.test(key)) return 'https://example.com/';
      if (/password/i.test(key)) return 'Wrong-Passw0rd!x';
      if (/cidr/i.test(key)) return '10.9.0.0/24';
      const re = s.pattern ? new RegExp(s.pattern, 'u') : null;
      const fits = TEXTS.find((t) => (!re || re.test(t)) && t.length >= (s.minLength ?? 0) && t.length <= (s.maxLength ?? 1e9));
      return fits ?? 'x'.repeat(Math.max(1, s.minLength ?? 1));
    }
    case 'number':
    case 'integer':
      return s.minimum ?? (s.exclusiveMinimum ?? 0) + 1;
    case 'boolean':
      return false;
    default:
      return {};
  }
}

/** Bodies the generator cannot guess (cross-field rules, preprocess steps). */
function override(r: Route, id: (key: string) => string): unknown {
  switch (`${r.method} ${r.path}`) {
    case 'POST companies/:companyId/articles':
      return { title: 'sr-test', editorMode: 'markdown', markdownSource: 'sr-test', folderId: id('folderId') };
    case 'POST companies/:companyId/relations':
      return { sourceType: 'asset', sourceId: id('sourceId'), targetType: 'article', targetId: id('targetId'), relationType: 'sr' };
    case 'POST companies/:companyId/uploads/init':
      return { filename: 'sr.txt', mimeType: 'text/plain', sizeBytes: 4, attachedToType: 'asset', attachedToId: id('attachedToId') };
    case 'POST companies/:companyId/ipam/subnets':
      return { name: 'sr-test', cidr: '10.9.0.0/24' };
    case 'POST companies/:companyId/ipam/subnets/:id/reservations':
      return { ipAddress: '10.77.1.20', label: 'sr-test' };
    case 'POST companies/:companyId/expirations/dismissals':
      return { kind: 'password', entityId: id('passwordId'), source: 'expiry', dueAt: new Date().toISOString() };
    case 'POST companies/:companyId/domains':
      return { hostname: 'sr.example.com' };
    case 'PATCH companies/:companyId/domains/:id':
      return { checkWhois: false };
    case 'POST companies/:companyId/passwords/:id/share-links':
      return { kind: 'share' };
    default:
      return undefined;
  }
}

function jsonSchema(schema: z.ZodType): Js {
  // `z.preprocess(fn, inner)`: the JSON schema of the input is "anything".
  const def = (schema as unknown as { _zod: { def: { type: string; in?: z.ZodType; out?: z.ZodType } } })._zod.def;
  const inner = def.type === 'pipe' && def.in?._zod.def.type === 'transform' ? def.out! : schema;
  return z.toJSONSchema(inner, { io: 'input', unrepresentable: 'any' }) as Js;
}

function bodyOf(r: Route, id: (key: string) => string, mailDomain: string): unknown {
  if (r.method === 'GET') return undefined;
  if (!r.schema) return {};
  return override(r, id) ?? sample(jsonSchema(r.schema), '', id, mailDomain);
}

// ---------------------------------------------------------------- ids

/** Rows that belong to a user of company B rather than to the company. */
interface Victim {
  user: string;
  membership: string;
  apiKey: string;
  session: string;
  conversation: string;
  message: string;
}

/** The id of `w` for a route parameter, and whether that record is company data. */
function param(prev: string, name: string, w: World, v: Victim, h: Harness): { value: string; scoped: boolean; isCompany?: boolean } {
  const of = (value: string) => ({ value, scoped: true });
  const free = (value: string) => ({ value, scoped: false });
  switch (prev) {
    case 'companies':
    case 'company':
    case 'recent-companies':
      return { value: w.company, scoped: true, isCompany: true };
    case 'articles':
      return of(w.article);
    case 'by-slug':
      return of(w.articleSlug);
    case 'assets':
      return of(w.asset);
    case 'domains':
      return of(w.domain);
    case 'folders':
      return of(w.folder);
    case 'subnets':
      return of(w.subnet);
    case 'reservations':
      return of(w.reservation);
    case 'passwords':
      return of(w.password);
    case 'share-links':
      return of(w.shareLink);
    case 'submissions':
      return of(w.submission);
    case 'password-folders':
      return of(w.passwordFolder);
    case 'relations':
      return of(w.relation);
    case 'uploads':
      return of(w.upload);
    case 'photos':
      return of(w.photo);
    case 'dismissals':
      return of(w.dismissal);
    case 'alerts':
      return of(w.alert);
    case 'mappings':
      return of(w.mapping);
    case 'memberships':
      return of(v.membership);
    case 'api-keys':
      return of(v.apiKey);
    case 'sessions':
      return of(v.session);
    case 'users':
      return of(v.user);
    case 'conversations':
      return of(v.conversation);
    case 'messages':
      return of(v.message);
    // Instance-wide catalogues and rows no company owns.
    case 'layouts':
      return free(h.layout);
    case 'tags':
      return free(h.tag);
    case 'integrations':
      return free(h.integration);
    case 'versions':
    case 'tickets':
      return free('1');
    case 'resources':
      return free('items');
    default:
      return free(name.endsWith('path') ? 'x' : randomUUID());
  }
}

/** The id for a uuid in a body, by its property name. */
function bodyId(r: Route, key: string, w: World, home: World, self: string, h: Harness): string {
  if (/user|member/i.test(key)) return self;
  if (/layout/i.test(key)) return h.layout;
  if (/field/i.test(key)) return h.layoutField;
  if (/tag/i.test(key) && !/target/i.test(key)) return h.tag;
  if (/folder|parentId/i.test(key)) return /password/.test(r.path) ? w.passwordFolder : w.folder;
  if (/^parentCompany|company/i.test(key)) return w.company;
  if (/upload/i.test(key)) return w.upload;
  if (/password/i.test(key)) return w.password;
  if (/sourceId/.test(key)) return home.asset; // A relation from an own record to a foreign one.
  if (/targetId|article/i.test(key)) return w.article;
  if (/asset|attachedTo|entity|^ids?$/i.test(key)) return w.asset;
  return randomUUID();
}

// ---------------------------------------------------------------- walk

/** Own-session housekeeping: it would sign the actor out half way through. Still called anonymously (401). */
const SKIP_SELF = new Set(['POST auth/logout', 'POST me/sessions/revoke-others']);

/** Success with a foreign id is right here: they only ever remove the caller's own row. */
const OWN_ROW_ONLY = /^DELETE me\/(stars|recent-companies)\//;

/** Instance-wide routes: too destructive to let succeed, so denial is asserted by name as well. */
const INSTANCE_WIDE = [
  'PATCH settings', 'PATCH settings/ai', 'PATCH settings/email', 'PATCH settings/sso', 'PUT settings/api-keys',
  'PUT settings/password-access-policy', 'PUT settings/password-share-links', 'PUT settings/mcp-remote',
  'POST backups/configs', 'POST backups/configs/:id/run-now', 'GET backups/runs/:id/download',
  'POST export/company/:companyId', 'POST ip-rules', 'DELETE companies/:id', 'DELETE layouts/:id',
  'PUT layouts/:id/fields', 'DELETE tags/:id', 'DELETE admin/integrations/:id', 'GET audit',
];

interface Spec {
  actor: Actor;
  caps?: string[];
  /** The company the actor belongs to (or used to). */
  home: World;
  /** Whether the actor may see `home` at all. */
  access: boolean;
  /** Markers that may never be shown to this actor, whatever the request. */
  forbidden: string[];
  readonly?: boolean;
}

type Variant = 'foreign' | 'mixed-path' | 'mixed-body' | 'own' | 'own-read' | 'own-write';
interface Finding {
  route: string;
  actor: string;
  variant: Variant;
  status: number | string;
  reason: string;
}

async function pool<T>(items: T[], size: number, fn: (t: T) => Promise<void>): Promise<void> {
  const queue = [...items];
  await Promise.all(
    Array.from({ length: size }, async () => {
      for (let next = queue.shift(); next !== undefined; next = queue.shift()) await fn(next);
    }),
  );
}

/** Bodies with cross-field rules; every route here needs a capability no walk actor holds, so the guard answers first. */
const KNOWN_UNBUILDABLE = [
  'PATCH admin/integrations/:id/cloudflare/lists/:listId/entries/:entryKey',
  'PATCH settings/sso',
  'POST admin/integrations/:id/cloudflare/lists/:listId/entries',
  'POST admin/integrations/:id/custom-api/test',
  'POST admin/integrations/:id/differences/resolve-bulk',
  'POST admin/integrations/custom-api/draft-test',
  'POST alerts',
  'POST alerts/:id/test',
  'PUT layouts/:id/fields',
];

describe('route enumeration (no database)', () => {
  it('finds the routes and builds a valid body for nearly every schema', async () => {
    const routes = await allRoutes();
    expect(routes.length).toBeGreaterThan(300);
    const names = new Set(routes.map((r) => `${r.method} ${r.path}`));
    expect(INSTANCE_WIDE.filter((n) => !names.has(n))).toEqual([]);
    expect([...SKIP_SELF].filter((n) => !names.has(n))).toEqual([]);
    const withSchema = routes.filter((r) => r.schema);
    const bad = withSchema.filter((r) => !r.schema!.safeParse(bodyOf(r, () => randomUUID(), 'x.sr.example')).success);
    expect(withSchema.length).toBeGreaterThan(90);
    // A body the schema refuses only ever proves the guards, not the handler.
    expect(bad.map((r) => `${r.method} ${r.path}`).sort()).toEqual(KNOWN_UNBUILDABLE);
  });
});


/**
 * The OAuth callback is a browser navigation: a refusal redirects to a fixed page.
 * Signed in, a 403 and a rejected request share one page, so this proves the caller
 * got nothing, not which check refused.
 */
function isCallbackRefusal(path: string, res: Res, to: string): boolean {
  return path === 'admin/integrations/oauth/callback' && res.status === 302 && res.headers.get('location') === `http://localhost:3000${to}`;
}

/** Chat answers on an event stream: a refusal is an error event with nothing else. */
function isStreamRefusal(res: Res): boolean {
  const events = [...res.text.matchAll(/^event: (\w+)$/gm)].map((m) => m[1]);
  return (res.headers.get('content-type') ?? '').startsWith('text/event-stream') && events.length === 1 && events[0] === 'error';
}

describeIfDb('authorization walk (DB integration, full app)', () => {
  let h: Harness;
  let routes: Route[];
  let a: World;
  let b: World;
  let n: World;
  let victim: Victim;
  let anonymous: Actor;
  const specs: Spec[] = [];
  const violations: Finding[] = [];
  const inconclusive: Finding[] = [];
  let calls = 0;

  beforeAll(async () => {
    routes = await allRoutes();
    h = await bootHarness();
    a = await h.seed('A', true);
    b = await h.seed('B', true);
    n = await h.seed('N', false); // the same customer with its portal off

    const member = await h.createUser();
    const conversation = await h.prisma.chatConversation.create({
      data: { userId: member.id, title: b.mark, messages: { create: { role: 'USER', content: b.secret } } },
      include: { messages: true },
    });
    victim = {
      user: member.id,
      membership: await h.grant(member.id, b.company),
      apiKey: '',
      session: (await h.session('victim', member.id)).sessionId,
      conversation: conversation.id,
      message: conversation.messages[0]!.id,
    };
    await h.apiKey('victim key', member.id);
    victim.apiKey = (await h.prisma.apiKey.findFirstOrThrow({ where: { userId: member.id } })).id;

    anonymous = h.newActor('anonymous');
    const foreign = [b.mark, b.secret, b.hidden];
    const add = (actor: Actor, home: World, o: Partial<Spec> = {}) =>
      specs.push({ actor, home, access: true, forbidden: foreign, ...o });
    const own = (w: World) => [...foreign, w.mark, w.secret, w.hidden];
    const make = async (
      o: Parameters<Harness['createUser']>[0],
      w: World | null,
      role?: 'FULL' | 'READONLY',
      expiresAt?: Date,
    ) => {
      const u = await h.createUser(o);
      if (w) await h.grant(u.id, w.company, role, expiresAt);
      return u;
    };

    // The client user and the FULL operator sign in over HTTP, TOTP included.
    const client = await make({ role: 'CLIENT_USER', password: true, mfaDone: false }, a, 'READONLY');
    const full = await make({ password: true, mfaDone: false }, a, 'FULL');
    const clientOn = (await h.signIn('client user, portal on', client.email)).actor;
    const operator = (await h.signIn('operator NONE, FULL on A', full.email)).actor;
    await h.stepUp(operator);
    add(clientOn, a, { forbidden: [...foreign, a.hidden] });
    add(operator, a);

    const off = await make({ role: 'CLIENT_USER' }, n, 'READONLY');
    add(await h.session('client user, portal off', off.id, { stepUp: true }), n, { access: false, forbidden: own(n) });
    const ro = await make({}, a, 'READONLY');
    add(await h.session('operator NONE, READONLY on A', ro.id, { stepUp: true }), a, { readonly: true });
    const expired = await make({ role: 'CONTRACTOR' }, a, 'FULL', new Date(Date.now() - 60_000));
    add(await h.session('contractor, expired', expired.id, { stepUp: true }), a, { access: false, forbidden: own(a) });
    const contractor = await make({ role: 'CONTRACTOR' }, a, 'FULL', new Date(Date.now() + 86_400_000));
    add(await h.session('contractor, active', contractor.id, { stepUp: true }), a);
    const manager = await make({ capabilities: ['USER_MANAGE'] }, null);
    add(await h.session('user manager only', manager.id, { stepUp: true }), a, {
      access: false,
      caps: ['USER_MANAGE'],
      forbidden: own(a),
    });
    add(await h.apiKey('read-only API key of the FULL operator', full.id), a);
    // The product refuses to mint one; a row from before that rule must not work either.
    add(await h.apiKey('client user API key', client.id), a, { access: false, forbidden: own(a) });
  }, 120_000);

  afterAll(async () => {
    await h?.close();
  }, 60_000);

  /** Every row of a company, as JSON text per table. */
  async function rowsOf(companyId: string): Promise<Map<string, string[]>> {
    const tables = await h.prisma.$queryRawUnsafe<{ t: string }[]>(
      `SELECT c.table_name AS t FROM information_schema.columns c
         JOIN information_schema.tables b ON b.table_schema = c.table_schema AND b.table_name = c.table_name AND b.table_type = 'BASE TABLE'
        WHERE c.table_schema = current_schema() AND c.column_name = 'company_id' AND c.data_type = 'uuid' AND c.table_name <> 'audit_log'
        ORDER BY 1`,
    );
    const out = new Map<string, string[]>();
    const read = async (name: string, where: string, id: string) =>
      out.set(
        name,
        (
          await h.prisma.$queryRawUnsafe<{ r: string }[]>(
            `SELECT (to_jsonb(x) - 'last_used_at' - 'last_login_at')::text AS r FROM "${name}" x WHERE ${where} ORDER BY 1`,
            id,
          )
        ).map((x) => x.r),
      );
    for (const { t } of tables) await read(t, 'company_id = $1::uuid', companyId);
    await read('companies', 'id = $1::uuid', companyId);
    return out;
  }

  async function victimRows(): Promise<Map<string, string[]>> {
    const out = await rowsOf(b.company);
    for (const [t, col] of [['users', 'id'], ['sessions', 'user_id'], ['api_keys', 'user_id'], ['chat_conversations', 'user_id']]) {
      const rows = await h.prisma.$queryRawUnsafe<{ r: string }[]>(
        `SELECT (to_jsonb(x) - 'last_used_at' - 'last_login_at')::text AS r FROM "${t}" x WHERE ${col} = $1::uuid ORDER BY 1`,
        victim.user,
      );
      out.set(`${t} (B member)`, rows.map((x) => x.r));
    }
    return out;
  }

  /** One route as one actor, in one variant; a variant that does not apply is skipped. */
  async function hit(s: Spec, r: Route, variant: Variant): Promise<void> {
    const name = `${r.method} ${r.path}`;
    const find = (list: Finding[], status: number | string, reason: string) =>
      list.push({ route: name, actor: s.actor.name, variant, status, reason });
    const companyWorld = variant === 'foreign' ? b : s.home;
    const childWorld = variant === 'foreign' || variant === 'mixed-path' ? b : s.home;
    const bodyWorld = variant === 'foreign' || variant === 'mixed-body' ? b : s.home;

    let scoped = false;
    let foreignChild = false;
    const segments = r.path.split('/');
    const path = `/${segments
      .map((seg, i) => {
        if (!/^[:*]/.test(seg)) return seg;
        const prev = [...segments.slice(0, i)].reverse().find((x) => !x.startsWith(':')) ?? '';
        const probe = param(prev, seg, companyWorld, victim, h);
        const p = probe.isCompany ? probe : param(prev, seg, childWorld, victim, h);
        if (p.scoped) scoped = true;
        if (p.scoped && !p.isCompany) foreignChild = true;
        return encodeURIComponent(p.value);
      })
      .join('/')}`;
    const hasCompany = /(^|\/)(companies|company)\/:/.test(r.path);
    if (variant === 'mixed-path' && !(hasCompany && foreignChild)) return;
    if (variant.startsWith('own') && !hasCompany) return;

    const body = bodyOf(r, (key) => bodyId(r, key, bodyWorld, s.home, s.actor.userId, h), `${h.run}.sr.example`);
    const sendsForeign = body !== undefined && Object.values(b).some((id) => id.length === 36 && JSON.stringify(body).includes(id));
    if (variant === 'mixed-body' && !sendsForeign) return;

    const rule = r.permission && PERMISSIONS[r.permission.action];
    const lacksCap = !!rule?.requiredCapability && !s.caps?.includes(rule.requiredCapability);
    const userAdmin = r.permission?.action === 'user.manage' && !lacksCap;
    // Within the granted authority: `privilege.db.spec.ts` covers its limits.
    if (userAdmin && r.method !== 'GET') return;
    if (variant === 'own-write' && !(rule?.scope === 'company' && !rule.allowReadonly && !rule.requiredCapability)) return;
    if (variant === 'own-read' && r.method !== 'GET') return;

    const queries = r.method === 'GET'
      ? ['', `?q=${b.word}&companyId=${companyWorld.company}&attachedToType=asset&attachedToId=${childWorld.asset}&limit=100`]
      : [''];
    for (const query of queries) {
      let res: Res;
      calls += 1;
      try {
        res = await s.actor.call(r.method, path + query, { body });
      } catch (err) {
        find(inconclusive, 'none', `no answer (${(err as Error).name})`);
        continue;
      }
      const found = leaks(res.text + JSON.stringify([...res.headers]), s.forbidden);
      if (found.length > 0) find(violations, res.status, `body contains ${found.join(', ')}`);
      const ok = res.status >= 200 && res.status < 300 && !isStreamRefusal(res);
      const denies = scoped && variant !== 'own-read' && variant !== 'mixed-body' && !OWN_ROW_ONLY.test(name) && !userAdmin;
      if (ok && denies) find(violations, res.status, 'success on a record the actor may not reach');
      if (variant === 'foreign' && lacksCap && ![403, 429].includes(res.status) && !isCallbackRefusal(r.path, res, '/admin/integrations?oauth=failed')) {
        find(violations, res.status, `needs ${rule!.requiredCapability}, expected 403`);
      }
      if (variant === 'own-write' && ![403, 429].includes(res.status)) {
        find(violations, res.status, 'write with READONLY access, expected 403');
      }
      if (res.status === 429 || res.status >= 500 || (res.status === 400 && (denies || r.method !== 'GET'))) {
        find(inconclusive, res.status, String(res.json?.detail ?? res.json?.error ?? '').slice(0, 60));
      }
      if (res.status === 401 && name !== 'POST me/change-password' && s.actor.name !== 'client user API key') {
        find(inconclusive, 401, 'session not accepted');
      }
    }
  }

  function diff(before: Map<string, string[]>, after: Map<string, string[]>): string[] {
    const out: string[] = [];
    for (const [t, rows] of after) {
      const old = new Set(before.get(t) ?? []);
      const now = new Set(rows);
      const gone = [...old].filter((r) => !now.has(r)).length;
      const fresh = rows.filter((r) => !old.has(r)).length;
      if (gone || fresh) out.push(`${t}: ${gone} row(s) changed or removed, ${fresh} new or changed`);
    }
    return out;
  }

  it('anonymous callers get 401 everywhere that is not public, and no company data anywhere', async () => {
    const everything = [a, b, n].flatMap((w) => [w.mark, w.secret, w.hidden]);
    const found: Finding[] = [];
    await pool(routes, 8, async (r) => {
      const path = `/${r.path.split('/').map((seg, i, all) => {
        if (!/^[:*]/.test(seg)) return seg;
        const prev = [...all.slice(0, i)].reverse().find((x) => !x.startsWith(':')) ?? '';
        return encodeURIComponent(param(prev, seg, b, victim, h).value);
      }).join('/')}`;
      const body = bodyOf(r, (key) => bodyId(r, key, b, b, victim.user, h), `${h.run}.sr.example`);
      const res = await anonymous.call(r.method, path, { body });
      calls += 1;
      const row = { route: `${r.method} ${r.path}`, actor: 'anonymous', variant: 'foreign' as const, status: res.status };
      if (!r.isPublic && res.status !== 401 && !isCallbackRefusal(r.path, res, '/login')) found.push({ ...row, reason: 'expected 401' });
      const leaked = leaks(res.text, everything);
      if (leaked.length > 0) found.push({ ...row, reason: `body contains ${leaked.join(', ')}` });
    });
    expect(table(found)).toBe('');
  }, 60_000);

  it('no caller reaches, sees or changes data of another company', async () => {
    const changed: Finding[] = [];
    const references = new Set<string>();
    const foreignIds = Object.values(b).filter((v) => v.length === 36);
    for (const s of specs) {
      const before = await victimRows();
      const variants: Variant[] = ['foreign', 'mixed-path', 'mixed-body'];
      if (!s.access) variants.push('own');
      else if (s.actor.name.startsWith('client user')) variants.push('own-read');
      if (s.readonly) variants.push('own-write');
      for (const variant of variants) {
        const todo = routes.filter((r) => !r.isPublic && !SKIP_SELF.has(`${r.method} ${r.path}`));
        await pool(todo, 6, (r) => hit(s, r, variant));
      }
      const row = { route: '(database)', actor: s.actor.name, variant: 'foreign' as const, status: '-' };
      for (const d of diff(before, await victimRows())) changed.push({ ...row, reason: `B rows: ${d}` });
      // A row of the actor's own company that now names a record of B.
      for (const [t, rows] of await rowsOf(s.home.company)) {
        for (const id of foreignIds) {
          if (rows.some((r) => r.includes(id)) && !references.has(`${t} ${id}`)) {
            references.add(`${t} ${id}`);
            const kind = Object.entries(b).find(([, v]) => v === id)![0];
            changed.push({ ...row, variant: 'mixed-body', reason: `${t} of the own company now references a B ${kind}` });
          }
        }
      }
      // A dead session would make every later 401 or 403 meaningless.
      const alive = (await s.actor.call('GET', '/auth/me')).status;
      if (alive !== 200 && s.actor.name !== 'client user API key') {
        changed.push({ ...row, status: alive, reason: 'the actor lost its own sign-in during the walk: results are not proof' });
      }
    }
    const all = [...violations, ...changed];
    const grouped = new Map<string, number>();
    for (const i of inconclusive) {
      const k = `${i.route} [${i.variant}] ${i.status} ${i.reason}`;
      grouped.set(k, (grouped.get(k) ?? 0) + 1);
    }
    process.stdout.write(
      `authz walk: ${calls} requests, ${routes.length} routes, ${specs.length + 1} actors, ${all.length} violations, ` +
        `${inconclusive.length} INCONCLUSIVE (not a pass):\n` +
        [...grouped].sort().map(([k, c]) => `  ${k} x${c}`).join('\n') + '\n',
    );
    expect(table(all)).toBe('');
  }, 240_000);

  it('instance-wide routes refuse every one of these callers', async () => {
    const found: Finding[] = [];
    for (const s of [...specs, { actor: anonymous } as Spec]) {
      for (const name of INSTANCE_WIDE) {
        const [method, path] = name.split(' ') as [string, string];
        const url = `/${path.replace(/:companyId|companies\/:id/, (m) => (m.startsWith(':') ? b.company : `companies/${b.company}`)).replace(/:id/g, randomUUID())}`;
        const { status } = await s.actor.call(method, url, { body: {} });
        if (![401, 403].includes(status)) {
          found.push({ route: name, actor: s.actor.name, variant: 'foreign', status, reason: 'expected 401 or 403' });
        }
      }
    }
    expect(table(found)).toBe('');
  }, 60_000);

  it('no request left the process', () => {
    expect(h.outbound).toEqual([]);
    expect(h.canary.hits).toEqual([]);
  });

  function table(rows: Finding[]): string {
    const unique = [...new Map(rows.map((r) => [JSON.stringify(r), r])).values()];
    return unique
      .map((r) => `${r.route} | ${r.actor} | ${r.variant} | ${r.status} | ${r.reason}`)
      .sort()
      .join('\n');
  }
});
