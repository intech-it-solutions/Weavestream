import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { Socket, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ValidationPipe, VersioningType } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import type { GlobalAccess, MembershipRole, PlatformCapability, UserRole } from '@weavestream/shared';
import cookieParser from 'cookie-parser';
import { authenticator } from 'otplib';
import { AppModule } from '../app.module.js';
import { ApiKeyService } from '../auth/api-key.service.js';
import { AuthService } from '../auth/auth.service.js';
import { cookieNames } from '../auth/cookies.js';
import { CsrfService } from '../auth/csrf.service.js';
import { PasswordService } from '../auth/password.service.js';
import { StepUpService } from '../auth/step-up/step-up.service.js';
import { articleWriteBodyParser } from '../common/article-body-limit.js';
import {
  configureEgressGuard,
  resetEgressGuardForTests,
  setDefaultFetchForTests,
  setDefaultResolveForTests,
} from '../common/egress/safe-fetch.js';
import { EnvService } from '../config/env.service.js';
import {
  SecretEncryptionService,
  passwordSubmissionAad,
  passwordVaultAad,
} from '../crypto/secret-encryption.service.js';
import { EmailService } from '../email/email.service.js';
import { MCP_INTERNAL_ORIGIN } from '../mcp/internal-tool-api.js';
import { PasswordLinksService } from '../passwords/password-links.service.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { SearchIndexService } from '../search/search-index.service.js';
import { SettingsService } from '../settings/settings.service.js';
import { LocalStorageService } from '../storage/local-storage.service.js';

/**
 * Test-only helper of the security regression specs: the real `AppModule`
 * (real guards, interceptors, filters and audit log) over loopback, with made
 * up data for each company. Nothing may leave the process: `safeFetch`, the
 * global `fetch`, raw sockets and mail are stubbed and recorded.
 *
 * Opt-in via `WEAVESTREAM_RUN_DB_INTEGRATION_TESTS=1`, like every DB spec.
 */
export const describeIfDb =
  process.env.WEAVESTREAM_RUN_DB_INTEGRATION_TESTS === '1' ? describe : describe.skip;

export const PASSWORD = 'Harness-Passw0rd!x';

export interface Res {
  status: number;
  text: string;
  json: any;
  headers: Headers;
}

export interface CallOpts {
  body?: unknown;
  /** Sent as is, with this content type, instead of a JSON `body`. */
  raw?: { data: string | Uint8Array; type: string };
  headers?: Record<string, string>;
  /** Override or drop (null) the CSRF header of a cookie actor. */
  csrf?: string | null;
}

const realFetch = globalThis.fetch;
const realConnect = Socket.prototype.connect;

/** One caller: a browser (cookie jar) or an API key, on its own address. */
export class Actor {
  readonly jar = new Map<string, string>();
  bearer?: string;
  userId = '';
  sessionId = '';
  constructor(
    readonly name: string,
    readonly ip: string,
    private readonly base: () => string,
  ) {}

  /** `path` starts with `/`; `/api/v1` is added except for the health routes. */
  async call(method: string, path: string, o: CallOpts = {}): Promise<Res> {
    const url = `${this.base()}${/^\/health(\/|$)/.test(path) ? '' : '/api/v1'}${path}`;
    const headers: Record<string, string> = { 'x-forwarded-for': this.ip, 'user-agent': 'sr-harness' };
    if (this.bearer) headers.authorization = `Bearer ${this.bearer}`;
    if (this.jar.size > 0) headers.cookie = [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ');
    const csrf = o.csrf === undefined ? this.jar.get('ws_csrf') : o.csrf;
    if (csrf) headers['x-csrf-token'] = decodeURIComponent(csrf);
    let body: string | Uint8Array | undefined;
    if (o.raw) {
      headers['content-type'] = o.raw.type;
      body = o.raw.data;
    } else if (o.body !== undefined) {
      headers['content-type'] = 'application/json';
      body = JSON.stringify(o.body);
    }
    const res = await realFetch(url, {
      method,
      redirect: 'manual',
      headers: { ...headers, ...o.headers },
      signal: AbortSignal.timeout(20_000),
      ...(body === undefined || method === 'GET' ? {} : { body: body as RequestInit['body'] }),
    });
    for (const c of res.headers.getSetCookie()) {
      const pair = c.split(';')[0]!;
      const at = pair.indexOf('=');
      if (at + 1 < pair.length) this.jar.set(pair.slice(0, at), pair.slice(at + 1));
      else this.jar.delete(pair.slice(0, at));
    }
    const text = await res.text();
    let json: unknown;
    try {
      json = text ? JSON.parse(text) : undefined;
    } catch {
      json = undefined; // Not JSON (a file, a redirect page): callers read `text`.
    }
    return { status: res.status, text, json, headers: res.headers };
  }
}

/** Every id of one seeded company. */
export interface World {
  tag: string;
  mark: string;
  secret: string;
  hidden: string;
  /** A word in every searchable text, safe to send: it is not a leak marker. */
  word: string;
  company: string;
  asset: string;
  hiddenAsset: string;
  article: string;
  articleSlug: string;
  hiddenArticle: string;
  folder: string;
  password: string;
  hiddenPassword: string;
  passwordFolder: string;
  shareLink: string;
  requestLink: string;
  submission: string;
  upload: string;
  photo: string;
  domain: string;
  subnet: string;
  reservation: string;
  relation: string;
  dismissal: string;
  alert: string;
  mapping: string;
}

export interface Harness {
  app: NestExpressApplication;
  prisma: PrismaService;
  run: string;
  layout: string;
  layoutField: string;
  hiddenField: string;
  tag: string;
  integration: string;
  /** Every outbound call that was attempted (and stopped). */
  outbound: string[];
  /** Answers for stubbed outbound fetches; the default is an empty 200. */
  respond: (url: string) => Response;
  /** Addresses a host name resolves to, for the egress guard. */
  resolve: (host: string) => string[];
  mails: unknown[];
  /** A loopback server nothing in the product should ever contact. */
  canary: { url: string; hits: string[] };
  newActor(name: string): Actor;
  createUser(o?: {
    role?: UserRole;
    globalAccess?: GlobalAccess;
    capabilities?: PlatformCapability[];
    password?: boolean;
    mfaDone?: boolean;
  }): Promise<{ id: string; email: string }>;
  grant(userId: string, companyId: string, role?: MembershipRole, expiresAt?: Date | null): Promise<string>;
  /** A session minted by the same service the login route uses. */
  session(name: string, userId: string, opts?: { stepUp?: boolean }): Promise<Actor>;
  /** A real sign-in: csrf, login and first TOTP enrolment, all over HTTP. */
  signIn(name: string, email: string): Promise<{ actor: Actor; secret: string }>;
  stepUp(actor: Actor): Promise<void>;
  apiKey(
    name: string,
    userId: string,
    o?: { allowWrite?: boolean; allowPasswordReveal?: boolean },
  ): Promise<Actor>;
  seed(tag: string, portal: boolean): Promise<World>;
  close(): Promise<void>;
}

const norm = (s: string) => s.toLowerCase().replace(/-/g, '_');

/** The markers `text` contains. Markers survive lower-casing and slug hyphens. */
export function leaks(text: string, markers: string[]): string[] {
  const t = norm(text);
  return markers.filter((m) => t.includes(norm(m)));
}

export function totp(secret: string, offsetSteps = 0): string {
  return authenticator.clone({ epoch: Date.now() + offsetSteps * 30_000 }).generate(secret);
}

/** `cookie-parser`'s signed cookie value, as a browser would send it back. */
export function signCookie(value: string, key: string): string {
  const mac = createHmac('sha256', key).update(value).digest('base64').replace(/=+$/, '');
  return encodeURIComponent(`s:${value}.${mac}`);
}

// These specs write attack data and lift an audit trigger: a throwaway local
// database only.
if (process.env.WEAVESTREAM_RUN_DB_INTEGRATION_TESTS === '1') {
  for (const name of ['DATABASE_URL', 'REDIS_URL']) {
    const host = new URL(process.env[name] ?? 'missing:').hostname;
    if (!['localhost', '127.0.0.1', '[::1]'].includes(host)) throw new Error(`${name} must be on this machine`);
  }
}

/** Refuse every TCP connect except loopback and the test Postgres / Redis. */
function guardSockets(outbound: string[]): void {
  const allowed = new Set(['localhost', '127.0.0.1', '::1']);
  for (const u of [process.env.DATABASE_URL, process.env.REDIS_URL]) {
    if (u) allowed.add(new URL(u).hostname.replace(/^\[|\]$/g, ''));
  }
  Socket.prototype.connect = function (this: Socket, ...args: unknown[]): Socket {
    // `net` also calls this with its own normalised `[options, callback]`.
    const first = Array.isArray(args[0]) ? (args[0] as unknown[])[0] : args[0];
    const opts = typeof first === 'object' && first ? (first as { host?: string; path?: string }) : null;
    const host = opts ? opts.host : typeof args[1] === 'string' ? args[1] : undefined;
    if (!opts?.path && host !== undefined && !allowed.has(host)) {
      outbound.push(`socket ${host}`);
      process.nextTick(() => this.destroy(new Error('outbound connection blocked by the test harness')));
      return this;
    }
    return (realConnect as (...a: unknown[]) => Socket).apply(this, args);
  } as typeof Socket.prototype.connect;
}

let ipSeq = 0;

export async function bootHarness(extraEnv: Record<string, string> = {}): Promise<Harness> {
  const run = randomBytes(4).toString('hex');
  const files = mkdtempSync(join(tmpdir(), 'ws-sr-'));
  const key = () => randomBytes(32).toString('base64');
  // Throwaway values throughout: these specs must not depend on a local env
  // file. Jest gives each spec file its own `process.env` copy.
  for (const k of Object.keys(process.env)) if (k.startsWith('SSO_')) delete process.env[k];
  Object.assign(process.env, {
    APP_URL: 'http://localhost:3000',
    API_URL: 'http://localhost:3000/api',
    JWT_SIGNING_KEY: key(),
    MFA_ENCRYPTION_KEY: key(),
    COOKIE_SIGNING_KEY: key(),
    CSRF_SIGNING_KEY: key(),
    PASSWORD_ENCRYPTION_KEY: key(),
    INTEGRATION_SECRET_KEY: key(),
    SMTP_SECRET_KEY: key(),
    FILE_STORAGE_DIR: join(files, 'files'),
    BACKUP_STORAGE_DIR: join(files, 'backup'),
    // Throttles stay on, but the walk sends more than the default per minute.
    GLOBAL_RATE_LIMIT_PER_MIN: '10000',
    // Above LOCKOUT_MAX_FAILURES, so the lockout is what stops the guesses.
    AUTH_RATE_LIMIT_PER_MIN: '50',
    LOCKOUT_MAX_FAILURES: '5',
    EGRESS_ALLOW_PRIVATE_NETWORKS: 'false',
    EGRESS_ALLOWED_PRIVATE_CIDRS: '',
    INTEGRATION_HTTP_MAX_RETRIES: '0',
    ...extraEnv,
  });

  const outbound: string[] = [];
  const canaryHits: string[] = [];
  const canary = createServer((req, res) => {
    canaryHits.push(req.url ?? '');
    res.end('{}');
  });
  await new Promise<void>((ok) => canary.listen(0, '127.0.0.1', ok));

  let base = '';
  let app: NestExpressApplication | undefined;
  const userIds: string[] = [];
  const companyIds: string[] = [];
  const mails: unknown[] = [];
  const h = {
    run,
    outbound,
    mails,
    respond: () => new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }),
    resolve: () => ['93.184.216.34'],
    canary: { url: `http://127.0.0.1:${(canary.address() as AddressInfo).port}`, hits: canaryHits },
  } as unknown as Harness;

  const stub = (async (input: string | URL | Request) => {
    const url = input instanceof Request ? input.url : String(input);
    outbound.push(`fetch ${url}`);
    return h.respond(url);
  }) as typeof fetch;
  setDefaultFetchForTests(stub);
  setDefaultResolveForTests(async (host) => h.resolve(host));
  // The app's own calls to the global fetch; `Actor.call` uses the real one.
  globalThis.fetch = stub;
  guardSockets(outbound);

  const restore = async () => {
    await app?.close();
    globalThis.fetch = realFetch;
    Socket.prototype.connect = realConnect;
    resetEgressGuardForTests();
    await new Promise((ok) => canary.close(ok));
    rmSync(files, { recursive: true, force: true });
  };

  try {
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(MCP_INTERNAL_ORIGIN)
      .useValue('http://127.0.0.1:1') // no internal listener: the MCP spec covers it
      .compile();
    app = moduleRef.createNestApplication<NestExpressApplication>({ logger: false });
    const { values } = app.get(EnvService);
    configureEgressGuard({ allowPrivateNetworks: false, allowedPrivateCidrs: '' });
    // The parts of `main.ts` the request path depends on.
    app.set('trust proxy', ['loopback', 'linklocal', 'uniquelocal']);
    app.set('query parser', 'simple');
    app.use(cookieParser(values.COOKIE_SIGNING_KEY));
    const names = cookieNames(app.get(EnvService));
    const keys = app.get(ApiKeyService, { strict: false });
    app.use(
      articleWriteBodyParser({
        credentialCookies: [names.access, names.session],
        verifyApiKey: async (token) => (await keys.verify(token)) !== null,
      }),
    );
    app.useBodyParser('json', { limit: '2mb' });
    app.useBodyParser('urlencoded', { extended: true, limit: '2mb' });
    app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true }));
    app.enableVersioning({ type: VersioningType.URI, defaultVersion: '1' });
    app.setGlobalPrefix('api', { exclude: ['health', 'health/*path'] });
    jest.spyOn(app.get(EmailService, { strict: false }), 'send').mockImplementation(async (m) => {
      mails.push(m);
    });
    // On for this app instance only; the instance settings are not touched.
    const settings = app.get(SettingsService, { strict: false });
    jest.spyOn(settings, 'apiKeysEnabled').mockResolvedValue(true);
    jest.spyOn(settings, 'passwordShareLinksEnabled').mockResolvedValue(true);
    await app.listen(0, '127.0.0.1');
    base = `http://127.0.0.1:${(app.getHttpServer().address() as AddressInfo).port}`;
  } catch (err) {
    await restore();
    throw err;
  }

  const booted = app;
  const get = <T>(t: new (...a: never[]) => T): T => booted.get(t as never, { strict: false });
  const prisma = get(PrismaService);
  const env = get(EnvService);
  const names = cookieNames(env);
  const vault = get(SecretEncryptionService);
  const storage = get(LocalStorageService);
  h.app = booted;
  h.prisma = prisma;

  h.newActor = (name) => {
    ipSeq += 1;
    // Benchmarking range (RFC 2544); the run offset avoids stale counters.
    const n = (parseInt(run.slice(0, 4), 16) + ipSeq) & 0xffff;
    return new Actor(name, `198.18.${n >> 8}.${n & 255}`, () => base);
  };

  h.createUser = async (o = {}) => {
    const role = o.role ?? 'OPERATOR';
    const email = `u-${randomUUID()}@${run}.sr.example`;
    const row = await prisma.user.create({
      data: {
        email,
        name: `sr ${run}`,
        role,
        globalAccess: role === 'OPERATOR' ? (o.globalAccess ?? 'NONE') : null,
        platformCapabilities: o.capabilities ?? [],
        passwordHash: o.password ? await get(PasswordService).hash(PASSWORD) : null,
        mfaEnforcementCompletedAt: o.mfaDone === false ? null : new Date(),
      },
    });
    userIds.push(row.id);
    return { id: row.id, email };
  };

  h.grant = async (userId, companyId, role = 'FULL', expiresAt = null) =>
    (await prisma.membership.create({ data: { userId, companyId, role, expiresAt } })).id;

  h.stepUp = async (actor) => {
    const stepUp = get(StepUpService);
    await stepUp.markVerified(actor.sessionId, await stepUp.requiredFactor(actor.userId));
  };

  h.session = async (name, userId, opts = {}) => {
    const user = await prisma.user.findUniqueOrThrow({ where: { id: userId } });
    const actor = h.newActor(name);
    const { result, sessionId } = await get(AuthService).issueSession(user, {
      ip: actor.ip,
      userAgent: 'sr-harness',
      authMethod: 'password',
      idpMfa: false,
    });
    actor.userId = userId;
    actor.sessionId = sessionId;
    actor.jar.set(names.access, signCookie(result.accessToken, env.values.COOKIE_SIGNING_KEY));
    actor.jar.set(names.session, signCookie(result.refreshToken, env.values.COOKIE_SIGNING_KEY));
    actor.jar.set('ws_csrf', encodeURIComponent(get(CsrfService).issue()));
    if (opts.stepUp) await h.stepUp(actor);
    return actor;
  };

  h.signIn = async (name, email) => {
    const actor = h.newActor(name);
    const must = async (path: string, body: unknown) => {
      const r = await actor.call('POST', path, { body });
      if (r.status !== 200) throw new Error(`${path} answered ${r.status}: ${r.text}`);
      return r;
    };
    await must('/auth/csrf', {});
    await must('/auth/login', { email, password: PASSWORD });
    const { secret } = (await must('/auth/mfa/enroll', {})).json as { secret: string };
    await must('/auth/mfa/verify', { token: totp(secret) });
    const row = await prisma.session.findFirstOrThrow({
      where: { user: { email }, revokedAt: null },
      orderBy: { createdAt: 'desc' },
    });
    actor.userId = row.userId;
    actor.sessionId = row.id;
    return { actor, secret };
  };

  h.apiKey = async (name, userId, o = {}) => {
    const actor = h.newActor(name);
    actor.userId = userId;
    actor.bearer = (await get(ApiKeyService).mint({ userId, name: `sr ${run}`, createdBy: userId, ...o })).token;
    return actor;
  };

  let owner = '';
  h.seed = async (tag, portal) => {
    const mark = `MARK_${tag}_${run}`;
    const secret = `SECRET_${tag}_${run}`;
    const hidden = `HIDDEN_${tag}_${run}`;
    const word = `zqx${tag.toLowerCase()}${run}`;
    const text = `${word} ${mark}`;
    const slug = (kind: string) => `${kind}-${tag.toLowerCase()}-${run}`;
    const by = { createdBy: owner };
    const { id: companyId } = await prisma.company.create({
      data: {
        name: `${text} company`,
        slug: slug('sr'),
        notes: text,
        quickNotes: text,
        contactName: text,
        portalEnabled: portal,
        ...by,
      },
    });
    companyIds.push(companyId);

    const asset = async (name: string, shown: boolean, values: [string, string][]) => {
      const { id } = await prisma.asset.create({
        data: {
          companyId,
          assetLayoutId: h.layout,
          name,
          visibleToClients: shown,
          ...by,
          versions: { create: { companyId, version: 1, name, changedBy: owner } },
        },
      });
      await prisma.assetFieldValue.createMany({
        data: values.map(([assetFieldId, value]) => ({ companyId, assetId: id, assetFieldId, value })),
      });
      await get(SearchIndexService).rebuildAsset(id, companyId);
      return id;
    };
    const folder = await prisma.folder.create({
      data: { companyId, name: `${text} folder`, slug: slug('f'), ...by },
    });
    const article = async (title: string, s: string, body: string, shown: boolean) => {
      const doc = {
        title,
        slug: s,
        folderId: folder.id,
        editorMode: 'markdown',
        markdownSource: body,
        contentPlaintext: body,
        visibleToClients: shown,
      };
      const version = { companyId, version: 1, ...doc, changedBy: owner };
      return (
        await prisma.article.create({
          data: { companyId, ...doc, ...by, updatedBy: owner, versions: { create: version } },
        })
      ).id;
    };
    const passwordFolder = await prisma.passwordFolder.create({
      data: { companyId, name: `${text} pw folder`, ...by },
    });
    const password = async (name: string, shown: boolean) => {
      const id = randomUUID();
      const passwordCiphertext = vault.encrypt(secret, passwordVaultAad(companyId, id, 'password'));
      const version = { companyId, version: 1, name, passwordCiphertext, changedBy: owner };
      await prisma.password.create({
        data: {
          id,
          companyId,
          folderId: passwordFolder.id,
          name,
          username: `${mark}_user`,
          passwordCiphertext,
          notesCiphertext: vault.encrypt(`${secret} notes`, passwordVaultAad(companyId, id, 'notes')),
          visibleToClients: shown,
          createdBy: owner,
          updatedBy: owner,
          versions: { create: version },
        },
      });
      return id;
    };
    const assetId = await asset(`${text} asset`, true, [
      [h.layoutField, `${text} asset`],
      [h.hiddenField, `${hidden} field`],
    ]);
    const articleId = await article(`${text} article`, slug('art'), `${text} body`, true);
    const passwordId = await password(`${text} password`, true);
    const link = async (kind: 'SHARE' | 'REQUEST') =>
      (
        await prisma.passwordShareLink.create({
          data: {
            companyId,
            passwordId,
            kind,
            tokenHash: PasswordLinksService.hashToken(randomBytes(32).toString('base64url')),
            fields: kind === 'REQUEST' ? ['password'] : [],
            message: mark,
            expiresAt: new Date(Date.now() + 3_600_000),
            createdById: owner,
          },
        })
      ).id;
    const shareLink = await link('SHARE');
    const requestLink = await link('REQUEST');
    const submission = randomUUID();
    await prisma.passwordLinkSubmission.create({
      data: {
        id: submission,
        companyId,
        passwordId,
        linkId: requestLink,
        fields: ['password'],
        passwordCiphertext: vault.encrypt(secret, passwordSubmissionAad(companyId, submission, 'password')),
      },
    });
    const upload = async (isImage: boolean) => {
      const id = randomUUID();
      const filename = `${mark}.${isImage ? 'png' : 'txt'}`;
      const storageKey = storage.uploadKey(companyId, id, filename);
      const bytes = Buffer.from(`${mark} ${secret} file`);
      const mimeType = isImage ? 'image/png' : 'text/plain';
      await storage.ensureBucket(companyId);
      await storage.putObject(companyId, storageKey, bytes, { contentType: mimeType });
      await prisma.upload.create({
        data: {
          id,
          companyId,
          uploaderId: owner,
          filename,
          mimeType,
          sizeBytes: bytes.length,
          storageKey,
          sha256: '0'.repeat(64),
          isImage,
          attachedToType: 'asset',
          attachedToId: assetId,
          visibleToClients: true,
        },
      });
      return id;
    };
    const domain = await prisma.monitoredDomain.create({
      data: {
        companyId,
        hostname: `${mark.toLowerCase().replace(/_/g, '-')}.example`,
        visibleToClients: true,
        ...by,
        checks: { create: { companyId, details: { note: mark } } },
      },
    });
    const subnet = await prisma.subnet.create({
      data: { companyId, name: `${text} subnet`, cidr: '10.77.1.0/24', prefix: 24, description: mark, ...by },
    });
    const reservation = await prisma.ipReservation.create({
      data: { companyId, subnetId: subnet.id, ipAddress: '10.77.1.9', label: mark, notes: mark, ...by },
    });
    const relation = await prisma.relation.create({
      data: {
        companyId,
        sourceType: 'Asset',
        sourceId: assetId,
        targetType: 'Article',
        targetId: articleId,
        relationType: mark,
        ...by,
      },
    });
    const dismissal = await prisma.expirationDismissal.create({
      data: {
        companyId,
        kind: 'password',
        entityId: passwordId,
        source: 'expiry',
        dueAt: new Date(),
        note: mark,
        dismissedBy: owner,
      },
    });
    const alert = await prisma.alertConfig.create({
      data: { name: `${text} alert`, type: 'SINGLE_EXPIRATION', enabled: false, companyId, ...by },
    });
    const mapping = await prisma.integrationCompanyMapping.create({
      data: {
        integrationId: h.integration,
        companyId,
        externalOrgId: `org-${tag}`,
        externalOrgName: mark,
        enabled: false,
      },
    });
    return {
      tag,
      mark,
      secret,
      hidden,
      word,
      company: companyId,
      asset: assetId,
      hiddenAsset: await asset(`${hidden} asset`, false, [[h.layoutField, `${hidden} value`]]),
      article: articleId,
      articleSlug: slug('art'),
      hiddenArticle: await article(`${hidden} article`, slug('hid'), `${hidden} body`, false),
      folder: folder.id,
      password: passwordId,
      hiddenPassword: await password(`${hidden} password`, false),
      passwordFolder: passwordFolder.id,
      shareLink,
      requestLink,
      submission,
      upload: await upload(false),
      photo: await upload(true),
      domain: domain.id,
      subnet: subnet.id,
      reservation: reservation.id,
      relation: relation.id,
      dismissal: dismissal.id,
      alert: alert.id,
      mapping: mapping.id,
    };
  };

  h.close = async () => {
    try {
      // Let fire-and-forget audit writes land, so none is left behind.
      await new Promise((ok) => setTimeout(ok, 300));
      const users = await prisma.user.findMany({
        where: { OR: [{ id: { in: userIds } }, { email: { endsWith: `@${run}.sr.example` } }] },
        select: { id: true },
      });
      const ids = users.map((u) => u.id);
      const cos = await prisma.company.findMany({
        where: { OR: [{ id: { in: companyIds } }, { createdBy: { in: ids } }] },
        select: { id: true },
      });
      const co = { in: cos.map((c) => c.id) };
      const by = { in: ids };
      // `audit_log` is append-only by trigger and its rows pin the users; the
      // table owner may lift the trigger (migration 0032 documents it).
      await prisma.$transaction(
        async (tx) => {
          await tx.$executeRawUnsafe('ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete');
          await tx.auditLog.deleteMany({
            where: { OR: [{ actorId: by }, { companyId: co }, { ip: { startsWith: '198.18.' } }] },
          });
          await tx.$executeRawUnsafe('ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete');
          await tx.alertConfig.deleteMany({ where: { OR: [{ companyId: co }, { createdBy: by }] } });
          await tx.subnet.deleteMany({ where: { companyId: co } });
          await tx.integration.deleteMany({ where: { createdBy: by } });
          await tx.company.deleteMany({ where: { id: co } });
          await tx.assetLayout.deleteMany({ where: { createdBy: by } });
          await tx.tag.deleteMany({ where: { OR: [{ nameLower: { contains: run } }, { nameLower: 'sr-test' }] } });
          await tx.user.deleteMany({ where: { id: by } });
        },
        { timeout: 30_000 },
      );
    } finally {
      await restore();
    }
  };

  try {
    owner = (await h.createUser({ role: 'SUPER_ADMIN' })).id;
    const layout = await prisma.assetLayout.create({
      data: {
        name: `sr layout ${run}`,
        slug: `sr-${run}`,
        icon: 'server',
        color: '#336699',
        createdBy: owner,
        fields: {
          create: [
            { name: 'Shown', slug: 'shown', fieldType: 'TEXT', position: 0, visibleToClients: true, isPrimary: true },
            { name: 'Private', slug: 'private', fieldType: 'TEXT', position: 1 },
          ],
        },
      },
      include: { fields: { orderBy: { position: 'asc' } } },
    });
    h.layout = layout.id;
    h.layoutField = layout.fields[0]!.id;
    h.hiddenField = layout.fields[1]!.id;
    h.tag = (await prisma.tag.create({ data: { name: `sr-${run}`, nameLower: `sr-${run}` } })).id;
    h.integration = (
      await prisma.integration.create({ data: { driver: 'custom-api', name: `sr ${run}`, createdBy: owner } })
    ).id;
  } catch (err) {
    await h.close();
    throw err;
  }
  return h;
}
