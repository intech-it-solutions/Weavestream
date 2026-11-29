import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { authenticator } from 'otplib';
import { MfaService } from './mfa.service.js';
import { EnvService } from '../config/env.service.js';
import type { RedisService } from '../redis/redis.service.js';

const MFA_KEY = Buffer.alloc(32, 7);

function makeEnv(): EnvService {
  const env = Object.create(EnvService.prototype) as EnvService;
  (env as unknown as { values: unknown }).values = {
    MFA_ENCRYPTION_KEY: MFA_KEY.toString('base64'),
  };
  return env;
}

/** Redis fake: only `set(key, value, 'EX', ttl, 'NX')` is touched. */
function makeRedis() {
  const store = new Map<string, string>();
  const set = jest.fn(
    async (key: string, value: string, ..._args: unknown[]): Promise<'OK' | null> => {
      if (store.has(key)) return null;
      store.set(key, value);
      return 'OK';
    },
  );
  const redis = { client: { set } } as unknown as RedisService;
  return { redis, store, set };
}

/** The pre-AAD payload format: base64(iv | tag | ciphertext), no version. */
function legacyBlob(secret: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', MFA_KEY, iv);
  const enc = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), enc]).toString('base64');
}

describe('MfaService encryption', () => {
  const svc = new MfaService(makeEnv(), makeRedis().redis);

  it('round-trips a secret via AES-256-GCM', () => {
    const secret = svc.generateSecret();
    const blob = svc.encryptSecret(secret, 'user-1');
    expect(blob).not.toContain(secret);
    expect(svc.decryptSecret(blob, 'user-1')).toBe(secret);
  });

  it('each encryption uses a fresh IV (outputs differ)', () => {
    const secret = svc.generateSecret();
    const a = svc.encryptSecret(secret, 'user-1');
    const b = svc.encryptSecret(secret, 'user-1');
    expect(a).not.toBe(b);
  });

  it('binds the blob to the user: another user id cannot decrypt it', () => {
    const blob = svc.encryptSecretV2(svc.generateSecret(), 'user-1');
    expect(() => svc.decryptSecret(blob, 'user-2')).toThrow();
  });

  it('v2 writer: writes a versioned payload that is not the legacy layout', () => {
    const blob = svc.encryptSecretV2(svc.generateSecret(), 'user-1');
    expect(blob.startsWith('v2:')).toBe(true);
  });

  it('v2 writer: round-trips and binds the blob to the user', () => {
    const secret = svc.generateSecret();
    const blob = svc.encryptSecretV2(secret, 'user-1');
    expect(svc.decryptSecret(blob, 'user-1')).toBe(secret);
    expect(() => svc.decryptSecret(blob, 'user-2')).toThrow();
  });

  it('still reads a legacy (pre-AAD) blob, for any user id', () => {
    const secret = svc.generateSecret();
    expect(svc.decryptSecret(legacyBlob(secret), 'user-1')).toBe(secret);
  });

  it('reader-first rollout: new enrolments are still WRITTEN in the legacy layout', () => {
    // A rollback to the previous build must keep every account working, so
    // encryptSecret keeps writing iv | tag | ciphertext until the constant
    // is switched in the next release.
    const secret = svc.generateSecret();
    const blob = svc.encryptSecret(secret, 'user-1');
    expect(blob.startsWith('v2:')).toBe(false);
    const buf = Buffer.from(blob, 'base64');
    const decipher = createDecipheriv('aes-256-gcm', MFA_KEY, buf.subarray(0, 12), {
      authTagLength: 16,
    });
    decipher.setAuthTag(buf.subarray(12, 28));
    const plain = Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]);
    expect(plain.toString('utf8')).toBe(secret);
    expect(svc.decryptSecret(blob, 'user-1')).toBe(secret);
  });

  it('exposes no legacy-format probe (verify no longer rewrites secrets)', () => {
    expect('isLegacySecretFormat' in svc).toBe(false);
  });

  it('rejects a tampered legacy blob', () => {
    const buf = Buffer.from(legacyBlob(svc.generateSecret()), 'base64');
    buf[buf.length - 1] = buf[buf.length - 1]! ^ 0xff;
    expect(() => svc.decryptSecret(buf.toString('base64'), 'user-1')).toThrow();
  });
});

describe('MfaService.verify (TOTP single use)', () => {
  afterEach(() => jest.restoreAllMocks());

  it('reports ok once, then replayed for the same code', async () => {
    const { redis } = makeRedis();
    const svc = new MfaService(makeEnv(), redis);
    const secret = svc.generateSecret();
    const code = authenticator.generate(secret);
    await expect(svc.verify('u-1', code, secret)).resolves.toBe('ok');
    await expect(svc.verify('u-1', code, secret)).resolves.toBe('replayed');
  });

  it('exactly one of two simultaneous uses is ok, the other is replayed', async () => {
    const { redis } = makeRedis();
    const svc = new MfaService(makeEnv(), redis);
    const secret = svc.generateSecret();
    const code = authenticator.generate(secret);
    const results = await Promise.all([
      svc.verify('u-1', code, secret),
      svc.verify('u-1', code, secret),
    ]);
    expect([...results].sort()).toEqual(['ok', 'replayed']);
  });

  it('reports replayed after the step boundary while the code is still inside the window', async () => {
    const { redis } = makeRedis();
    const svc = new MfaService(makeEnv(), redis);
    const secret = svc.generateSecret();
    const t0 = 1_800_000_010_000; // 10 s into a step
    const now = jest.spyOn(Date, 'now').mockReturnValue(t0);
    const code = authenticator.generate(secret);
    await expect(svc.verify('u-1', code, secret)).resolves.toBe('ok');
    now.mockReturnValue(t0 + 30_000); // next step: the code is the "previous" one
    await expect(svc.verify('u-1', code, secret)).resolves.toBe('replayed');
  });

  it('takes the step from the SAME clock read that checkDelta used', async () => {
    const { redis, set } = makeRedis();
    const svc = new MfaService(makeEnv(), redis);
    const secret = svc.generateSecret();
    const stepMs = 30_000;
    const lastMsOfStep = 60_000 * stepMs - 1; // final millisecond of step 60000-1
    const stepN = Math.floor(lastMsOfStep / stepMs);
    const now = jest.spyOn(Date, 'now').mockReturnValue(lastMsOfStep);
    const code = authenticator.generate(secret);
    // First read lands in step N; any later read lands in step N + 1.
    now.mockReset();
    now.mockReturnValueOnce(lastMsOfStep).mockReturnValue(lastMsOfStep + 1);
    await expect(svc.verify('u-1', code, secret)).resolves.toBe('ok');
    const key = set.mock.calls[0]![0];
    expect(key.endsWith(`:${stepN}`)).toBe(true);
  });

  it('does not change the shared authenticator options (no epoch leaks to other callers)', async () => {
    const { redis } = makeRedis();
    const svc = new MfaService(makeEnv(), redis);
    const secret = svc.generateSecret();
    const before = { ...authenticator.allOptions() };
    await svc.verify('u-1', authenticator.generate(secret), secret);
    const after = authenticator.allOptions();
    expect(after.window).toBe(before.window);
    expect(after.step).toBe(before.step);
    // A later, unrelated call still reads the live clock.
    const t = 1_900_000_000_000;
    jest.spyOn(Date, 'now').mockReturnValue(t);
    expect(authenticator.allOptions().epoch).toBe(t);
  });

  it('an invalid code is invalid and never touches Redis (nothing is consumed)', async () => {
    const { redis, set } = makeRedis();
    const svc = new MfaService(makeEnv(), redis);
    const secret = svc.generateSecret();
    await expect(svc.verify('u-1', '000000', secret)).resolves.toBe('invalid');
    await expect(svc.verify('u-1', 'abc', secret)).resolves.toBe('invalid');
    expect(set).not.toHaveBeenCalled();
  });

  it('uses SET NX with a TTL covering the whole accept window', async () => {
    const { redis, set } = makeRedis();
    const svc = new MfaService(makeEnv(), redis);
    const secret = svc.generateSecret();
    await svc.verify('u-1', authenticator.generate(secret), secret);
    expect(set).toHaveBeenCalledWith(expect.any(String), '1', 'EX', 120, 'NX');
  });

  it('is namespaced per user', async () => {
    const { redis } = makeRedis();
    const svc = new MfaService(makeEnv(), redis);
    const secret = svc.generateSecret();
    const code = authenticator.generate(secret);
    await expect(svc.verify('u-1', code, secret)).resolves.toBe('ok');
    await expect(svc.verify('u-2', code, secret)).resolves.toBe('ok');
  });

  it('a re-enrolled (new) secret can use a code in the same window; the key holds no raw secret', async () => {
    const { redis, store } = makeRedis();
    const svc = new MfaService(makeEnv(), redis);
    const oldSecret = svc.generateSecret();
    const newSecret = svc.generateSecret();
    await expect(
      svc.verify('u-1', authenticator.generate(oldSecret), oldSecret),
    ).resolves.toBe('ok');
    await expect(
      svc.verify('u-1', authenticator.generate(newSecret), newSecret),
    ).resolves.toBe('ok');
    for (const key of store.keys()) {
      expect(key).not.toContain(oldSecret);
      expect(key).not.toContain(newSecret);
    }
    expect(store.size).toBe(2);
  });

  it('fails closed when Redis errors (does not accept the code)', async () => {
    const { redis, set } = makeRedis();
    set.mockRejectedValueOnce(new Error('redis down'));
    const svc = new MfaService(makeEnv(), redis);
    const secret = svc.generateSecret();
    await expect(
      svc.verify('u-1', authenticator.generate(secret), secret),
    ).rejects.toThrow('redis down');
  });
});

describe('MfaService.qrMatrix', () => {
  const svc = new MfaService(makeEnv(), makeRedis().redis);
  const url = svc.otpauthUrl('a@b.c', 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP');

  // The whole point of this method: no `data:` URL reaches the browser,
  // because the desktop CSP grants `img-src 'self'` and nothing else.
  it('returns an SVG path, not a data URL', () => {
    const { path } = svc.qrMatrix(url);
    expect(path).not.toContain('data:');
    expect(path.startsWith('M')).toBe(true);
    expect(path).toMatch(/^(M\d+ \d+h\d+v1h-\d+z)+$/);
  });

  it('reports a size that includes the quiet-zone margin on both sides', () => {
    const { size } = svc.qrMatrix(url);
    // Every QR version is (4 * version + 17) modules square, so an odd
    // module count plus a 1-module margin each side stays odd.
    expect(size % 2).toBe(1);
    expect(size).toBeGreaterThanOrEqual(21 + 2);
  });

  it('keeps every run inside the viewBox', () => {
    const { size, path } = svc.qrMatrix(url);
    const runs = [...path.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)];
    expect(runs.length).toBeGreaterThan(0);
    for (const [, x, y, run] of runs) {
      expect(Number(x)).toBeGreaterThanOrEqual(1);
      expect(Number(y)).toBeGreaterThanOrEqual(1);
      expect(Number(x) + Number(run)).toBeLessThanOrEqual(size - 1);
    }
  });

  it('is deterministic for one otpauth URL', () => {
    expect(svc.qrMatrix(url)).toEqual(svc.qrMatrix(url));
  });

  it('encodes different secrets differently', () => {
    const other = svc.otpauthUrl('a@b.c', 'KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU');
    expect(svc.qrMatrix(url).path).not.toBe(svc.qrMatrix(other).path);
  });
});
