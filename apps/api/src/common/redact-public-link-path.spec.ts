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

  it.each([
    ['/api/v1/auth/sso/login?return=halo-client:123', '/api/v1/auth/sso/login'],
    ['/api/v1/auth/sso/callback?code=c&state=s', '/api/v1/auth/sso/callback'],
    ['/api/v1/AUTH//SSO/login?return=halo-client:123', '/api/v1/AUTH//SSO/login'],
    ['/api/v1/auth/sso-settings?x=1', '/api/v1/auth/sso-settings?x=1'],
  ])('drops the query string of a single sign-on request: %s', (target, out) => {
    expect(redactPublicLinkPath(target)).toBe(out);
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

describe('redactPublicLinkPath: invite / setup tokens', () => {
  const INVITE_TOKEN = 'FAKE-INVITE-do-not-use-0123456789abcdefghijklmnopq';

  it.each([
    `/api/v1/auth/invite/${INVITE_TOKEN}`,
    `/api/v1/auth/invite/${INVITE_TOKEN}?x=${INVITE_TOKEN}`,
    `/api/v1/AUTH/Invite/${INVITE_TOKEN}`,
    `/api/v1//auth//invite//${INVITE_TOKEN}`,
    `/api/v1/auth%2Finvite%2F${INVITE_TOKEN}`,
    `/api/v1/auth/%69nvite/${INVITE_TOKEN}`,
    // The web page that carries the token in its own path.
    `/setup/${INVITE_TOKEN}`,
    `/setup/${INVITE_TOKEN}?next=/`,
    `//setup//${INVITE_TOKEN}`,
    `/%73etup/${INVITE_TOKEN}`,
  ])('rewrites the token: %s', (target) => {
    const out = redactPublicLinkPath(target);
    expect(out).not.toContain(INVITE_TOKEN);
    expect(out).toContain(PUBLIC_LINK_PATH_PLACEHOLDER);
  });

  it('keeps the route shape so logs stay useful', () => {
    expect(redactPublicLinkPath(`/api/v1/auth/invite/${INVITE_TOKEN}`)).toBe(
      '/api/v1/auth/invite/[redacted]',
    );
    expect(redactPublicLinkPath(`/setup/${INVITE_TOKEN}`)).toBe('/setup/[redacted]');
  });

  it('leaves neighbouring routes alone', () => {
    expect(redactPublicLinkPath('/api/v1/auth/accept-invite')).toBe('/api/v1/auth/accept-invite');
    expect(redactPublicLinkPath('/api/v1/auth/invite')).toBe('/api/v1/auth/invite');
    expect(redactPublicLinkPath('/mfa/setup')).toBe('/mfa/setup');
    expect(redactPublicLinkPath('/api/v1/auth/mfa/setup?x=1')).toBe('/api/v1/auth/mfa/setup?x=1');
    expect(redactPublicLinkPath('/setup')).toBe('/setup');
  });

  it('isPublicLinkPath treats invite and setup token routes as sensitive (no body capture)', () => {
    expect(isPublicLinkPath(`/api/v1/auth/invite/${INVITE_TOKEN}`)).toBe(true);
    expect(isPublicLinkPath(`/setup/${INVITE_TOKEN}`)).toBe(true);
    expect(isPublicLinkPath('/api/v1/auth/accept-invite')).toBe(false);
  });
});

describe('redactPublicLinkPath: single sign-on cost', () => {
  // Same budget and inputs as the cost block below. The single sign-on rule
  // runs on every request target, so a long run of slashes must stay linear.
  const BOUND_MS = 500;
  const KB64 = 64 * 1024;
  const fill = (unit: string) => unit.repeat(Math.ceil(KB64 / unit.length));
  const slashes = fill('/');

  it.each<[string, string]>([
    ['a run of slashes', `${slashes}x`],
    ['a run of /auth plus slashes', fill('/auth//')],
    ['/auth then a slash run', `/auth${slashes}x`],
  ])('handles 64 KB of %s in linear time', (_name, target) => {
    const started = performance.now();
    redactPublicLinkPath(target);
    isPublicLinkPath(target);
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
  });
});

describe('redactPublicLinkPath: cost and equivalence', () => {
  // Generous: a linear scan of 64 KB takes about a millisecond.
  const BOUND_MS = 500;
  const KB64 = 64 * 1024;
  const fill = (unit: string) => unit.repeat(Math.ceil(KB64 / unit.length));
  const slashes = fill('/');

  it.each<[string, string]>([
    ['leading slashes', `${slashes}x`],
    ['leading slashes, then a real prefix', `${slashes}public/password-links/x`],
    ['middle slashes', `/api/v1${slashes}x`],
    ['trailing slashes', `/api/v1/x${slashes}`],
    ['only slashes', slashes],
    ['slashes inside the part after the prefix', `/public/password-links/a${slashes}b`],
    ['slashes after a real route', `/public/password-links/reveal${slashes}`],
    ['slashes between the prefix words', `/public${slashes}x`],
    ['public then slashes then a near miss', `/public${slashes}password-linksx`],
    ['/public// repeats', fill('/public//')],
    ['/public///////// repeats', fill('/public/////////')],
    ['/auth// repeats', fill('/auth//')],
    ['/auth/inviteX repeats', fill('/auth/inviteX')],
    ['//setup repeats', fill('//setupx')],
    ['setup then slashes', `/setup/a${slashes}b`],
    ['percent-encoded slashes', fill('%2F')],
    ['percent-encoded /public// repeats', fill('%2Fpublic%2F%2F')],
    ['percent-encoded /auth// repeats', fill('%2Fauth%2F%2F')],
    ['slashes with malformed encoding', `${slashes}%zz`],
    ['a long query of slashes', `/api/v1/x?${slashes}`],
  ])('handles 64 KB of %s in linear time', (_name, target) => {
    const started = performance.now();
    redactPublicLinkPath(target);
    isPublicLinkPath(target);
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
  });

  // Pins the output on inputs where the slash handling decides the result.
  it.each<[string, string]>([
    [`//public//password-links//${FAKE_TOKEN}//`, '//public//password-links/[redacted]'],
    ['/public/password-links', '/public/password-links'],
    ['/public/password-links///', '/public/password-links'],
    ['/public/password-links//Reveal//', '/public/password-links/Reveal'],
    ['/public/password-links/reveal//x', '/public/password-links/[redacted]'],
    ['///api///PUBLIC///password-links/submit', '///api///PUBLIC///password-links/submit'],
    ['/public/password-linksx/public/password-links/T', '/public/password-linksx/public/password-links/[redacted]'],
    ['/auth//invite///T///', '/auth//invite/[redacted]'],
    ['///setup///T', '///setup/[redacted]'],
    ['/x/setup/T', '/x/setup/T'],
    ['setup/T', 'setup/T'],
    ['public/password-links/T', 'public/password-links/T'],
    ['/auth/invite/T#frag', '/auth/invite/[redacted]'],
    ['%2fpublic%2fpassword-links%2freveal%2f', '/public/password-links/reveal'],
    ['', ''],
  ])('%s -> %s', (target, expected) => {
    expect(redactPublicLinkPath(target)).toBe(expected);
  });

  // The pre-rewrite rules, kept here only as the oracle for short inputs.
  it('gives the same result as the original rules on every short combination', () => {
    const rules = [
      { prefix: /\/+public\/+password-links(?=\/|$)/i, routes: ['lookup', 'reveal', 'submit'] },
      { prefix: /\/+auth\/+invite(?=\/|$)/i, routes: [] as string[] },
      { prefix: /^\/+setup(?=\/|$)/i, routes: [] as string[] },
    ];
    const decode = (v: string) => {
      try {
        return decodeURIComponent(v);
      } catch {
        return v;
      }
    };
    const oracle = (target: string): string => {
      const pathPart = target.split(/[?#]/, 1)[0] ?? '';
      for (const rule of rules) {
        const candidate = rule.prefix.test(pathPart) ? pathPart : decode(pathPart);
        const match = rule.prefix.exec(candidate);
        if (!match) continue;
        const end = match.index + match[0].length;
        const head = candidate.slice(0, end);
        const route = candidate.slice(end).replace(/^\/+|\/+$/g, '');
        if (route === '') return head;
        return rule.routes.includes(route.toLowerCase()) ? `${head}/${route}` : `${head}/[redacted]`;
      }
      return target;
    };
    const pieces = ['/', '//', 'public', 'Password-Links', 'reveal', 'auth', 'invite', 'setup', 'T', '%2F', '%zz', '?q=/', '-'];
    let inputs = [''];
    let checked = 0;
    for (let depth = 0; depth < 5; depth += 1) {
      inputs = inputs.flatMap((head) => pieces.map((p) => head + p));
      for (const input of inputs) {
        const got = redactPublicLinkPath(input);
        if (got !== oracle(input)) throw new Error(`${input}: ${got} !== ${oracle(input)}`);
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThan(300_000);
  });
});
