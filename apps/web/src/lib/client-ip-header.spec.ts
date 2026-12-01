import { RESOLVED_CLIENT_IP_HEADER, getResolvedClientIp, resolveClientIp } from './client-ip';

const saved = { ...process.env };
afterEach(() => {
  process.env = { ...saved };
});

const h = (init: Record<string, string>) => new Headers(init);
const XFF = { 'x-forwarded-for': '10.0.1.1' };

describe('CLIENT_IP_HEADER=cf-connecting-ip', () => {
  beforeEach(() => {
    process.env.TRUST_PROXY_HOPS = '2';
    process.env.CLIENT_IP_HEADER = 'cf-connecting-ip';
  });

  it.each(['203.0.113.7', '2001:db8::7'])('uses the header when it is one address: %s', (ip) => {
    expect(resolveClientIp(h({ ...XFF, 'cf-connecting-ip': ip }))).toBe(ip);
  });

  it.each(['', 'not-an-ip', '203.0.113.7, 198.51.100.1', '203.0.113.7:443', '203.0.113.7\t1', 'fe80::1%eth0'])(
    'ignores a value that is not exactly one address: %j',
    (value) => {
      expect(resolveClientIp(h({ ...XFF, 'cf-connecting-ip': value }))).toBe('10.0.1.1');
    },
  );

  // Cloudflare never reports one of these as a visitor, so only a forged
  // header can carry them.
  it.each([
    '10.9.8.7',
    '172.16.0.1',
    '192.168.1.1',
    '127.0.0.1',
    '169.254.1.1',
    '100.64.0.1',
    '0.0.0.0',
    '::1',
    '::',
    'fd00::1',
    'fe80::1',
    '::ffff:10.9.8.7',
    '::ffff:203.0.113.7',
    '010.0.0.1',
  ])('ignores an address that is not a public visitor: %s', (value) => {
    expect(resolveClientIp(h({ ...XFF, 'cf-connecting-ip': value }))).toBe('10.0.1.1');
  });

  it('ignores the header when it was sent twice', () => {
    const headers = h({ ...XFF, 'cf-connecting-ip': '203.0.113.7' });
    headers.append('cf-connecting-ip', '198.51.100.1');
    expect(resolveClientIp(headers)).toBe('10.0.1.1');
  });

  it('falls back to the forwarded chain when the header is missing', () => {
    expect(resolveClientIp(h({ 'x-forwarded-for': '198.51.100.9, 10.0.1.1' }))).toBe('198.51.100.9');
    expect(resolveClientIp(h({}))).toBeNull();
  });

  it('trusts nothing when TRUST_PROXY_HOPS is 0', () => {
    process.env.TRUST_PROXY_HOPS = '0';
    expect(resolveClientIp(h({ ...XFF, 'cf-connecting-ip': '203.0.113.7' }))).toBeNull();
  });

  it('never reads another forwarded header', () => {
    expect(
      resolveClientIp(h({ ...XFF, 'x-real-ip': '203.0.113.7', 'true-client-ip': '203.0.113.7' })),
    ).toBe('10.0.1.1');
  });

  it('is used by getResolvedClientIp only when proxy.ts has not resolved one', () => {
    const base = { ...XFF, 'cf-connecting-ip': '203.0.113.7' };
    expect(getResolvedClientIp(h(base))).toBe('203.0.113.7');
    expect(getResolvedClientIp(h({ ...base, [RESOLVED_CLIENT_IP_HEADER]: '192.0.2.5' }))).toBe('192.0.2.5');
  });

  it('accepts the setting in any case', () => {
    process.env.CLIENT_IP_HEADER = ' CF-Connecting-IP ';
    expect(resolveClientIp(h({ ...XFF, 'cf-connecting-ip': '203.0.113.7' }))).toBe('203.0.113.7');
  });
});

describe('CLIENT_IP_HEADER unset or anything else', () => {
  it.each([undefined, '', 'x-real-ip', 'x-forwarded-for', 'true'])('%j ignores the header', (value) => {
    process.env.TRUST_PROXY_HOPS = '2';
    if (value === undefined) delete process.env.CLIENT_IP_HEADER;
    else process.env.CLIENT_IP_HEADER = value;
    expect(
      resolveClientIp(h({ ...XFF, 'cf-connecting-ip': '203.0.113.7', 'x-real-ip': '203.0.113.8' })),
    ).toBe('10.0.1.1');
  });
});
