import { BlockList, isIP } from 'node:net';

// Resolve the real client IP from inbound forwarded headers, using the
// operator-configured `TRUST_PROXY_HOPS` (number of trusted edge
// proxies between the internet and this web container).
//
// Mirrors Express's `proxy-addr` semantics with an integer trust value:
// the connection peer is hop 1, the rightmost X-Forwarded-For entry is
// hop 2, and so on. We treat the first `N` hops as trusted and return
// the first untrusted entry (walking from the right) as the client IP.
// Formula: client = entries[max(0, length - N)], or null if N <= 0 or
// the chain is empty.
//
// The downstream API trusts only requests arriving from the private
// docker bridge and reads `req.ip` from the (single) sanitized XFF
// entry the web tier emits — see `apps/api/src/main.ts`. This helper
// is the single place the web tier decides what that sanitized entry
// is.

export const RESOLVED_CLIENT_IP_HEADER = 'x-ws-resolved-client-ip';

// Display-only diagnostic header carrying the *raw* inbound
// `X-Forwarded-For` chain the edge presented, before `proxy.ts`
// collapses it to a single sanitized entry. It exists solely so the
// admin `GET /api/v1/security/whoami` diagnostic can echo "what you
// sent" alongside "what we resolved". It is NEVER trusted for
// attribution: `api-proxy.ts` strips it from every upstream request
// except that one endpoint, and the API only ever reflects it back in
// the response. See `apps/web/src/lib/api-proxy.ts` and
// `apps/api/src/security/security.service.ts`.
export const INBOUND_XFF_HEADER = 'x-ws-inbound-xff';

// Upper bound on the echoed raw chain. A real XFF is a short list of
// IPs; anything longer is junk or an attempted header-stuffing probe.
// Mirrors the 500-char User-Agent cap in the API's `request-meta.ts`
// so a hostile client can't push an unbounded string through the
// diagnostic channel.
export const MAX_INBOUND_XFF_LEN = 500;

// Length-bound the raw inbound chain before it is stashed for the
// diagnostic endpoint. Returns '' for a missing/empty chain.
export function boundInboundXff(xff: string | null | undefined): string {
  if (!xff) return '';
  return xff.slice(0, MAX_INBOUND_XFF_LEN);
}

// Display-only diagnostic header carrying the `TRUST_PROXY_HOPS` value
// this web tier applies, so the admin whoami diagnostic can show it next
// to the API container's own copy of the setting — the two drift apart
// when only one container is recreated after an `.env` change.
// `api-proxy.ts` strips any inbound value on every path and sets this
// header only on the upstream whoami request, from `trustProxyHops()`
// below. It is never read from a client and never used for attribution.
export const WEB_TRUST_PROXY_HOPS_HEADER = 'x-ws-web-trust-proxy-hops';

// Sentinel used when the edge tier doesn't provide an XFF chain (or
// `TRUST_PROXY_HOPS=0`). Mirrors the API's `normalizeIp(undefined)`
// fallback so audit rows and throttler buckets stay consistent.
export const UNKNOWN_CLIENT_IP = '0.0.0.0';

// The web tier's hop count: `TRUST_PROXY_HOPS` from this process's
// environment, read on every call (default 1, capped at 10). The resolver
// below defaults to it and `api-proxy.ts` reports it to the whoami
// diagnostic, so the diagnostic shows the value that resolved the request.
export function trustProxyHops(): number {
  const raw = process.env.TRUST_PROXY_HOPS;
  if (raw == null || raw === '') return 1;
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n) || n < 0) return 1;
  return Math.min(n, 10);
}

export function resolveClientIpFromXff(
  xff: string | null | undefined,
  trustHops = trustProxyHops(),
): string | null {
  if (trustHops <= 0) return null;
  if (!xff) return null;
  const entries = xff
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (entries.length === 0) return null;
  const idx = Math.max(0, entries.length - trustHops);
  return entries[idx] ?? null;
}

// Non-public ranges. Cloudflare only reports public visitors, so one of
// these in `CF-Connecting-IP` can only be forged.
// Kept per family: an IPv6 rule also matches IPv4 lookups, so the
// IPv4-mapped range must not sit in the IPv4 list.
const NON_PUBLIC_V4 = new BlockList();
NON_PUBLIC_V4.addSubnet('0.0.0.0', 8, 'ipv4');
NON_PUBLIC_V4.addSubnet('10.0.0.0', 8, 'ipv4');
NON_PUBLIC_V4.addSubnet('100.64.0.0', 10, 'ipv4');
NON_PUBLIC_V4.addSubnet('127.0.0.0', 8, 'ipv4');
NON_PUBLIC_V4.addSubnet('169.254.0.0', 16, 'ipv4');
NON_PUBLIC_V4.addSubnet('172.16.0.0', 12, 'ipv4');
NON_PUBLIC_V4.addSubnet('192.168.0.0', 16, 'ipv4');

const NON_PUBLIC_V6 = new BlockList();
NON_PUBLIC_V6.addSubnet('::', 128, 'ipv6');
NON_PUBLIC_V6.addSubnet('::1', 128, 'ipv6');
NON_PUBLIC_V6.addSubnet('::ffff:0:0', 96, 'ipv6');
NON_PUBLIC_V6.addSubnet('fc00::', 7, 'ipv6');
NON_PUBLIC_V6.addSubnet('fe80::', 10, 'ipv6');

function isPublicAddress(ip: string): boolean {
  const family = isIP(ip);
  if (family === 0 || ip.includes('%')) return false;
  return family === 4
    ? !NON_PUBLIC_V4.check(ip, 'ipv4')
    : !NON_PUBLIC_V6.check(ip, 'ipv6');
}

// The client IP from the request headers, as `proxy.ts` resolves it.
// `CLIENT_IP_HEADER=cf-connecting-ip` reads Cloudflare's header when it
// holds exactly one public address; anything else falls back to the
// `X-Forwarded-For` chain. Any other setting value means off.
export function resolveClientIp(headers: Pick<Headers, 'get'>): string | null {
  if (trustProxyHops() <= 0) return null;
  if (process.env.CLIENT_IP_HEADER?.trim().toLowerCase() === 'cf-connecting-ip') {
    const ip = headers.get('cf-connecting-ip')?.trim();
    if (ip && isPublicAddress(ip)) return ip;
  }
  return resolveClientIpFromXff(headers.get('x-forwarded-for'));
}

// Strip the IPv4-mapped IPv6 prefix (`::ffff:1.2.3.4` → `1.2.3.4`).
// Matches `normalizeIp` in `apps/api/src/common/request-meta.ts` so the
// same client never splits between the v4 and v4-in-v6 representations
// in throttler / lockout / audit storage.
export function normalizeClientIp(ip: string | null | undefined): string {
  if (!ip) return UNKNOWN_CLIENT_IP;
  if (ip.startsWith('::ffff:')) {
    const v4 = ip.slice('::ffff:'.length);
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(v4)) return v4;
  }
  return ip;
}

// Pull the resolved client IP that `proxy.ts` stashed on the inbound
// request headers, falling back to a fresh resolve (in case the
// caller is reached via a code path that bypasses `proxy.ts`). Reads
// the same headers as `resolveClientIp`: `X-Forwarded-For`, or
// `CF-Connecting-IP` when `CLIENT_IP_HEADER` opts in. `X-Real-IP` is
// never consulted — see the note in `proxy.ts`.
export function getResolvedClientIp(headers: Headers): string {
  const stashed = headers.get(RESOLVED_CLIENT_IP_HEADER);
  if (stashed) return normalizeClientIp(stashed);
  return normalizeClientIp(resolveClientIp(headers));
}
