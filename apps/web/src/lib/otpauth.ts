import type { TotpConfigInput } from '@weavestream/shared';

/**
 * Parse what a customer pastes into a "TOTP" box: either a bare base32
 * secret or an `otpauth://totp/...` URL (what an authenticator QR code
 * encodes). Returns the config the API accepts, or `null` when the input
 * is not usable. Parameters missing from the URL take the standard
 * authenticator defaults (SHA1, 6 digits, 30 s).
 */
const BASE32 = /^[A-Z2-7]+=*$/;
const ALGORITHMS = ['SHA1', 'SHA256', 'SHA512'] as const;

export function parseTotpInput(raw: string): TotpConfigInput | null {
  const text = raw.trim();
  if (!text) return null;

  if (/^otpauth:\/\//i.test(text)) {
    let url: URL;
    try {
      url = new URL(text);
    } catch {
      return null;
    }
    if (url.hostname.toLowerCase() !== 'totp') return null;
    const secret = normalizeSecret(url.searchParams.get('secret') ?? '');
    if (!secret) return null;
    const config: TotpConfigInput = { secret, algorithm: 'SHA1', digits: 6, period: 30 };
    const algorithm = url.searchParams.get('algorithm')?.toUpperCase();
    if (algorithm) {
      if (!(ALGORITHMS as readonly string[]).includes(algorithm)) return null;
      config.algorithm = algorithm as (typeof ALGORITHMS)[number];
    }
    const digits = url.searchParams.get('digits');
    if (digits) {
      const n = Number(digits);
      if (!Number.isInteger(n) || n < 6 || n > 10) return null;
      config.digits = n;
    }
    const period = url.searchParams.get('period');
    if (period) {
      const n = Number(period);
      if (!Number.isInteger(n) || n < 15 || n > 300) return null;
      config.period = n;
    }
    return config;
  }

  const secret = normalizeSecret(text);
  return secret ? { secret, algorithm: 'SHA1', digits: 6, period: 30 } : null;
}

function normalizeSecret(value: string): string | null {
  const secret = value.replace(/[\s-]+/g, '').toUpperCase();
  return secret.length >= 8 && BASE32.test(secret) ? secret : null;
}
