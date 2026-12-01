import {
  createMonitoredDomainSchema,
  domainHostnameInputSchema,
  domainHostnameSchema,
  updateMonitoredDomainSchema,
} from './domain.js';

/**
 * A host a URL parser reads as an IPv4 address must not be monitored as a
 * name. Create input refuses it; an update takes the base rule, so a stored
 * name can be sent back, and DomainsService refuses a changed one. Ordinary names, punycode labels
 * and ordinary TLDs still pass.
 */
describe('domainHostnameInputSchema: IP-looking hostnames', () => {
  const refused = [
    '127.0.0.1', // dotted quad (already refused by the base schema)
    '2130706433', // one decimal number (single label, whole value numeric)
    '0x7f.1', // hex first label, decimal last label
    '127.0x1', // hex last label
    '127.0.0.0x1', // hex last label
    'example.0x', // bare 0x as the last label
    'example.123', // all-digit last label reads as a number
  ];
  for (const host of refused) {
    it(`refuses ${host} on create`, () => {
      expect(domainHostnameInputSchema.safeParse(host).success).toBe(false);
      expect(
        createMonitoredDomainSchema.safeParse({ hostname: host, checkDns: true }).success,
      ).toBe(false);
    });
    it(`holds ${host} to the base rule on update`, () => {
      expect(updateMonitoredDomainSchema.safeParse({ hostname: host }).success).toBe(
        domainHostnameSchema.safeParse(host).success,
      );
    });
  }

  it('update still refuses what could never be stored, and lets a stored name back in', () => {
    const ok = (hostname: string) => updateMonitoredDomainSchema.safeParse({ hostname }).success;
    expect([ok('127.0.0.1'), ok('2130706433'), ok('https://example.com')]).toEqual([false, false, false]);
    expect(ok('127.0x1')).toBe(true);
  });

  const allowed = [
    'example.com',
    'xn--bcher-kva.example', // punycode label: kept verbatim
    'example.xn--p1ai', // punycode TLD
    'www.example.co.uk',
    'mail.example.org',
    'a0x.example.com', // "0x" inside a label, not the start of the last label
    'example.0xg', // last label starts 0x but is not hex, so not a number
  ];
  for (const host of allowed) {
    it(`accepts ${host} on create and update`, () => {
      expect(createMonitoredDomainSchema.safeParse({ hostname: host, checkDns: true }).success).toBe(
        true,
      );
      expect(updateMonitoredDomainSchema.safeParse({ hostname: host }).success).toBe(true);
    });
  }

  it('reports the IP-literal reason for an all-numeric host', () => {
    const result = domainHostnameInputSchema.safeParse('127.0x1');
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.issues.map((i) => i.message)).toContain(
        'hostname must not end in a number or hex label (a URL reads it as an IP address)',
      );
    }
  });

  it('leaves the base schema, used for stored rows and feed sync, unchanged', () => {
    // Stored rows and the integration feeds keep the base schema; only input
    // is narrowed. This pins that the base schema still accepts a name that
    // only the input schema refuses.
    expect(domainHostnameSchema.safeParse('example.0x').success).toBe(true);
    expect(domainHostnameInputSchema.safeParse('example.0x').success).toBe(false);
  });
});
