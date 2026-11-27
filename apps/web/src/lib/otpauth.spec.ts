import { parseTotpInput } from './otpauth';

describe('parseTotpInput', () => {
  it('accepts a bare base32 secret and applies the authenticator defaults', () => {
    expect(parseTotpInput(' jbsw y3dp ehpk 3pxp ')).toEqual({
      secret: 'JBSWY3DPEHPK3PXP',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    });
  });

  it('parses an otpauth URL into secret, algorithm, digits and period', () => {
    expect(
      parseTotpInput(
        'otpauth://totp/Acme:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme&algorithm=sha256&digits=8&period=60',
      ),
    ).toEqual({ secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA256', digits: 8, period: 60 });
  });

  it('defaults parameters missing from the URL', () => {
    expect(parseTotpInput('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP')).toEqual({
      secret: 'JBSWY3DPEHPK3PXP',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    });
  });

  it.each([
    ['empty', '   '],
    ['not base32', 'hello world!'],
    ['too short', 'ABC'],
    ['hotp, not totp', 'otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP'],
    ['no secret', 'otpauth://totp/x?issuer=Acme'],
    ['bad algorithm', 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5'],
    ['bad digits', 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=3'],
    ['bad period', 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=1'],
    ['unparseable URL', 'otpauth://'],
  ])('rejects %s', (_name, input) => {
    expect(parseTotpInput(input)).toBeNull();
  });
});
