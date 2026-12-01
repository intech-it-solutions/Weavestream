import { HttpException, NotFoundException, UnauthorizedException } from '@nestjs/common';
import {
  CURRENT_PASSWORD_INVALID_CODE,
  isCurrentPasswordInvalidProblem,
} from '@weavestream/shared';
import { ProblemExceptionFilter } from './problem-exception.filter.js';

/**
 * The wire contract for the change-password 401 discriminator.
 *
 * `POST /me/change-password` 401s for two unrelated reasons — the supplied
 * current password was wrong (`MeService.changePassword`) or the session is
 * gone (`AuthGuard`, a bare `UnauthorizedException` raised after
 * `silentRefresh` already failed). A client that cannot tell them apart
 * either sends a signed-out technician back to retype a correct password
 * forever, or signs them out over a single typo.
 *
 * The service-level payload is pinned in `me.service.spec.ts`; these cases
 * pin what actually reaches the client, because the distinction only holds
 * if this filter both (a) spreads `code` onto the body as an RFC-7807
 * extension member and (b) leaves the guard's bare 401 without one. Asserted
 * through the shared narrowing helper — the same predicate both clients
 * branch on — rather than by reading `body.code` directly.
 */

function captureBody(
  exception: unknown,
  originalUrl = '/api/v1/me/change-password',
  logger: { error: jest.Mock; warn: jest.Mock } = { error: jest.fn(), warn: jest.fn() },
): Record<string, unknown> {
  let body: Record<string, unknown> | undefined;
  const res = {
    status: jest.fn(),
    setHeader: jest.fn(),
    json: (payload: Record<string, unknown>) => {
      body = payload;
    },
  };
  const req = { originalUrl, method: 'POST', id: 'req-1' };
  const host = {
    switchToHttp: () => ({ getResponse: () => res, getRequest: () => req }),
  } as never;
  new ProblemExceptionFilter(logger as never).catch(exception, host);
  if (!body) throw new Error('filter did not write a body');
  return body;
}

describe('ProblemExceptionFilter — change-password 401 discriminator', () => {
  it('spreads the code onto the body and keeps detail human-readable', () => {
    const body = captureBody(
      new UnauthorizedException({
        message: 'Current password is incorrect',
        code: CURRENT_PASSWORD_INVALID_CODE,
      }),
    );

    expect(body.status).toBe(401);
    expect(body.code).toBe(CURRENT_PASSWORD_INVALID_CODE);
    // `detail` is what pre-existing consumers render; adding the code must
    // not have changed it.
    expect(body.detail).toBe('Current password is incorrect');
    expect(isCurrentPasswordInvalidProblem(body)).toBe(true);
  });

  it('leaves the guard-style bare 401 without a code', () => {
    const body = captureBody(new UnauthorizedException());

    expect(body.status).toBe(401);
    expect(body.code).toBeUndefined();
    // The negative half of the contract: a dead session must NOT read as a
    // rejected password, or a client would keep the user on the form.
    expect(isCurrentPasswordInvalidProblem(body)).toBe(false);
  });
});

describe('ProblemExceptionFilter — query strings', () => {
  it('keeps the query string (an SSO code and state) out of the body and the log', () => {
    const logger = { error: jest.fn(), warn: jest.fn() };
    const body = captureBody(
      new HttpException('Too Many Requests', 429),
      '/api/v1/auth/sso/callback?code=secret-code&state=secret-state',
      logger,
    );
    expect(body.instance).toBe('/api/v1/auth/sso/callback');
    expect(JSON.stringify(logger.warn.mock.calls)).not.toContain('secret-');
  });
});

describe('ProblemExceptionFilter: share/request link tokens never reach a log or the body', () => {
  // Obviously fictional token-shaped text; do not "fix" it into a real one.
  const FAKE_TOKEN = 'FAKE-TOKEN-do-not-use-0123456789abcdefghijklmnopq';

  it.each([404, 500])('redacts the path in the %i log line and in `instance`', (status) => {
    let body: Record<string, unknown> | undefined;
    const res = {
      status: jest.fn(),
      setHeader: jest.fn(),
      json: (payload: Record<string, unknown>) => {
        body = payload;
      },
    };
    const req = {
      originalUrl: `/api/v1/public/password-links/${FAKE_TOKEN}/reveal?token=${FAKE_TOKEN}`,
      method: 'POST',
      id: 'req-2',
    };
    const host = {
      switchToHttp: () => ({ getResponse: () => res, getRequest: () => req }),
    } as never;
    const logger = { error: jest.fn(), warn: jest.fn() };
    const exception = status === 404 ? new NotFoundException() : new Error('boom');

    new ProblemExceptionFilter(logger as never).catch(exception, host);

    expect(JSON.stringify(body)).not.toContain(FAKE_TOKEN);
    expect(JSON.stringify([logger.error.mock.calls, logger.warn.mock.calls])).not.toContain(FAKE_TOKEN);
    expect(body?.instance).toContain('/api/v1/public/password-links/');
  });
});

describe('ProblemExceptionFilter: tokens in free-text members (detail, title, message)', () => {
  const FAKE_TOKEN = 'FAKE-TOKEN-do-not-use-0123456789abcdefghijklmnopq';

  function run(exception: unknown, originalUrl: string) {
    let body: Record<string, unknown> | undefined;
    const res = {
      status: jest.fn(),
      setHeader: jest.fn(),
      json: (payload: Record<string, unknown>) => {
        body = payload;
      },
    };
    const req = { originalUrl, method: 'GET', id: 'req-3' };
    const host = { switchToHttp: () => ({ getResponse: () => res, getRequest: () => req }) } as never;
    const logger = { error: jest.fn(), warn: jest.fn() };
    new ProblemExceptionFilter(logger as never).catch(exception, host);
    return { body: body as Record<string, unknown>, logs: JSON.stringify([logger.error.mock.calls, logger.warn.mock.calls]) };
  }

  it("redacts Nest's unmatched-route message (the real leak) in the body and the log", () => {
    const url = `/api/v1/public/password-links/${FAKE_TOKEN}`;
    // This is exactly what Nest raises for a route that does not exist.
    const { body, logs } = run(new NotFoundException(`Cannot GET ${url}`), url);
    expect(body.status).toBe(404);
    expect(JSON.stringify(body)).not.toContain(FAKE_TOKEN);
    expect(logs).not.toContain(FAKE_TOKEN);
    expect(body.detail).toBe('Cannot GET /api/v1/public/password-links/[redacted]');
    expect(body.instance).toBe('/api/v1/public/password-links/[redacted]');
  });

  it('redacts an array-valued message, a quoted path and string extension members', () => {
    const url = `/api/v1/public/password-links/${FAKE_TOKEN}/nope`;
    const { body, logs } = run(
      new NotFoundException({
        message: [`Cannot POST ${url}`, `see "${url}".`],
        title: `bad ${url}`,
        hint: url,
      }),
      url,
    );
    expect(JSON.stringify(body)).not.toContain(FAKE_TOKEN);
    expect(logs).not.toContain(FAKE_TOKEN);
  });

  it("redacts an invite token in Nest's unmatched-method message, the body and the log", () => {
    const url = `/api/v1/auth/invite/${FAKE_TOKEN}`;
    // A wrong method on the invite route: Nest echoes the whole URL.
    const { body, logs } = run(new NotFoundException(`Cannot POST ${url}`), url);
    expect(JSON.stringify(body)).not.toContain(FAKE_TOKEN);
    expect(logs).not.toContain(FAKE_TOKEN);
    expect(body.detail).toBe('Cannot POST /api/v1/auth/invite/[redacted]');
    expect(body.instance).toBe('/api/v1/auth/invite/[redacted]');
  });

  it('leaves messages that are not about public-link paths untouched', () => {
    const { body } = run(new NotFoundException('Cannot GET /api/v1/companies/abc'), '/api/v1/companies/abc');
    expect(body.detail).toBe('Cannot GET /api/v1/companies/abc');
  });
});

describe('ProblemExceptionFilter: redaction cost and punctuation', () => {
  const BOUND_MS = 500;
  const fill = (unit: string) => unit.repeat(Math.ceil((64 * 1024) / unit.length));

  function detailFor(message: string): unknown {
    let body: Record<string, unknown> | undefined;
    const res = {
      status: jest.fn(),
      setHeader: jest.fn(),
      json: (payload: Record<string, unknown>) => {
        body = payload;
      },
    };
    const req = { originalUrl: '/x', method: 'GET', id: 'req-4' };
    const host = { switchToHttp: () => ({ getResponse: () => res, getRequest: () => req }) } as never;
    const logger = { error: jest.fn(), warn: jest.fn() } as never;
    new ProblemExceptionFilter(logger).catch(new NotFoundException(message), host);
    return body?.['detail'];
  }

  it.each<[string, string]>([
    ['one long word without a link, next to one with a link', `${fill('a')} /setup/T`],
    ['a run of punctuation before a last character', `/setup/${fill('.')}x`],
    ['mixed punctuation', `/auth/invite/${fill(`)]}"'.,;:`)}x`],
    ['slashes', `/setup${fill('/')}x`],
    ['/auth// repeats', `${fill('/auth//')} /setup`],
    ['/public// repeats', `password-links${fill('/public//')}`],
    ['percent signs', `/setup ${fill('%2')}password-links`],
  ])('handles 64 KB of %s in linear time', (_name, message) => {
    const started = performance.now();
    detailFor(message);
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
  });

  it.each<[string, string]>([
    ['see "/setup/T".', 'see "/setup/[redacted]".'],
    ['(/auth/invite/T);', '(/auth/invite/[redacted]);'],
    ['at:/public/password-links/reveal/,', 'at:/public/password-links/reveal,'],
    ['x%2Fauth/invite/T', 'x/auth/invite/[redacted]'],
    ['100%/auth/invite/T', '100%/auth/invite/[redacted]'],
    ['no-slash password-links here', 'no-slash password-links here'],
    ['/...setup /setup...', '/...setup /setup...'],
    ['/x/setup/T', '/x/setup/T'],
  ])('%s -> %s', (message, expected) => {
    expect(detailFor(message)).toBe(expected);
  });
});

describe('ProblemExceptionFilter: body-parser errors', () => {
  /** Runs the filter and returns what it wrote, plus what it logged. */
  function respond(exception: unknown) {
    let body: Record<string, unknown> | undefined;
    const status = jest.fn();
    const res = {
      status,
      setHeader: jest.fn(),
      json: (payload: Record<string, unknown>) => {
        body = payload;
      },
    };
    const req = { originalUrl: '/api/v1/companies/c1/assets', method: 'POST', id: 'req-bp' };
    const host = { switchToHttp: () => ({ getResponse: () => res, getRequest: () => req }) } as never;
    const logger = { error: jest.fn(), warn: jest.fn() };
    new ProblemExceptionFilter(logger as never).catch(exception, host);
    if (!body) throw new Error('filter did not write a body');
    return { body, status: status.mock.calls[0]?.[0] as number, logger };
  }

  /** The shape body-parser's http-errors gives its errors (status, statusCode, type, expose). */
  const bodyError = (type: string, status: number, message: string) =>
    Object.assign(new Error(message), { type, status, statusCode: status, expose: true });

  it('answers an oversized body with 413, a fixed message and a warn log, never err.message', () => {
    const { body, status, logger } = respond(
      bodyError('entity.too.large', 413, 'request entity too large (sentinel-size-text)'),
    );
    expect(status).toBe(413);
    expect(body).toMatchObject({
      status: 413,
      title: 'Payload Too Large',
      detail: 'The request body is too large.',
    });
    expect(JSON.stringify(body)).not.toContain('sentinel-size-text');
    expect(logger.error).not.toHaveBeenCalled();
    expect(logger.warn).toHaveBeenCalledWith(
      expect.objectContaining({ status: 413 }),
      'Handled exception',
    );
  });

  it.each([
    ['entity.parse.failed', 400],
    ['encoding.unsupported', 415],
    ['charset.unsupported', 415],
    ['request.aborted', 400],
    ['request.size.invalid', 400],
    ['parameters.too.many', 413],
    ['entity.verify.failed', 403],
  ])('maps %s to its client status (%i), not 500', (type, expected) => {
    const { body, status, logger } = respond(bodyError(type, expected, 'sentinel-body-text'));
    expect(status).toBe(expected);
    expect(body['status']).toBe(expected);
    expect(JSON.stringify(body)).not.toContain('sentinel-body-text');
    expect(logger.error).not.toHaveBeenCalled();
    expect(logger.warn).toHaveBeenCalledTimes(1);
  });

  it('keeps malformed JSON a 400 (entity.parse.failed), with a generic message', () => {
    const { body, status } = respond(
      bodyError('entity.parse.failed', 400, 'Unexpected token } in JSON at position 9'),
    );
    expect(status).toBe(400);
    expect(body['detail']).toBe('The request body could not be parsed.');
    expect(JSON.stringify(body)).not.toContain('Unexpected token');
  });

  it('does not trust status on an error without a known body-parser type', () => {
    const err = Object.assign(new Error('disk full'), { status: 413, statusCode: 413 });
    const { body, status, logger } = respond(err);
    expect(status).toBe(500);
    expect(body['detail']).toBeUndefined();
    expect(logger.error).toHaveBeenCalledTimes(1);
  });

  it('does not map a server-side body-parser type', () => {
    const { status, logger } = respond(
      bodyError('stream.encoding.set', 500, 'stream encoding should not be set'),
    );
    expect(status).toBe(500);
    expect(logger.error).toHaveBeenCalledTimes(1);
  });

  it('leaves a Nest HttpException exactly as before', () => {
    const { body, status } = respond(new HttpException('Nope', 413));
    expect(status).toBe(413);
    expect(body).toMatchObject({ status: 413, detail: 'Nope' });
  });
});
