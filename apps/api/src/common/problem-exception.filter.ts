import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpException,
  HttpStatus,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { Logger } from 'nestjs-pino';
import { redactPublicLinkPath } from './redact-public-link-path.js';
import { pathOnly } from './redact-url.js';

/**
 * RFC 7807 Problem Details body.
 *
 * `detail` is always a short human-readable string so simple consumers
 * (`problem?.detail ?? problem?.title ?? 'fallback'`) keep working.
 * Structured payloads thrown by services (e.g. `{ error:
 * 'ValidationError', issues: [...] }`) are spread onto the response as
 * RFC 7807 extension members so callers that care about details can
 * branch on them — see asset-form.tsx / layout-builder.tsx
 * `handleApiError`.
 */
export interface ProblemDetail {
  type: string;
  title: string;
  status: number;
  detail?: string;
  instance?: string;
  // Extension members (RFC 7807 §3.2): `error`, `issues`, `slug`,
  // `affectedAssetCount`, `conflictingAssetId`, etc.
  [extension: string]: unknown;
}

const STATUS_TITLES: Record<number, string> = {
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  409: 'Conflict',
  413: 'Payload Too Large',
  415: 'Unsupported Media Type',
  422: 'Unprocessable Entity',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
};

/**
 * Client-side errors that body-parser (and raw-body under it) raises while
 * reading a request body, keyed by the `type` each one carries. Only these
 * are mapped. The status comes from this table, never from the error object,
 * and the text is fixed, never `err.message`. Anything else still answers 500.
 * Server-side body-parser types (`stream.encoding.set`, `stream.not.readable`)
 * are deliberately absent.
 */
const BODY_PARSER_PROBLEMS: ReadonlyMap<string, { status: number; detail: string }> = new Map([
  ['entity.too.large', { status: 413, detail: 'The request body is too large.' }],
  ['parameters.too.many', { status: 413, detail: 'The request has too many form fields.' }],
  ['entity.parse.failed', { status: 400, detail: 'The request body could not be parsed.' }],
  ['entity.verify.failed', { status: 403, detail: 'The request body was refused.' }],
  ['encoding.unsupported', { status: 415, detail: 'The request body encoding is not supported.' }],
  ['charset.unsupported', { status: 415, detail: 'The request body charset is not supported.' }],
  ['request.aborted', { status: 400, detail: 'The request was aborted before it finished.' }],
  [
    'request.size.invalid',
    { status: 400, detail: 'The request body size does not match its Content-Length.' },
  ],
]);

function bodyParserProblem(exception: unknown): { status: number; detail: string } | undefined {
  if (typeof exception !== 'object' || exception === null) return undefined;
  const type = (exception as { type?: unknown }).type;
  return typeof type === 'string' ? BODY_PARSER_PROBLEMS.get(type) : undefined;
}

const TOKEN_PATH_HINT = /password-links|auth\/+invite|\/setup/i;

/**
 * Redacts every token-bearing path occurrence (`/public/password-links/<x>`,
 * `/auth/invite/<x>`, `/setup/<x>`) inside free text. The redactor works on one path, so it is applied to each
 * whitespace-delimited word that contains the prefix.
 */
function redactText<T extends string | undefined>(text: T): T {
  if (typeof text !== 'string' || !TOKEN_PATH_HINT.test(text)) {
    return text;
  }
  return text.replace(/\S+/g, (word) => (TOKEN_PATH_HINT.test(word) ? redactWord(word) : word)) as T;
}

const TRAILING_PUNCTUATION = new Set(`)]}"'.,;:`);

/**
 * One whitespace-free word holding a token path. Keeps surrounding
 * punctuation (quotes, brackets) out of the path: the path runs from the
 * first `/` (or `%2f`) to the last character that is not punctuation.
 * Character scans, not a lazy regex, so the cost stays linear.
 */
function redactWord(word: string): string {
  const start = word.search(/[/%]/);
  if (start < 0) return redactPublicLinkPath(word);
  const separator = word[start] === '/' ? 1 : 3;
  if (separator === 3 && word.slice(start, start + 3).toLowerCase() !== '%2f') {
    return redactPublicLinkPath(word);
  }
  let end = word.length;
  while (end > start + separator && TRAILING_PUNCTUATION.has(word[end - 1]!)) end -= 1;
  return `${word.slice(0, start)}${redactPublicLinkPath(word.slice(start, end))}${word.slice(end)}`;
}

/** String members (`title`, `message`, ...) of the extension payload, redacted. */
function redactExtensions(ext: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(ext)) {
    out[k] = typeof v === 'string' ? redactText(v) : v;
  }
  return out;
}

@Catch()
export class ProblemExceptionFilter implements ExceptionFilter {
  constructor(private readonly logger: Logger) {}

  catch(exception: unknown, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const res = ctx.getResponse<Response>();
    const req = ctx.getRequest<Request>();

    let status = HttpStatus.INTERNAL_SERVER_ERROR;
    let detail: string | undefined;
    let extensions: Record<string, unknown> = {};

    if (exception instanceof HttpException) {
      status = exception.getStatus();
      const payload = exception.getResponse();
      if (typeof payload === 'string') {
        detail = payload;
      } else if (payload && typeof payload === 'object') {
        // Strip Nest's internal `statusCode` (it's duplicated in
        // `status` on the Problem body) and pull `message` out as the
        // human-readable `detail` string.
        // eslint-disable-next-line @typescript-eslint/no-unused-vars
        const { statusCode: _drop, message, ...rest } = payload as Record<string, unknown>;
        if (typeof message === 'string') {
          detail = message;
        } else if (Array.isArray(message)) {
          detail = message.filter((m) => typeof m === 'string').join('; ');
        } else if (typeof rest['error'] === 'string') {
          // Structured payload with no `message` (e.g.
          // `{ error: 'ValidationError', issues: [...] }`). Surface a
          // stable short code as the detail so simple consumers still
          // have something to display.
          detail = String(rest['error']);
        }
        extensions = rest;
      }
    } else {
      const bodyProblem = bodyParserProblem(exception);
      if (bodyProblem) {
        status = bodyProblem.status;
        detail = bodyProblem.detail;
      }
    }

    // Never the query string, in the log or the body: an OAuth or single
    // sign-on callback carries the authorization code and state there, and
    // a guard (throttle, CSRF) can reject it before its handler runs. Nor a
    // share/request link token, should one reach a path.
    const path = pathOnly(redactPublicLinkPath(req.originalUrl));

    // Nest's own 404 for an unmatched route reads "Cannot GET <path>", and a
    // service may quote a path in a message: run every free-text member
    // through the same path redactor as `instance`, so a link token that
    // reached a path cannot come back in the body or the log.
    detail = redactText(detail);
    extensions = redactExtensions(extensions);

    // For client-sensitive statuses, avoid leaking server internals.
    if (status === 500) {
      detail = undefined;
      extensions = {};
      this.logger.error(
        { err: exception, path, method: req.method, requestId: req.id },
        'Unhandled exception',
      );
    } else if (status >= 400) {
      this.logger.warn(
        {
          status,
          path,
          method: req.method,
          requestId: req.id,
          detail,
          extensions,
        },
        'Handled exception',
      );
    }

    const body: ProblemDetail = {
      type: `https://weavestream.app/problems/${status}`,
      title: redactText(STATUS_TITLES[status] ?? 'Error'),
      status,
      ...(detail ? { detail } : {}),
      instance: path,
      ...extensions,
    };

    res.status(status);
    res.setHeader('Content-Type', 'application/problem+json');
    res.json(body);
  }
}
