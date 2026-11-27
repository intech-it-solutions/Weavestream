import type { IncomingMessage, ServerResponse } from 'node:http';
import { pathOnly } from './redact-url.js';
import { redactPublicLinkPath } from './redact-public-link-path.js';

/** Compact access logs: avoid logging full req/res headers on every line. */
export const httpSerializers = {
  req: (req: IncomingMessage) => {
    const id = (req as IncomingMessage & { id?: string }).id;
    // Never the query string: /oauth/callback carries the code and state in it.
    // And never a share/request link token, should one reach a path. Request
    // bodies are not logged at all.
    return { id, method: req.method, url: redactPublicLinkPath(pathOnly(req.url)) };
  },
  res: (res: ServerResponse) => ({ statusCode: res.statusCode }),
};
