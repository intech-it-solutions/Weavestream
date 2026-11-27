import type { IncomingMessage, ServerResponse } from 'node:http';
import { httpSerializers } from './http-log-serializers.js';

describe('httpSerializers', () => {
  // Obviously fictional token-shaped text; do not "fix" it into a real one.
  const FAKE_TOKEN = 'FAKE-TOKEN-do-not-use-0123456789abcdefghijklmnopq';

  it('logs method, id and path only, never the query string', () => {
    const req = { id: 'r1', method: 'GET', url: '/api/v1/health?x=secret' } as unknown as IncomingMessage;
    expect(httpSerializers.req(req)).toEqual({ id: 'r1', method: 'GET', url: '/api/v1/health' });
  });

  it('keeps a share/request link token out of the access-log URL', () => {
    const req = {
      id: 'r2',
      method: 'POST',
      url: `/api/v1/public/password-links/${FAKE_TOKEN}/reveal?token=${FAKE_TOKEN}`,
      body: { token: FAKE_TOKEN },
    } as unknown as IncomingMessage;
    const out = httpSerializers.req(req);
    expect(JSON.stringify(out)).not.toContain(FAKE_TOKEN);
    expect(Object.keys(out).sort()).toEqual(['id', 'method', 'url']);
  });

  it('logs only the status code of a response', () => {
    expect(httpSerializers.res({ statusCode: 404 } as ServerResponse)).toEqual({ statusCode: 404 });
  });
});
