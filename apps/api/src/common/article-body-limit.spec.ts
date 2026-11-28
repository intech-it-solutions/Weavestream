import express from 'express';
import cookieParser from 'cookie-parser';
import request from 'supertest';
import { createHmac } from 'node:crypto';
import { MAX_HTML_SOURCE } from '@weavestream/shared';
import {
  ARTICLE_WRITE_BODY_LIMIT_BYTES,
  articleWriteBodyParser,
  isArticleWriteRoute,
} from './article-body-limit.js';

const CO = '00000000-0000-4000-8000-000000000001';
const ART = '00000000-0000-4000-8000-000000000002';
const SIGNING_KEY = 'test-only-signing-key';
const SESSION = 'ws_session';
const ACCESS = 'ws_session_access';

/** cookie-signature's format: `value.base64(hmac-sha256)` without padding. */
function sign(value: string, secret: string): string {
  return `${value}.${createHmac('sha256', secret).update(value).digest('base64').replace(/=+$/, '')}`;
}

/** A cookie header value signed the way cookie-parser verifies it. */
function signedCookie(name: string, value: string): string {
  return `${name}=${encodeURIComponent(`s:${sign(value, SIGNING_KEY)}`)}`;
}

describe('article write body limit', () => {
  it('matches only article create and update', () => {
    expect(isArticleWriteRoute('POST', `/api/v1/companies/${CO}/articles`)).toBe(true);
    expect(isArticleWriteRoute('PATCH', `/api/v1/companies/${CO}/articles/${ART}`)).toBe(true);
    expect(isArticleWriteRoute('POST', `/api/v1/companies/${CO}/articles/${ART}/move`)).toBe(false);
    expect(isArticleWriteRoute('PATCH', `/api/v1/companies/${CO}/articles`)).toBe(false);
    expect(isArticleWriteRoute('GET', `/api/v1/companies/${CO}/articles/${ART}`)).toBe(false);
    expect(isArticleWriteRoute('POST', `/api/v1/companies/${CO}/assets`)).toBe(false);
    expect(isArticleWriteRoute('POST', `/api/v1/companies/${CO}/articles-x`)).toBe(false);
  });

  it('allows an 8 MB html source with JSON escaping headroom', () => {
    expect(ARTICLE_WRITE_BODY_LIMIT_BYTES).toBeGreaterThanOrEqual(MAX_HTML_SOURCE * 2);
  });

  function app() {
    const a = express();
    a.use(cookieParser(SIGNING_KEY));
    a.use(articleWriteBodyParser({ credentialCookies: [ACCESS, SESSION] }));
    a.use(express.json({ limit: '2mb' }));
    a.use((req, res) => {
      res.json({ size: JSON.stringify(req.body ?? null).length });
    });
    return a;
  }

  const big = { htmlSource: `<p>${'a'.repeat(3 * 1024 * 1024)}</p>` };
  const create = `/api/v1/companies/${CO}/articles`;
  const update = `/api/v1/companies/${CO}/articles/${ART}`;

  describe('no credential: the 2 MB limit applies (F1)', () => {
    it('refuses a 3 MB anonymous article write', async () => {
      await request(app()).post(create).send(big).expect(413);
      await request(app()).patch(update).send(big).expect(413);
    });

    it('does not count an unsigned or badly signed cookie', async () => {
      await request(app()).post(create).set('Cookie', `${ACCESS}=forged`).send(big).expect(413);
      await request(app())
        .post(create)
        .set('Cookie', `${ACCESS}=${encodeURIComponent('s:forged.badsignature')}`)
        .send(big)
        .expect(413);
    });

    it('does not count a foreign bearer token', async () => {
      await request(app()).post(create).set('Authorization', 'Bearer eyJhbGciOi.x.y').send(big).expect(413);
      await request(app()).post(create).set('Authorization', 'Basic d3NfeDp5').send(big).expect(413);
    });

    it('still accepts a small anonymous body (the guard decides auth later)', async () => {
      await request(app()).post(create).send({ htmlSource: '<p>x</p>' }).expect(200);
    });
  });

  describe('credential present: 18 MB applies (F1)', () => {
    it('accepts a 3 MB write with a signed access cookie', async () => {
      await request(app()).post(create).set('Cookie', signedCookie(ACCESS, 'jwt')).send(big).expect(200);
    });

    it('accepts a 3 MB write with only the signed session cookie', async () => {
      await request(app()).patch(update).set('Cookie', signedCookie(SESSION, 'refresh')).send(big).expect(200);
    });

    it('accepts a 3 MB write with an API key or delegation bearer', async () => {
      await request(app()).post(create).set('Authorization', 'Bearer ws_key_secret').send(big).expect(200);
      await request(app()).patch(update).set('Authorization', 'bearer wsd_handle').send(big).expect(200);
    });

    it('still refuses a body over the article limit', async () => {
      const over = { htmlSource: 'a'.repeat(ARTICLE_WRITE_BODY_LIMIT_BYTES + 1) };
      await request(app()).post(create).set('Authorization', 'Bearer ws_key_secret').send(over).expect(413);
    });
  });

  describe('other routes: 2 MB applies even with a credential (F1)', () => {
    it('refuses a 3 MB body elsewhere', async () => {
      await request(app())
        .post(`/api/v1/companies/${CO}/assets`)
        .set('Authorization', 'Bearer ws_key_secret')
        .send(big)
        .expect(413);
      await request(app())
        .post(`/api/v1/companies/${CO}/articles/${ART}/move`)
        .set('Cookie', signedCookie(ACCESS, 'jwt'))
        .send(big)
        .expect(413);
    });
  });
});
