import { ConflictException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { UploadsService } from './uploads.service.js';
import { clientReadableUploadSql } from './client-upload-visibility.js';

/**
 * Images in HTML-mode articles live in `html_source`, not in `content` or
 * `markdown_source`. Every scan that decides whether an upload is embedded
 * (link state, photo-delete gate, client read, client search) must read all
 * three body columns, in that order, and match the URL case-insensitively.
 */
const COMPANY = '00000000-0000-4000-8000-0000000000c1';
const ARTICLE = '11111111-1111-4111-8111-111111111111';
const UPLOAD = '44444444-4444-4444-8444-44444444aaaa';
const html = (id: string) =>
  `<p><img src="/api/v1/companies/${COMPANY}/uploads/${id}/image"></p>`;

function build(liveRows: unknown[], versionRows: unknown[]) {
  const queryRaw = jest
    .fn()
    .mockResolvedValueOnce(liveRows)
    .mockResolvedValueOnce(versionRows);
  const upload = {
    id: UPLOAD,
    companyId: COMPANY,
    attachedToType: 'article',
    attachedToId: null,
    deletedAt: null,
  };
  const prisma = {
    $queryRaw: queryRaw,
    upload: {
      findFirst: jest.fn().mockResolvedValue(upload),
      updateMany: jest.fn(),
      findFirstOrThrow: jest.fn(),
    },
  };
  const service = new UploadsService(
    prisma as never,
    {} as never,
    { client: {} } as never,
    { log: jest.fn() } as never,
    { values: { MAX_UPLOAD_MB: 1, ALLOWED_UPLOAD_MIME: '' } } as never,
  );
  return { service, queryRaw, prisma };
}

const row = (over: Record<string, unknown>) => ({
  id: ARTICLE,
  article_id: ARTICLE,
  slug: 'html-article',
  title: 'HTML article',
  archived_at: null,
  content_text: null,
  markdown_source: null,
  html_source: null,
  ...over,
});

describe('article upload scans read html_source too', () => {
  it('classifies an image embedded in a live HTML article as live', async () => {
    const { service } = build([row({ html_source: html(UPLOAD) })], []);
    const result = await service.classifyArticleUploads(COMPANY, [UPLOAD]);
    expect(result.get(UPLOAD)?.state).toBe('live');
  });

  it('classifies an image in a published HTML article version as versioned', async () => {
    const { service } = build([], [row({ html_source: html(UPLOAD) })]);
    const result = await service.classifyArticleUploads(COMPANY, [UPLOAD]);
    expect(result.get(UPLOAD)?.state).toBe('versioned');
  });

  it('classifies an image in an archived HTML article as archived', async () => {
    const { service } = build(
      [row({ html_source: html(UPLOAD), archived_at: new Date('2026-01-01T00:00:00Z') })],
      [],
    );
    const result = await service.classifyArticleUploads(COMPANY, [UPLOAD]);
    expect(result.get(UPLOAD)?.state).toBe('archived');
  });

  it('matches an upper-case URL id against a lower-case upload id', async () => {
    const { service } = build([row({ html_source: html(UPLOAD.toUpperCase()) })], []);
    const result = await service.classifyArticleUploads(COMPANY, [UPLOAD]);
    expect(result.get(UPLOAD)?.state).toBe('live');
  });

  it('asks the database for html_source in both scans, case-insensitively, in order', async () => {
    const { service, queryRaw } = build([], []);
    await service.classifyArticleUploads(COMPANY, [UPLOAD]);
    expect(queryRaw).toHaveBeenCalledTimes(2);
    for (const call of queryRaw.mock.calls) {
      const { sql } = call[0] as { sql: string };
      expect(sql).toContain('html_source');
      expect(sql).toContain('~*');
      expect(sql).not.toMatch(/ ~ \$/);
      expect(sql).toContain('ILIKE');
    }
  });

  it('keeps the photo-delete gate: an HTML-embedded live image cannot be deleted', async () => {
    const { service, prisma } = build([row({ html_source: html(UPLOAD) })], []);
    const operator = { id: 'op-1', role: 'OPERATOR' } as never;
    await expect(
      service.softDeleteFromPhotos(operator, COMPANY, UPLOAD, { ip: '127.0.0.1', userAgent: 'jest' }),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(prisma.upload.updateMany).not.toHaveBeenCalled();
  });
});

describe('clientReadableUploadSql article body match', () => {
  const { sql, values } = Prisma.sql`${clientReadableUploadSql('u', '99999999-9999-4999-8999-999999999999')}`;

  it('reads content, markdown_source, then html_source', () => {
    expect(sql).toContain('COALESCE(a.content::text, a.markdown_source, a.html_source)');
  });

  it('matches the URL case-insensitively, after a cheap ILIKE on the upload id', () => {
    expect(sql).toContain('~*');
    expect(sql).toMatch(/ILIKE '%' \|\| u\.id::text \|\| '%'/);
    expect(sql.indexOf('ILIKE')).toBeLessThan(sql.indexOf('~*'));
  });

  it('binds the actor id', () => {
    expect(values).toContain('99999999-9999-4999-8999-999999999999');
  });
});
