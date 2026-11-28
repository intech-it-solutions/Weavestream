import { MAX_HTML_SOURCE } from '../article-html';
import {
  articleDefaultEditorModeSchema,
  articleEditorModeSchema,
  createArticleSchema,
  updateArticleSchema,
} from './article';
import { updateSettingsSchema } from './settings';

/**
 * The body invariant: exactly one of content / markdownSource /
 * htmlSource is set, and it matches editorMode. The service enforces the
 * same rule against the STORED mode; this file pins the wire shape.
 */
describe('article editor modes', () => {
  it('accepts html as an article mode but not as the workspace default', () => {
    expect(articleEditorModeSchema.parse('html')).toBe('html');
    expect(articleDefaultEditorModeSchema.safeParse('html').success).toBe(false);
    expect(updateSettingsSchema.safeParse({ articleDefaultEditorMode: 'html' }).success).toBe(false);
  });
});

describe('createArticleSchema html mode', () => {
  it('accepts an html body', () => {
    const v = createArticleSchema.parse({ title: 'T', editorMode: 'html', htmlSource: '<p>x</p>' });
    expect(v).toMatchObject({ editorMode: 'html', htmlSource: '<p>x</p>' });
  });

  it('strips a stray body field from another mode', () => {
    const v = createArticleSchema.parse({
      title: 'T',
      editorMode: 'html',
      htmlSource: '<p>x</p>',
      markdownSource: '# no',
    }) as Record<string, unknown>;
    expect(v['markdownSource']).toBeUndefined();
  });

  it('rejects html mode without htmlSource, empty, or over the cap', () => {
    expect(createArticleSchema.safeParse({ title: 'T', editorMode: 'html' }).success).toBe(false);
    expect(createArticleSchema.safeParse({ title: 'T', editorMode: 'html', htmlSource: '' }).success).toBe(false);
    expect(
      createArticleSchema.safeParse({
        title: 'T',
        editorMode: 'html',
        htmlSource: `<p>${'a'.repeat(MAX_HTML_SOURCE)}</p>`,
      }).success,
    ).toBe(false);
  });
});

describe('updateArticleSchema body invariant', () => {
  it('accepts htmlSource with editorMode html, or alone', () => {
    expect(updateArticleSchema.safeParse({ editorMode: 'html', htmlSource: '<p>x</p>' }).success).toBe(true);
    expect(updateArticleSchema.safeParse({ htmlSource: '<p>x</p>' }).success).toBe(true);
  });

  it.each([
    [{ htmlSource: '<p>x</p>', markdownSource: '# x' }],
    [{ htmlSource: '<p>x</p>', content: { type: 'doc' } }],
    [{ editorMode: 'html', markdownSource: '# x' }],
    [{ editorMode: 'markdown', htmlSource: '<p>x</p>' }],
    [{ editorMode: 'tiptap', htmlSource: '<p>x</p>' }],
  ])('rejects %j', (body) => {
    expect(updateArticleSchema.safeParse(body).success).toBe(false);
  });
});
