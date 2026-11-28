/**
 * @jest-environment jsdom
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import createDOMPurify from 'dompurify';
import sanitizeHtml from 'sanitize-html';
import {
  ARTICLE_HTML_ALLOWLIST,
  articleHtmlAttributeNames,
  filterArticleStyle,
  safeArticleIframeSrc,
  safeArticleUrl,
  sanitizeArticleHtmlWith,
  type ServerSanitizeFn,
} from '../article-html';
import { createArticleHtmlSanitizer, type ArticleHtmlPurifier } from './article-html-purify';

/**
 * The security pin for article `html` mode. Runs the REAL sanitize-html
 * (server write path) and the REAL DOMPurify (every render path) over
 * one fixture corpus and asserts, for every entry:
 *
 *   1. both outputs pass the same structural safety check;
 *   2. the entry's own `keep` / `gone` / `noText` expectations hold for
 *      both outputs;
 *   3. the two outputs are EQUIVALENT once parsed into a DOM — so the
 *      shared allowlist really is one policy, not two that drift.
 *
 * Over-restrictive failures are silent (a stripped colspan just looks
 * wrong), so the `format` entries are load-bearing, not decoration.
 */

interface CorpusEntry {
  id: string;
  kind: 'xss' | 'format';
  html: string;
  keep?: string[];
  gone?: string[];
  noText?: string[];
  /** Documented, inert parser difference — skips only the equality check. */
  notEquivalentBecause?: string;
}

const corpus = (
  JSON.parse(
    readFileSync(join(__dirname, '..', '__fixtures__', 'article-html-corpus.json'), 'utf8'),
  ) as { entries: CorpusEntry[] }
).entries;

const serverSanitize = sanitizeHtml as unknown as ServerSanitizeFn;
const clientSanitize = createArticleHtmlSanitizer(
  createDOMPurify(window) as unknown as ArticleHtmlPurifier,
);

function server(html: string): string {
  return sanitizeArticleHtmlWith(serverSanitize, html).html;
}

function parse(html: string): HTMLElement {
  const host = document.createElement('div');
  // Test-only: parsing sanitizer OUTPUT into a detached element to
  // inspect it. Nothing here is attached to the document.
  host.innerHTML = html;
  return host;
}

/** Order-insensitive canonical form of a parsed tree. */
function canonical(node: Node): string {
  if (node.nodeType === 3) return JSON.stringify(node.nodeValue);
  if (node.nodeType !== 1) return '';
  const el = node as Element;
  const attrs = Array.from(el.attributes)
    .map((a) => `${a.name}=${JSON.stringify(a.value)}`)
    .sort()
    .join(' ');
  const kids = Array.from(el.childNodes).map(canonical).join('');
  return `<${el.nodeName.toLowerCase()}${attrs ? ' ' + attrs : ''}>${kids}</>`;
}

const ALL_ATTRS = new Set(articleHtmlAttributeNames());

function assertSafe(html: string, label: string): void {
  const root = parse(html);
  for (const el of Array.from(root.querySelectorAll('*'))) {
    const tag = el.nodeName.toLowerCase();
    expect([label, tag, ARTICLE_HTML_ALLOWLIST.tags.includes(tag)]).toEqual([label, tag, true]);
    for (const attr of Array.from(el.attributes)) {
      const ok =
        ALL_ATTRS.has(attr.name) &&
        !attr.name.startsWith('on') &&
        (ARTICLE_HTML_ALLOWLIST.globalAttributes.includes(attr.name) ||
          (ARTICLE_HTML_ALLOWLIST.attributes[tag] ?? []).includes(attr.name));
      expect([label, tag, attr.name, ok]).toEqual([label, tag, attr.name, true]);
      if (attr.name === 'href') expect(safeArticleUrl(attr.value, 'link')).toBe(attr.value);
      if (attr.name === 'src' && tag === 'img') expect(safeArticleUrl(attr.value, 'image')).toBe(attr.value);
      if (attr.name === 'src' && tag === 'iframe') expect(safeArticleIframeSrc(attr.value)).toBe(attr.value);
      if (attr.name === 'style') expect(filterArticleStyle(attr.value)).toEqual({ value: attr.value, dropped: 0 });
      if (attr.name === 'id') {
        expect([label, tag, /^h[1-6]$/.test(tag), attr.value.startsWith('ws-h-')]).toEqual([label, tag, true, true]);
      }
      if (attr.name.startsWith('data-')) throw new Error(`${label}: data attribute ${attr.name} survived`);
    }
    if (tag === 'a') expect(el.getAttribute('rel')).toBe('noopener noreferrer nofollow');
    if (tag === 'iframe') {
      expect(el.getAttribute('sandbox')).toBe('allow-scripts allow-same-origin allow-presentation');
      expect(el.getAttribute('referrerpolicy')).toBe('strict-origin-when-cross-origin');
      expect(el.childNodes).toHaveLength(0);
    }
  }
  expect(html).not.toMatch(/javascript:|vbscript:|data:text|expression\s*\(|url\s*\(/i);
}

describe.each(corpus.map((e) => [e.id, e] as const))('%s', (_id, entry) => {
  const outputs = () => ({ server: server(entry.html), client: clientSanitize(entry.html) });

  it('is safe from both sanitizers', () => {
    const { server: s, client: c } = outputs();
    assertSafe(s, 'server');
    assertSafe(c, 'client');
  });

  it('meets its keep / gone / noText expectations in both outputs', () => {
    const o = outputs();
    for (const [side, html] of Object.entries(o)) {
      const root = parse(html);
      for (const sel of entry.keep ?? []) {
        expect([side, sel, root.querySelector(sel) !== null]).toEqual([side, sel, true]);
      }
      for (const sel of entry.gone ?? []) {
        expect([side, sel, root.querySelector(sel) === null]).toEqual([side, sel, true]);
      }
      for (const text of entry.noText ?? []) {
        expect([side, text, html.toLowerCase().includes(text.toLowerCase())]).toEqual([side, text, false]);
      }
    }
  });

  it('produces equivalent output on server and client', () => {
    const { server: s, client: c } = outputs();
    if (entry.notEquivalentBecause) {
      // Still safe (asserted above); the reason is recorded in the corpus.
      expect(entry.notEquivalentBecause.length).toBeGreaterThan(20);
      return;
    }
    expect(canonical(parse(s))).toBe(canonical(parse(c)));
  });

  it('is stable: re-sanitising the output changes nothing', () => {
    const s = server(entry.html);
    expect(canonical(parse(server(s)))).toBe(canonical(parse(s)));
    expect(canonical(parse(clientSanitize(s)))).toBe(canonical(parse(s)));
  });
});

describe('createArticleHtmlSanitizer', () => {
  it('does not leak its hooks into another DOMPurify instance', () => {
    const other = createDOMPurify(window);
    const out = other.sanitize('<a href="https://example.com" id="x">y</a>');
    expect(out).not.toContain('nofollow');
  });

  it('drops an iframe whose source is the app origin itself (D2)', () => {
    const host = ARTICLE_HTML_ALLOWLIST.iframeSources[0]!;
    const sameOrigin = createArticleHtmlSanitizer(
      createDOMPurify(window) as unknown as ArticleHtmlPurifier,
      { appOrigin: `https://${host.host}` },
    );
    const html = `<iframe src="https://${host.host}${host.pathPrefix}abc"></iframe><p>t</p>`;
    expect(parse(sameOrigin(html)).querySelector('iframe')).toBeNull();
    expect(parse(clientSanitize(html)).querySelector('iframe')).not.toBeNull();
  });

  it('keeps formatting fixtures intact (spot check)', () => {
    const html = clientSanitize('<table><tr><td colspan="2" style="color: red">x</td></tr></table>');
    expect(parse(html).querySelector('td[colspan="2"][style="color: red"]')).not.toBeNull();
  });
});
