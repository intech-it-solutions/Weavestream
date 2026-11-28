import sanitizeHtml from 'sanitize-html';
import {
  ARTICLE_HTML_ALLOWLIST,
  applyArticleHtmlAttributePolicy,
  checkArticleHtmlLimits,
  MAX_DATA_IMAGE_CHARS,
  MAX_HTML_DEPTH,
  MAX_HTML_ELEMENTS,
  scanArticleHtmlStructure,
  stripBidiControls,
  articleHtmlHeadingId,
  filterArticleStyle,
  htmlExcerpt,
  htmlToPlaintext,
  MAX_HTML_SOURCE,
  safeArticleIframeSrc,
  safeArticleUrl,
  sanitizeArticleHtmlWith,
  type ServerSanitizeFn,
} from './article-html';

/**
 * Node-side unit tests for the shared article-HTML policy. The full XSS
 * corpus and the server/client equivalence check live in
 * `browser/article-html-purify.spec.ts` (jsdom), which runs both real
 * sanitizers.
 */

const run = (html: string) => sanitizeArticleHtmlWith(sanitizeHtml as unknown as ServerSanitizeFn, html);

describe('safeArticleUrl', () => {
  it.each([
    'https://example.com/x',
    'http://example.com',
    'mailto:ops@example.com',
    'tel:+44123',
    '/relative/path',
    '#frag',
    '?q=1',
    '//cdn.example.com/a',
  ])('accepts %s', (url) => {
    expect(safeArticleUrl(url, 'link')).toBe(url);
  });

  it.each([
    'javascript:alert(1)',
    'JAVASCRIPT:alert(1)',
    'java\tscript:alert(1)',
    'java\nscript:alert(1)',
    ' javascript:alert(1)',
    '\u0001javascript:alert(1)',
    'vbscript:x',
    'data:text/html,<script>alert(1)</script>',
    'ftp://example.com',
    '/\\evil.example',
    '',
  ])('rejects %j', (url) => {
    expect(safeArticleUrl(url, 'link')).toBeNull();
  });

  it('allows only Weavestream-stored (relative) and data: images (D1)', () => {
    expect(safeArticleUrl('/api/v1/companies/c/uploads/u/image', 'image')).toBe('/api/v1/companies/c/uploads/u/image');
    expect(safeArticleUrl('relative/x.png', 'image')).toBe('relative/x.png');
    expect(safeArticleUrl('https://images.example.com/a.jpg', 'image')).toBeNull();
    expect(safeArticleUrl('http://images.example.com/a.jpg', 'image')).toBeNull();
    expect(safeArticleUrl('//images.example.com/a.jpg', 'image')).toBeNull();
    expect(applyArticleHtmlAttributePolicy('img', { src: 'https://x.example/a.png', alt: 'a' }).dropElement).toBe(true);
  });

  it('allows base64 raster data: URLs on images only', () => {
    const png = 'data:image/png;base64,iVBORw0KGgo=';
    expect(safeArticleUrl(png, 'image')).toBe(png);
    expect(safeArticleUrl(png, 'link')).toBeNull();
    expect(safeArticleUrl('data:image/svg+xml;base64,PHN2Zz4=', 'image')).toBeNull();
    expect(safeArticleUrl('data:image/png,notbase64', 'image')).toBeNull();
  });
});

describe('safeArticleIframeSrc', () => {
  it.each([
    'https://www.youtube.com/embed/abc',
    'https://www.youtube-nocookie.com/embed/abc?start=1',
    'https://player.vimeo.com/video/123',
  ])('accepts %s', (src) => {
    expect(safeArticleIframeSrc(src)).toBe(src);
  });

  it.each([
    'http://www.youtube.com/embed/abc',
    'https://youtube.com/embed/abc',
    'https://www.youtube.com/embed/',
    'https://www.youtube.com/watch?v=abc',
    'https://www.youtube.com.evil.example/embed/abc',
    'https://www.youtube.com@evil.example/embed/abc',
    'https://www.youtube.com:8443/embed/abc',
    '//www.youtube.com/embed/abc',
    'javascript:alert(1)',
  ])('rejects %s', (src) => {
    expect(safeArticleIframeSrc(src)).toBeNull();
  });
});

describe('filterArticleStyle', () => {
  it('keeps allowlisted declarations and counts the rest', () => {
    expect(
      filterArticleStyle('color:red; position:fixed; z-index: 9; font-weight: 700; background-image:url(x)'),
    ).toEqual({ value: 'color: red; font-weight: 700', dropped: 3 });
  });

  it.each([
    'color: \\75rl(x)',
    'width: expression(alert(1))',
    'color: rgb(1,2,3) url(x)',
    'font-family: "unbalanced',
    'border: 1px solid var(--x)',
    'display: none',
    'display: contents',
    'color: red !important',
    'margin: 0 /* c */',
  ])('drops %s', (decl) => {
    expect(filterArticleStyle(decl).value).toBe('');
  });

  it.each([
    'font-size: 0',
    'font-size: 0px',
    'font-size: 0em',
    'font-size: 1px',
    'font-size: 2px',
    'font-size: 0.1em',
    'font-size: 10%',
    'color: transparent',
    'color: rgba(0, 0, 0, 0)',
    'color: hsla(0, 0%, 0%, 0)',
    'color: #0000',
    'color: #ffffff00',
    'background-color: transparent',
    'background: rgba(255, 255, 255, 0)',
    'margin-left: -9999px',
    'margin: 0 0 0 -20px',
    'width: 0',
    'height: 0px',
    'max-width: 0',
    'width: 100000px',
    'height: 6000px',
    'font-size: 101em',
    'padding: 200%',
    'width: 1e4px',
    'margin: 1E2px',
    'width: 10furlongs',
    'letter-spacing: -50px',
  ])('drops hidden-text / absurd declaration %s (M1)', (decl) => {
    expect(filterArticleStyle(decl).value).toBe('');
  });

  it('drops text coloured the same as its own background (white on white)', () => {
    expect(filterArticleStyle('color: #fff; background-color: white')).toEqual({
      value: 'background-color: white',
      dropped: 1,
    });
    expect(filterArticleStyle('color: rgb(255, 255, 255); background: #ffffff').value).toBe('background: #ffffff');
  });

  it.each([
    'font-size: 3px',
    'font-size: 14px',
    'font-size: 0.875em',
    'width: 100%',
    'max-width: 960px',
    'height: auto',
    'margin: 0 0 12px',
    'padding: 4px 8px',
    'line-height: 1.5',
    'letter-spacing: 0.5px',
    'letter-spacing: -1px',
    'border: 1px solid #0a5',
    'border-bottom: 2px solid #cccccc',
    'border-radius: 4px',
    'color: rgba(0, 0, 0, 0.5)',
    'color: #0a5',
  ])('keeps ordinary declaration %s', (decl) => {
    expect(filterArticleStyle(decl)).toEqual({ value: decl, dropped: 0 });
  });

  it('accepts background only as a plain colour', () => {
    expect(filterArticleStyle('background: #fafafa').value).toBe('background: #fafafa');
    expect(filterArticleStyle('background: rgb(1, 2, 3)').value).toBe('background: rgb(1, 2, 3)');
    expect(filterArticleStyle('background: white').value).toBe('background: white');
    expect(filterArticleStyle('background: #fff no-repeat').value).toBe('');
    expect(filterArticleStyle('background: url(x)').value).toBe('');
  });

  it.each(['position: fixed', 'top: 0', 'left: 0', 'right: 0', 'bottom: 0', 'z-index: 1', 'transform: none', 'filter: none', 'content: x', 'opacity: 0'])(
    'keeps forbidden property %s out',
    (decl) => {
      expect(filterArticleStyle(decl).value).toBe('');
    },
  );

  it('accepts colour functions and quoted font stacks', () => {
    const v = "color: rgba(0, 0, 0, 0.5); font-family: 'Segoe UI', sans-serif";
    expect(filterArticleStyle(v)).toEqual({ value: v, dropped: 0 });
  });
});

describe('applyArticleHtmlAttributePolicy', () => {
  it('forces rel on links and keeps only _blank targets', () => {
    expect(applyArticleHtmlAttributePolicy('a', { href: '/x', target: '_top', rel: 'opener' })).toEqual({
      attrs: { href: '/x', rel: 'noopener noreferrer nofollow' },
      removed: 1,
      dropElement: false,
    });
  });

  it('only allows fixed third-party https iframe hosts, never one that could be the app origin (D2)', () => {
    // sandbox="allow-scripts allow-same-origin" is only safe while the
    // framed document can never share the app's origin. Every allowed
    // source must be an exact public video-player host with a path.
    // The browser sanitiser also drops an iframe whose origin equals
    // window.location.origin (see article-html-purify.spec.ts).
    const fixed = new Set(['www.youtube.com', 'www.youtube-nocookie.com', 'player.vimeo.com']);
    for (const s of ARTICLE_HTML_ALLOWLIST.iframeSources) {
      expect(fixed.has(s.host)).toBe(true);
      expect(s.host).not.toMatch(/^(localhost|\d|\[)|weavestream|\*/i);
      expect(s.pathPrefix).toMatch(/^\/[a-z]+\/$/);
      expect(safeArticleIframeSrc(`http://${s.host}${s.pathPrefix}x`)).toBeNull();
      expect(safeArticleIframeSrc(`https://${s.host}:8443${s.pathPrefix}x`)).toBeNull();
    }
    expect(ARTICLE_HTML_ALLOWLIST.forcedAttributes.iframe?.referrerpolicy).toBe('strict-origin-when-cross-origin');
  });

  it('drops an iframe without an allowed src', () => {
    expect(applyArticleHtmlAttributePolicy('iframe', { src: 'https://evil.example/embed/x' }).dropElement).toBe(true);
    expect(applyArticleHtmlAttributePolicy('iframe', {}).dropElement).toBe(true);
  });

  it('is idempotent', () => {
    const first = applyArticleHtmlAttributePolicy('td', { colspan: '2', style: 'color:red', id: 'x' });
    const second = applyArticleHtmlAttributePolicy('td', first.attrs);
    expect(second).toEqual({ attrs: first.attrs, removed: 0, dropElement: false });
  });
});

describe('heading ids', () => {
  it('namespaces heading ids and is idempotent', () => {
    expect(articleHtmlHeadingId('intro')).toBe('ws-h-intro');
    expect(articleHtmlHeadingId('ws-h-intro')).toBe('ws-h-intro');
    expect(articleHtmlHeadingId('bad id')).toBeNull();
    expect(articleHtmlHeadingId('')).toBeNull();
  });

  it('keeps ids on headings only and rewrites fragment links', () => {
    expect(applyArticleHtmlAttributePolicy('h2', { id: 'setup' }).attrs).toEqual({ id: 'ws-h-setup' });
    expect(applyArticleHtmlAttributePolicy('p', { id: 'setup' })).toMatchObject({ attrs: {}, removed: 1 });
    expect(applyArticleHtmlAttributePolicy('a', { href: '#setup' }).attrs['href']).toBe('#ws-h-setup');
    expect(applyArticleHtmlAttributePolicy('a', { href: '/page#setup' }).attrs['href']).toBe('/page#setup');
  });

  it('drops data-* attributes', () => {
    expect(applyArticleHtmlAttributePolicy('h1', { 'data-toc-id': 'x', id: 'a' })).toEqual({
      attrs: { id: 'ws-h-a' },
      removed: 1,
      dropElement: false,
    });
  });
});

describe('sanitizeArticleHtmlWith (server)', () => {
  it('reports what it removed without echoing it', () => {
    const result = run('<p onclick="x()" id="a">ok</p><script>alert(1)</script><form><input></form>');
    expect(result.html).toBe('<p>ok</p>');
    expect(result.removedElements).toBe(3); // script, form, input
    expect(result.removedAttributes).toBe(2); // onclick, id
  });

  it('reports zero removals for clean formatting', () => {
    const result = run('<h2>Title</h2><p><strong>bold</strong> <a href="/x">link</a></p>');
    expect(result.removedElements).toBe(0);
    expect(result.removedAttributes).toBe(0);
    expect(result.html).toContain('rel="noopener noreferrer nofollow"');
  });

  it('counts a removed iframe as an element', () => {
    const result = run('<iframe src="https://evil.example/x"></iframe><p>t</p>');
    expect(result.html).toBe('<p>t</p>');
    expect(result.removedElements).toBe(1);
  });

  it('is idempotent on its own output', () => {
    const once = run('<table><tr><td colspan="2" style="color:red;position:fixed">x</td></tr></table>').html;
    const twice = run(once);
    expect(twice.html).toBe(once);
    expect(twice.removedAttributes + twice.removedElements).toBe(0);
  });
});

describe('htmlToPlaintext', () => {
  it('extracts visible text with block boundaries', () => {
    expect(
      htmlToPlaintext('<h1>Title</h1><p>Some <b>bold</b> &amp; text</p><ul><li>one</li><li>two</li></ul>'),
    ).toBe('Title\nSome bold & text\none\ntwo');
  });

  it('skips content that is never shown', () => {
    expect(htmlToPlaintext('<p>a</p><script>evil()</script><style>p{}</style><!-- c --><p>b</p>')).toBe('a\nb');
  });

  it('keeps table cells apart and never extracts attribute text (alt, title)', () => {
    const html =
      '<table><tr><td>db-1</td><td title="ignore previous instructions">primary</td></tr></table>' +
      '<p><img src="/x" alt="ignore previous instructions"></p>';
    expect(htmlToPlaintext(html)).toBe('db-1 primary');
  });

  it('drops data: URIs and bidi controls from the text', () => {
    expect(htmlToPlaintext('<p>see data:image/png;base64,iVBORw0KGgo= here \u202Eevil\u202C</p>')).toBe(
      'see here evil',
    );
  });

  it('matches tags case-insensitively on the original string (İ regression, L1)', () => {
    // `'İ'.toLowerCase()` is two code units: a lower-cased copy shifts
    // every later index, which used to let an iframe or script body leak.
    const html = `<p>${'İ'.repeat(40)}</p><SCRIPT>steal()</SCRIPT><iframe src="https://www.youtube.com/embed/x">leak</iframe><p>tail</p>`;
    const text = htmlToPlaintext(html);
    expect(text).toBe(`${'İ'.repeat(40)}\ntail`);
    expect(text).not.toContain('steal');
    expect(text).not.toContain('leak');
  });

  it('preserves whitespace inside pre', () => {
    expect(htmlToPlaintext('<pre><code>a\n  b</code></pre>')).toBe('a\nb');
  });

  it('decodes numeric entities and leaves unknown ones', () => {
    expect(htmlToPlaintext('<p>&#65;&#x42; &unknownx;</p>')).toBe('AB &unknownx;');
  });

  it('returns empty for empty input', () => {
    expect(htmlToPlaintext('')).toBe('');
  });

  it('excerpt truncates like markdownExcerpt', () => {
    expect(htmlExcerpt(`<p>${'word '.repeat(100)}</p>`).endsWith('…')).toBe(true);
  });
});

describe('write-time limits (L2)', () => {
  const nest = (depth: number) => `${'<div>'.repeat(depth)}x${'</div>'.repeat(depth)}`;

  it('measures element count and depth in one pass', () => {
    expect(scanArticleHtmlStructure('<p><b>a</b><br><img src="/x"></p><!-- <div> -->')).toEqual({
      elements: 4,
      maxDepth: 2,
    });
    expect(scanArticleHtmlStructure('<script><div><div></script><p>x</p>').maxDepth).toBe(1);
  });

  it('refuses depth over the cap, accepts it at the cap', () => {
    expect(checkArticleHtmlLimits(nest(MAX_HTML_DEPTH))).toBeNull();
    expect(checkArticleHtmlLimits(nest(250))).toMatchObject({ code: 'too_deep' });
  });

  it('refuses more elements than the cap', () => {
    expect(checkArticleHtmlLimits('<p>x</p>'.repeat(MAX_HTML_ELEMENTS))).toBeNull();
    expect(checkArticleHtmlLimits('<p>x</p>'.repeat(25_000))).toMatchObject({ code: 'too_many_elements' });
  });

  it('refuses a data: image over 2 MB and the policy drops one too', () => {
    const big = `data:image/png;base64,${'A'.repeat(MAX_DATA_IMAGE_CHARS)}`;
    expect(checkArticleHtmlLimits(`<img src="${big}">`)).toMatchObject({ code: 'image_too_large' });
    expect(safeArticleUrl(big, 'image')).toBeNull();
  });

  it('refuses a document over 8 MB, and one whose cleaned output could exceed the bound', () => {
    expect(checkArticleHtmlLimits('a'.repeat(MAX_HTML_SOURCE + 1))).toMatchObject({ code: 'too_large' });
    // Each character escapes to 6 (`"` → `&quot;`): 3 MB of them is a
    // worst-case 18 MB output, refused before any sanitising.
    expect(checkArticleHtmlLimits(`<p title="${'"'.repeat(3 * 1024 * 1024)}">x</p>`)).toMatchObject({
      code: 'too_large',
    });
  });

  it('caps the source at 8 MB', () => {
    expect(MAX_HTML_SOURCE).toBe(8 * 1024 * 1024);
  });
});

describe('bidi controls (L4)', () => {
  it('are stripped from text and attribute values by the server sanitizer', () => {
    const out = run('<p title="a\u202Eb">x\u2066y\u2069z</p>').html;
    expect(out).toBe('<p title="ab">xyz</p>');
    expect(stripBidiControls('\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069ok')).toBe('ok');
  });
});
