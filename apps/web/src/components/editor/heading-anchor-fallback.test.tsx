/** @jest-environment jsdom */
import '@testing-library/jest-dom';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { act, fireEvent, render } from '@testing-library/react';
import { HeadingAnchorFallback, headingAnchorFallbackTarget } from './heading-anchor-fallback';

/**
 * F2: old `#slug` deep links and in-article `href="#slug"` links keep
 * working now that generated heading ids carry the `ws-h-` prefix.
 */

const scrolled: string[] = [];

beforeAll(() => {
  Element.prototype.scrollIntoView = function scrollIntoView(this: Element) {
    scrolled.push(this.id);
  };
});

beforeEach(() => {
  scrolled.length = 0;
  document.body.innerHTML = '';
  window.history.replaceState(null, '', '/');
});

function article(inner: string): void {
  const root = document.createElement('div');
  root.className = 'sd-editor sd-richtext-view';
  // Test fixture markup, not article content: fixed literal string.
  root.innerHTML = inner;
  document.body.appendChild(root);
}

describe('headingAnchorFallbackTarget', () => {
  it('falls back to ws-h-x only when #x matches nothing', () => {
    article('<h2 id="ws-h-setup">Setup</h2><h2 id="plain">Plain</h2>');
    expect(headingAnchorFallbackTarget(document, '#setup')?.id).toBe('ws-h-setup');
    expect(headingAnchorFallbackTarget(document, '#plain')).toBeNull();
    expect(headingAnchorFallbackTarget(document, '#ws-h-setup')).toBeNull();
    expect(headingAnchorFallbackTarget(document, '#missing')).toBeNull();
    expect(headingAnchorFallbackTarget(document, '#')).toBeNull();
    expect(headingAnchorFallbackTarget(document, '#%E0%A4%A')).toBeNull();
  });

  it('decodes percent-escaped hashes', () => {
    article('<h2 id="ws-h-café">x</h2>');
    expect(headingAnchorFallbackTarget(document, '#caf%C3%A9')?.id).toBe('ws-h-café');
  });
});

describe('HeadingAnchorFallback', () => {
  it('scrolls to ws-h-x for an old #x link on load and canonicalises the hash', () => {
    article('<h2 id="ws-h-setup">Setup</h2>');
    window.history.replaceState(null, '', '/a#setup');
    render(<HeadingAnchorFallback articleId="a1" />);
    expect(scrolled).toEqual(['ws-h-setup']);
    expect(window.location.hash).toBe('#ws-h-setup');
  });

  it('waits for headings whose ids are assigned after mount', () => {
    jest.useFakeTimers();
    try {
      window.history.replaceState(null, '', '/a#later');
      render(<HeadingAnchorFallback articleId="a1" />);
      expect(scrolled).toEqual([]);
      article('<h2 id="ws-h-later">Later</h2>');
      act(() => {
        jest.advanceTimersByTime(100);
      });
      expect(scrolled).toEqual(['ws-h-later']);
    } finally {
      jest.useRealTimers();
    }
  });

  it('handles a hashchange to an old id', () => {
    article('<h2 id="ws-h-next">Next</h2>');
    render(<HeadingAnchorFallback articleId="a1" />);
    act(() => {
      window.history.replaceState(null, '', '/a#next');
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    });
    expect(scrolled).toEqual(['ws-h-next']);
  });

  it('redirects an in-article href="#x" click to ws-h-x', () => {
    article('<p><a href="#setup">go</a></p><h2 id="ws-h-setup">Setup</h2>');
    render(<HeadingAnchorFallback articleId="a1" />);
    const link = document.querySelector('a')!;
    const notPrevented = fireEvent.click(link);
    expect(notPrevented).toBe(false);
    expect(scrolled).toEqual(['ws-h-setup']);
    expect(window.location.hash).toBe('#ws-h-setup');
  });

  it('leaves clicks alone when the target exists, with modifiers, or outside the article', () => {
    article('<p><a href="#plain">p</a></p><h2 id="plain">Plain</h2><h2 id="ws-h-setup">S</h2>');
    const outside = document.createElement('a');
    outside.setAttribute('href', '#setup');
    document.body.appendChild(outside);
    render(<HeadingAnchorFallback articleId="a1" />);
    expect(fireEvent.click(document.querySelector('.sd-richtext-view a')!)).toBe(true);
    expect(fireEvent.click(outside)).toBe(true);
    const inside = document.createElement('a');
    inside.setAttribute('href', '#setup');
    document.querySelector('.sd-richtext-view')!.appendChild(inside);
    expect(fireEvent.click(inside, { ctrlKey: true })).toBe(true);
    expect(scrolled).toEqual([]);
  });

  it('removes its listeners on unmount', () => {
    article('<p><a href="#setup">go</a></p><h2 id="ws-h-setup">Setup</h2>');
    const { unmount } = render(<HeadingAnchorFallback articleId="a1" />);
    unmount();
    fireEvent.click(document.querySelector('a')!);
    expect(scrolled).toEqual([]);
  });
});

describe('HeadingAnchorFallback wiring', () => {
  // Both article read pages are async server components, so this pins the
  // mount at source level rather than rendering them.
  it.each([
    'app/admin/companies/[id]/articles/[articleId]/page.tsx',
    'app/portal/[companySlug]/articles/[slug]/page.tsx',
  ])('is mounted on %s', (page) => {
    const src = readFileSync(join(__dirname, '..', '..', page), 'utf8');
    expect(src).toContain('<HeadingAnchorFallback articleId={article.id} />');
  });
});
