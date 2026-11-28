/** @jest-environment jsdom */
import '@testing-library/jest-dom';
import { render, screen } from '@testing-library/react';
import { HtmlBody } from './HtmlBody';
import { ArticleBodyView } from '../../features/articles/ArticleBodyView';
import { makeHtmlArticle } from '../../features/articles/test-fixtures';

/**
 * Mobile html reader: the stored html is re-sanitised with the shared
 * allowlist before it reaches the DOM, and the pre-load / offline
 * fallback is plain text, never markup.
 */

const HOSTILE =
  '<p>Before</p><script>window.__pwned = 1</script><img src="x" onerror="window.__pwned = 2">' +
  '<a href="javascript:alert(1)">js</a><div style="position: fixed; color: red">overlay</div>' +
  '<iframe src="https://evil.example/embed/x"></iframe><p data-x="1" class="c">After</p>';

describe('HtmlBody', () => {
  it('renders only sanitised markup once the sanitizer has loaded', async () => {
    render(<HtmlBody source={HOSTILE} />);
    const body = await screen.findByTestId('article-html-body');
    expect(body).toHaveTextContent('Before');
    expect(body).toHaveTextContent('After');
    expect(body.querySelector('script, iframe, [onerror], [class], [data-x]')).toBeNull();
    expect(body.querySelector('a')).not.toHaveAttribute('href');
    expect(body.innerHTML).not.toMatch(/javascript:|position|evil\.example/);
    expect(body.querySelector('div')).toHaveAttribute('style', 'color: red');
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });

  it('sets containment inline, independent of globals.css (L3)', async () => {
    render(<HtmlBody source="<p>x</p>" />);
    const body = await screen.findByTestId('article-html-body');
    expect(body).toHaveClass('m-html');
    expect(body.style.contain).toBe('content');
    expect(body.style.overflow).toBe('auto');
  });

  it('shows plain text, never markup, before the sanitizer is ready', () => {
    render(<HtmlBody source={HOSTILE} />);
    const fallback = screen.getByTestId('article-html-fallback');
    expect(fallback.querySelector('script, img, a, div')).toBeNull();
    expect(fallback).toHaveTextContent('Before');
  });
});

describe('ArticleBodyView html branch', () => {
  it('routes html articles to HtmlBody', async () => {
    render(<ArticleBodyView article={makeHtmlArticle()} />);
    const body = await screen.findByTestId('article-html-body');
    expect(body.querySelector('h2')).toHaveAttribute('id', 'ws-h-top');
    expect(body).toHaveTextContent('Patch panel first.');
  });
});
