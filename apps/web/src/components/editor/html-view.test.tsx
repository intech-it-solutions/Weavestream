/** @jest-environment jsdom */
import '@testing-library/jest-dom';
import { render, screen } from '@testing-library/react';
import { ArticleBody } from './article-body';
import { HtmlView } from './html-view';

// The Tiptap reader pulls in editor.css; only the html branch is under test.
jest.mock('./rich-text-view', () => ({ RichTextView: () => <div data-testid="rich-text" /> }));

/**
 * The renderer half of article `html` mode. Every html render surface
 * (read view, portal, history preview, editor preview) goes through
 * `HtmlView`, so these tests pin the guarantee that it never injects
 * unsanitised HTML. The full XSS corpus runs against the same sanitizer
 * in `packages/shared/src/browser/article-html-purify.spec.ts`.
 */

const HOSTILE = [
  '<p>Before</p>',
  '<script>window.__pwned = 1</script>',
  '<img src="x" onerror="window.__pwned = 2">',
  '<a href="javascript:alert(1)">js link</a>',
  '<iframe src="https://evil.example/embed/x"></iframe>',
  '<iframe src="https://www.youtube.com/embed/abc"></iframe>',
  '<div style="position: fixed; top: 0; color: red">overlay</div>',
  '<form action="https://evil.example"><input name="password"></form>',
  '<h2 id="intro">Intro</h2>',
  '<p class="btn" data-x="1">After</p>',
].join('');

function body(container: HTMLElement): HTMLElement {
  return container.querySelector('.sd-html-view') as HTMLElement;
}

describe('HtmlView', () => {
  it('renders sanitised HTML and nothing executable', () => {
    const { container } = render(<HtmlView source={HOSTILE} />);
    const root = body(container);
    expect(root).toHaveTextContent('Before');
    expect(root).toHaveTextContent('After');
    expect(root.querySelector('script')).toBeNull();
    expect(root.querySelector('[onerror]')).toBeNull();
    expect(root.querySelector('a')).not.toHaveAttribute('href');
    expect(root.querySelector('form, input')).toBeNull();
    expect(root.querySelector('[class], [data-x]')).toBeNull();
    expect(root.innerHTML).not.toMatch(/javascript:|position|evil\.example/);
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });

  it('keeps allowlisted embeds sandboxed and heading ids namespaced', () => {
    const { container } = render(<HtmlView source={HOSTILE} />);
    const frames = body(container).querySelectorAll('iframe');
    expect(frames).toHaveLength(1);
    expect(frames[0]).toHaveAttribute('src', 'https://www.youtube.com/embed/abc');
    expect(frames[0]).toHaveAttribute('sandbox', 'allow-scripts allow-same-origin allow-presentation');
    expect(body(container).querySelector('h2')).toHaveAttribute('id', 'ws-h-intro');
    expect(body(container).querySelector('div')).toHaveAttribute('style', 'color: red');
  });

  it('draws inside the contained article box', () => {
    const { container } = render(<HtmlView source="<p>x</p>" />);
    expect(body(container)).toHaveClass('sd-editor', 'sd-richtext-view', 'sd-html-view');
  });

  it('sets containment inline, independent of any stylesheet, and a caller cannot turn it off (L3)', () => {
    const { container } = render(
      <HtmlView source="<p>x</p>" bodyStyle={{ overflow: 'visible', contain: 'none', maxWidth: 640 }} />,
    );
    const root = body(container);
    expect(root.style.contain).toBe('content');
    expect(root.style.overflow).toBe('auto');
    expect(root.style.maxWidth).toBe('640px');
  });
});

describe('ArticleBody html branch', () => {
  it('routes html articles through HtmlView', () => {
    render(
      <ArticleBody
        editorMode="html"
        content={null}
        markdownSource={null}
        htmlSource={'<p>stored</p><img src=x onerror="alert(1)">'}
      />,
    );
    const view = screen.getByTestId('article-html-view');
    expect(view).toHaveTextContent('stored');
    expect(view.querySelector('[onerror]')).toBeNull();
  });
});
