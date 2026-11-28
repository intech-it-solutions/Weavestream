import type { CSSProperties } from 'react';
import { useEffect, useMemo, useState } from 'react';
import { htmlToPlaintext } from '@weavestream/shared';

/**
 * Reader for `editorMode: 'html'` articles. Read-only, like every
 * article on mobile.
 *
 * The stored HTML was sanitised by the server on write; it is sanitised
 * again here by DOMPurify with the SAME shared allowlist the desktop
 * uses (`createArticleHtmlSanitizer`), and only that output reaches the
 * DOM. It renders with containment set INLINE (`HTML_BODY_CONTAINMENT`),
 * so author markup cannot draw over the screen even if `globals.css`
 * (`.m-html`, which repeats it) were not loaded.
 *
 * Until the sanitizer chunk has loaded — and if it cannot load (it is
 * network-only, see `article-html-runtime.ts`) — the article's visible
 * text is shown as plain React text instead, so the reader always has
 * the content and nothing unsanitised is ever inserted.
 */
export const HTML_BODY_CONTAINMENT = {
  contain: 'content',
  overflow: 'auto',
} as const satisfies CSSProperties;

export function HtmlBody({ source }: { source: string }) {
  const [state, setState] = useState<
    { source: string; status: 'ready'; html: string } | { source: string; status: 'failed' } | null
  >(null);

  useEffect(() => {
    let live = true;
    import('../../lib/article-html-runtime').then(
      (mod) => {
        if (live) setState({ source, status: 'ready', html: mod.sanitizeArticleHtml(source) });
      },
      () => {
        if (live) setState({ source, status: 'failed' });
      },
    );
    return () => {
      live = false;
    };
  }, [source]);

  const fallbackText = useMemo(() => htmlToPlaintext(source), [source]);
  const current = state?.source === source ? state : null;

  if (current?.status === 'ready') {
    return (
      <div
        className="m-prose m-html"
        data-testid="article-html-body"
        style={HTML_BODY_CONTAINMENT}
        // Never the raw `source`: DOMPurify + the shared article allowlist.
        // current.html = sanitizeArticleHtml(source) from article-html-runtime.
        dangerouslySetInnerHTML={{ __html: current.html }}
      />
    );
  }

  return (
    <div className="m-prose m-html" data-testid="article-html-fallback">
      {fallbackText.split('\n').map((line, i) => (
        <p key={i}>{line}</p>
      ))}
      {current?.status === 'failed' && (
        <p className="text-[13px] text-muted">Formatting needs a connection to display.</p>
      )}
    </div>
  );
}
