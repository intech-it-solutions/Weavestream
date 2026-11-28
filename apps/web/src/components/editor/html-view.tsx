'use client';

import type { CSSProperties } from 'react';
import { useMemo, useSyncExternalStore } from 'react';
import { sanitizeArticleHtmlForRender } from '../../lib/article-html';

/**
 * Read-only article HTML — admin + portal article views, the history
 * preview, and the HTML editor's live preview, when `editorMode` is
 * `html`.
 *
 * The stored HTML was already cleaned by the server on write; it is
 * cleaned AGAIN here, with DOMPurify and the same shared allowlist,
 * before it touches the DOM. Never render `htmlSource` any other way.
 *
 * Containment is set INLINE (`HTML_VIEW_CONTAINMENT`: `contain:
 * content`, `overflow: auto`), so nothing an author writes can paint
 * outside the article box even on a route that never loads
 * `editor.css`. The class `.sd-html-view` in `editor.css` repeats it and
 * adds typography, but the security property does not depend on it.
 *
 * Renders nothing until mounted: the sanitizer needs a DOM, and it fails
 * closed (empty) without one, so the server pass emits an empty shell
 * rather than anything unsanitised.
 */
/** Applied last, so a caller's `bodyStyle` can never turn it off. */
export const HTML_VIEW_CONTAINMENT = {
  contain: 'content',
  overflow: 'auto',
} as const satisfies CSSProperties;

export function HtmlView({
  source,
  className,
  bodyClassName,
  bodyStyle,
}: {
  source: string;
  className?: string;
  /** Extra classes on the `.sd-editor` body element. */
  bodyClassName?: string;
  /** Inline style on that body element. */
  bodyStyle?: CSSProperties;
}) {
  // false during the server render and hydration, true on the client.
  const mounted = useSyncExternalStore(noopSubscribe, () => true, () => false);
  const safeHtml = useMemo(
    () => (mounted ? sanitizeArticleHtmlForRender(source) : ''),
    [mounted, source],
  );

  return (
    <div className={className}>
      <div
        className={[
          'sd-editor sd-editor-article sd-richtext-view sd-html-view',
          bodyClassName,
        ]
          .filter(Boolean)
          .join(' ')}
        style={{ ...bodyStyle, ...HTML_VIEW_CONTAINMENT }}
        data-testid="article-html-view"
        // Never the raw `source`: DOMPurify + the shared article allowlist.
        // safeHtml = sanitizeArticleHtmlForRender(source), memoised above.
        dangerouslySetInnerHTML={{ __html: safeHtml }}
      />
    </div>
  );
}

function noopSubscribe(): () => void {
  return () => undefined;
}
