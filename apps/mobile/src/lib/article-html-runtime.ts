import DOMPurify from 'dompurify';
import {
  createArticleHtmlSanitizer,
  type ArticleHtmlPurifier,
} from '@weavestream/shared/browser';

/**
 * The lazy boundary for article `html` mode on mobile.
 *
 * `dompurify` belongs to the network-only Mermaid closure (see
 * `vite.config.ts`), so it must never be imported statically from the
 * entry graph. `HtmlBody` imports THIS module dynamically, the same way
 * `MermaidBlock` imports `mermaid-runtime`.
 *
 * A DEDICATED DOMPurify instance: the shared helper installs hooks, and
 * the default instance is the one the Mermaid SVG sanitizer uses.
 */
const sanitize = createArticleHtmlSanitizer(
  // DOMPurify's typings model its overloads; the shared helper takes a
  // structural subset (same cast as `mermaid-runtime.ts`).
  DOMPurify(window) as unknown as ArticleHtmlPurifier,
  { appOrigin: window.location.origin },
);

export function sanitizeArticleHtml(html: string): string {
  return sanitize(html);
}
