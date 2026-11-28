import DOMPurify from 'dompurify';
import {
  createArticleHtmlSanitizer,
  type ArticleHtmlPurifier,
} from '@weavestream/shared/browser';

/**
 * The render-time sanitizer for article `html` mode in `apps/web`.
 *
 * A DEDICATED DOMPurify instance (`DOMPurify(window)`), configured from
 * the shared allowlist by `createArticleHtmlSanitizer`. Dedicated because
 * the shared helper installs hooks; the default instance is also used by
 * the Mermaid SVG sanitizer and must not inherit them.
 *
 * Fails CLOSED with no DOM (server render): it returns `''` rather than
 * the input, so a server-rendered pass can never emit unsanitised HTML.
 * `HtmlView` only renders after mount for the same reason.
 */
let sanitizer: ((dirty: string) => string) | null = null;

export function sanitizeArticleHtmlForRender(dirty: string): string {
  if (typeof window === 'undefined') return '';
  if (!sanitizer) {
    // DOMPurify's typings model its overloaded `sanitize`/`addHook`;
    // the shared helper takes a structural subset (same cast as
    // `mermaid-runtime.ts`).
    sanitizer = createArticleHtmlSanitizer(
      DOMPurify(window) as unknown as ArticleHtmlPurifier,
      { appOrigin: window.location.origin },
    );
  }
  return sanitizer(dirty);
}
