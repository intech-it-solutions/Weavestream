import sanitizeHtml from 'sanitize-html';
import {
  sanitizeArticleHtmlWith,
  type ArticleHtmlSanitizeResult,
  type ServerSanitizeFn,
} from '@weavestream/shared';

export type { ArticleHtmlSanitizeResult };

/**
 * The server half of article `html` mode: `sanitize-html` configured
 * from the shared allowlist (`@weavestream/shared` `article-html.ts`).
 * Called from `ArticlesService.projectArticleBodyWithReport`, the one
 * chokepoint every html write passes (create, update, autosave, version
 * restore, AI chat apply). Stored HTML is therefore always this
 * function's output, never the client's input.
 */
const sanitize: ServerSanitizeFn = sanitizeHtml;

export function sanitizeArticleHtml(dirty: string): ArticleHtmlSanitizeResult {
  return sanitizeArticleHtmlWith(sanitize, dirty);
}
