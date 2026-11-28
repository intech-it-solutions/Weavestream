import type { ArticleEditorMode } from '@weavestream/shared';
import { HtmlView } from './html-view';
import { MarkdownView } from './markdown-view';
import { RichTextView } from './rich-text-view';

/**
 * Render the body of an article read-only as Tiptap, Markdown or HTML
 * depending on `editorMode`. HTML always goes through `HtmlView`, which
 * re-sanitises it with the shared allowlist before rendering. Keeping the branch in
 * one place ensures admin and portal views stay in lockstep — there is
 * exactly one switch statement instead of one per page.
 */
export function ArticleBody({
  editorMode,
  content,
  markdownSource,
  htmlSource,
  className,
  isAdmin,
  portalSlugByCompanyId,
  fallbackCompanyId,
}: {
  editorMode: ArticleEditorMode;
  content: unknown;
  markdownSource: string | null;
  /** Server-sanitised HTML; re-sanitised by `HtmlView` before render. */
  htmlSource?: string | null;
  className?: string;
  isAdmin?: boolean;
  portalSlugByCompanyId?: Record<string, string>;
  fallbackCompanyId?: string;
}) {
  if (editorMode === 'html') {
    return <HtmlView source={htmlSource ?? ''} className={className} />;
  }
  if (editorMode === 'markdown') {
    return <MarkdownView source={markdownSource ?? ''} className={className} />;
  }
  return (
    <RichTextView
      value={content}
      className={className}
      isAdmin={isAdmin}
      portalSlugByCompanyId={portalSlugByCompanyId}
      fallbackCompanyId={fallbackCompanyId}
    />
  );
}
