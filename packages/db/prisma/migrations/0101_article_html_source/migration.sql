-- Article editor mode `html`: raw HTML stored in a new nullable column,
-- sanitised by the API on every write against the shared allowlist
-- (packages/shared/src/article-html.ts). Additive: existing rows keep
-- html_source NULL and are untouched.

ALTER TABLE "articles" ADD COLUMN "html_source" TEXT;
ALTER TABLE "article_versions" ADD COLUMN "html_source" TEXT;

-- 0019's body CHECK predates `html` and would reject every html row
-- (content and markdown_source are both NULL there). Re-create it with
-- the third arm. The first two arms are unchanged, so every existing
-- row still satisfies it.
ALTER TABLE "articles" DROP CONSTRAINT "articles_editor_mode_content_check";
ALTER TABLE "articles" ADD CONSTRAINT "articles_editor_mode_content_check" CHECK (
  (editor_mode = 'tiptap' AND "content" IS NOT NULL)
  OR
  (editor_mode = 'markdown' AND "markdown_source" IS NOT NULL)
  OR
  (editor_mode = 'html' AND "html_source" IS NOT NULL)
);

-- html_source is set if and only if the row is in html mode, and an html
-- row carries no other body. Scoped to the new column so no pre-existing
-- row can violate it (html_source is NULL everywhere at this point).
ALTER TABLE "articles" ADD CONSTRAINT "articles_html_source_mode_check" CHECK (
  ("html_source" IS NULL) = (editor_mode <> 'html')
  AND (editor_mode <> 'html' OR ("content" IS NULL AND "markdown_source" IS NULL))
);
ALTER TABLE "article_versions" ADD CONSTRAINT "article_versions_html_source_mode_check" CHECK (
  ("html_source" IS NULL) = (editor_mode <> 'html')
  AND (editor_mode <> 'html' OR ("content" IS NULL AND "markdown_source" IS NULL))
);
