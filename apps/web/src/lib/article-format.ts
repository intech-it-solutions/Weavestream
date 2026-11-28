import { generateHTML, generateJSON } from '@tiptap/html';
import type { TiptapDoc } from '@weavestream/shared';
import { Marked, marked } from 'marked';
import TurndownService from 'turndown';
import { gfm } from 'turndown-plugin-gfm';
import { getArticleBodyExtensions } from '../components/editor/article-tiptap-extensions';
import { normaliseTiptapDoc } from '@weavestream/shared';
import { sanitizeArticleHtmlForRender } from './article-html';

const articleBodyExtensions = getArticleBodyExtensions();

/**
 * Used only when the user explicitly switches an article from Tiptap to
 * Markdown. Best-effort; some nodes may not round-trip cleanly.
 */
export function tiptapDocToMarkdown(doc: unknown): string {
  const json = normaliseTiptapDoc(doc);
  const html = generateHTML(json, articleBodyExtensions);
  const turndown = new TurndownService({
    headingStyle: 'atx',
    codeBlockStyle: 'fenced',
  });
  turndown.use(gfm);
  return turndown.turndown(normaliseHtmlForTurndown(html));
}

/**
 * Used only when the user explicitly switches from Markdown to Tiptap.
 */
export function markdownToTiptapDoc(src: string): TiptapDoc {
  const html = marked(src, { async: false });
  const json = generateJSON(html, articleBodyExtensions) as TiptapDoc;
  return json;
}

// ---------------------------------------------------------------------
// Article `html` mode conversions (explicit editor mode switches only)
// ---------------------------------------------------------------------

function escapeHtmlText(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/**
 * Markdown → HTML with NO raw-HTML passthrough: any HTML block or inline
 * tag inside the Markdown is emitted as escaped text, which is what the
 * Markdown read view (react-markdown) shows for it too. A dedicated
 * `Marked` instance, so the global `marked` used by `markdownToTiptapDoc`
 * keeps its behaviour.
 */
const markdownNoRawHtml = new Marked({
  gfm: true,
  renderer: {
    html({ text }) {
      return escapeHtmlText(text);
    },
  },
});

/** Rich text → HTML for a Tiptap → html switch. */
export function tiptapDocToHtml(doc: unknown): string {
  return generateHTML(normaliseTiptapDoc(doc), articleBodyExtensions);
}

/** Markdown → HTML for a Markdown → html switch (raw HTML escaped). */
export function markdownToHtml(src: string): string {
  return markdownNoRawHtml.parse(src, { async: false });
}

/**
 * HTML → rich text for an html → Tiptap switch. Sanitised first, then
 * fitted to the editor schema by `generateJSON` (anything the schema
 * cannot represent, e.g. inline styles, is lost — the UI warns first).
 */
export function htmlToTiptapDoc(html: string): TiptapDoc {
  return generateJSON(sanitizeArticleHtmlForRender(html), articleBodyExtensions) as TiptapDoc;
}

/**
 * HTML → Markdown for an html → Markdown switch: the same turndown
 * pipeline as the Tiptap → Markdown switch, over sanitised HTML.
 * Constructs turndown cannot express (styles, colspans) are kept by
 * turndown as raw HTML, which the Markdown renderer shows as escaped
 * text rather than markup — the UI warns that formatting may be lost.
 */
export function htmlToMarkdown(html: string): string {
  const turndown = new TurndownService({ headingStyle: 'atx', codeBlockStyle: 'fenced' });
  turndown.use(gfm);
  return turndown.turndown(sanitizeArticleHtmlForRender(html));
}

/**
 * Adapt Tiptap's HTML output to shapes the GFM turndown plugin can
 * actually convert. Two transforms, both scoped to `<table>` subtrees:
 *
 *   1. Promote the first row's `<td>` cells to `<th>` when no row in
 *      the table already has a `<th>`. GFM Markdown requires a header
 *      row; without one the plugin falls back to `keep` and the table
 *      survives untouched as raw HTML in the output.
 *   2. Unwrap `<p>` elements that are direct children of cells (Tiptap
 *      wraps every cell body in `<p>`, which produces multi-line cells
 *      that break GFM table grammar). Multiple paragraphs in a single
 *      cell are joined with `<br>` so their separation survives.
 *
 * Runs only in the browser. The conversion call sites are all client
 * side ("use client" components); on the server we fall back to the
 * raw HTML rather than pulling in a DOM polyfill.
 */
function normaliseHtmlForTurndown(html: string): string {
  if (typeof DOMParser === 'undefined') return html;
  const doc = new DOMParser().parseFromString(
    `<!doctype html><body><div id="root">${html}</div>`,
    'text/html',
  );
  const root = doc.getElementById('root');
  if (!root) return html;

  root.querySelectorAll('table').forEach((table) => {
    const rows = Array.from(table.querySelectorAll('tr'));
    if (rows.length === 0) return;

    const hasHeader = rows.some((tr) => tr.querySelector('th'));
    const firstRow = rows[0];
    if (!hasHeader && firstRow) {
      Array.from(firstRow.children).forEach((cell) => {
        if (cell.nodeName !== 'TD') return;
        const th = doc.createElement('th');
        for (const attr of Array.from(cell.attributes)) {
          th.setAttribute(attr.name, attr.value);
        }
        while (cell.firstChild) th.appendChild(cell.firstChild);
        cell.replaceWith(th);
      });
    }

    table.querySelectorAll('th, td').forEach((cell) => {
      const ps = Array.from(cell.children).filter(
        (c) => c.nodeName === 'P',
      ) as HTMLElement[];
      ps.forEach((p, i) => {
        while (p.firstChild) cell.insertBefore(p.firstChild, p);
        if (i < ps.length - 1) {
          cell.insertBefore(doc.createElement('br'), p);
        }
        p.remove();
      });
    });
  });

  return root.innerHTML;
}
