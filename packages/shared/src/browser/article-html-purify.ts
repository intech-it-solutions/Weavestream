import {
  ARTICLE_HTML_ALLOWLIST,
  applyArticleHtmlAttributePolicy,
  articleHtmlAttributeNames,
  articleHtmlHeadingId,
  stripBidiControls,
} from '../article-html.js';

/**
 * Client-side half of article `html` mode: DOMPurify configured from the
 * shared allowlist in `../article-html.ts`. The server already cleaned
 * the stored HTML with `sanitize-html` on write; this is the second,
 * independent layer every RENDER goes through (admin view, portal view,
 * editor preview, history preview, mobile reader).
 *
 * DOMPurify is injected, typed structurally, so this package keeps no
 * runtime dependency (same pattern as `sanitizeDiagramSvg`). The caller
 * must pass a DEDICATED instance (`DOMPurify(window)`): hooks are
 * installed on it, and sharing the default instance would leak this
 * policy into the Mermaid SVG sanitizer, or the reverse.
 */

/** Structural, deliberately — see the module comment. */
export interface ArticleHtmlPurifier {
  sanitize(dirty: string, config: Record<string, unknown>): unknown;
  addHook(entry: 'afterSanitizeAttributes', hook: (node: Element) => void): void;
  addHook(
    entry: 'uponSanitizeAttribute',
    hook: (node: Element, data: { attrName: string; attrValue: string; keepAttr: boolean }) => void,
  ): void;
  addHook(entry: 'afterSanitizeElements', hook: (node: Node) => void): void;
}

export interface ArticleHtmlSanitizerOptions {
  /**
   * The page's own origin (`window.location.origin`). An iframe whose
   * src resolves to it is dropped: `allow-scripts allow-same-origin` on
   * a SAME-origin frame would let it script the app. The allowlisted
   * hosts are fixed third parties, so this never fires in practice; it
   * makes the guarantee hold even if the app were ever served from one.
   */
  appOrigin?: string;
}

const HEADING_RE = /^h[1-6]$/;

/**
 * DOMPurify's own URI gate, narrowed to our schemes. Our policy runs
 * after it and is stricter still (it also handles `data:` images and
 * iframe hosts), so this is belt and braces, not the decision.
 */
const URI_RE = /^(?:(?:https?|mailto|tel):|[^a-z]|[a-z+.-]+(?:[^a-z+.\-:]|$))/i;

function purifyConfig(): Record<string, unknown> {
  return {
    ALLOWED_TAGS: [...ARTICLE_HTML_ALLOWLIST.tags],
    ALLOWED_ATTR: articleHtmlAttributeNames(),
    ALLOW_DATA_ATTR: false,
    ALLOW_ARIA_ATTR: false,
    ALLOW_UNKNOWN_PROTOCOLS: false,
    ALLOWED_URI_REGEXP: URI_RE,
    // ADD_ (union with DOMPurify's defaults), not a replacement of them.
    ADD_FORBID_CONTENTS: [...ARTICLE_HTML_ALLOWLIST.dropWithContent],
    KEEP_CONTENT: true,
    WHOLE_DOCUMENT: false,
    RETURN_DOM: false,
    RETURN_DOM_FRAGMENT: false,
    RETURN_TRUSTED_TYPE: false,
  };
}

/** Rewrite one element's attributes to exactly the policy's decision. */
function applyPolicy(node: Element, appOrigin: string | undefined): void {
  const input: Record<string, string> = {};
  for (const attr of Array.from(node.attributes)) input[attr.name] = attr.value;
  const decision = applyArticleHtmlAttributePolicy(node.nodeName, input);
  const isFrame = node.nodeName.toLowerCase() === 'iframe';
  const frameOrigin =
    isFrame && decision.attrs['src'] ? new URL(decision.attrs['src']).origin : undefined;
  if (decision.dropElement || (appOrigin !== undefined && frameOrigin === appOrigin)) {
    node.remove();
    return;
  }
  for (const name of Object.keys(input)) node.removeAttribute(name);
  for (const [name, value] of Object.entries(decision.attrs)) node.setAttribute(name, value);
  // An allowed iframe never carries content (raw text in the HTML
  // parser, a classic mutation-XSS carrier). The server does the same.
  if (isFrame) node.textContent = '';
}

/**
 * Build the render-time sanitizer. Returns a function from untrusted
 * HTML to a string safe for `dangerouslySetInnerHTML` / `innerHTML`.
 */
export function createArticleHtmlSanitizer(
  purify: ArticleHtmlPurifier,
  options: ArticleHtmlSanitizerOptions = {},
): (dirty: string) => string {
  // Bidi override/isolate controls go from every text node (attribute
  // values are handled by the shared policy), as on the server.
  purify.addHook('afterSanitizeElements', (node) => {
    if (node.nodeType === 3 && node.nodeValue) {
      const clean = stripBidiControls(node.nodeValue);
      if (clean !== node.nodeValue) node.nodeValue = clean;
    }
  });
  // Heading ids are namespaced BEFORE DOMPurify's own DOM-clobbering
  // check (SANITIZE_DOM) sees them: unprefixed, `<h2 id="title">` would
  // be dropped there (`title` is a `document` property) while the server
  // keeps it as `ws-h-title`. Prefixed, the check passes on both sides.
  purify.addHook('uponSanitizeAttribute', (node, data) => {
    if (data.attrName !== 'id' || !HEADING_RE.test(node.nodeName.toLowerCase())) return;
    const id = articleHtmlHeadingId(data.attrValue);
    if (id === null) data.keepAttr = false;
    else data.attrValue = id;
  });
  purify.addHook('afterSanitizeAttributes', (node) => {
    if (node.nodeType === 1) applyPolicy(node, options.appOrigin);
  });
  const config = purifyConfig();
  return (dirty: string) => {
    const out = purify.sanitize(dirty ?? '', config);
    return typeof out === 'string' ? out : String(out);
  };
}
