import { excerptFromPlaintext } from './markdown.js';

/**
 * The ONE allowlist for article `html` mode, and the policy functions
 * built on it.
 *
 * Stored article HTML is shown to every staff member and, for
 * client-visible articles, to customers on the portal — across a tenant
 * boundary. It is therefore cleaned twice (defence in depth):
 *
 *   1. On every server WRITE, by `sanitize-html`
 *      ({@link sanitizeArticleHtmlWith}, called from the API's
 *      `ArticlesService.projectArticleBody`). Stored HTML is always clean.
 *   2. On every client RENDER, by DOMPurify
 *      (`createArticleHtmlSanitizer` in `@weavestream/shared/browser`).
 *
 * Both sanitizers read the plain data below and both delegate every
 * attribute decision to {@link applyArticleHtmlAttributePolicy}, so the
 * two layers cannot drift. `browser/article-html-purify.spec.ts` runs
 * both over the same fixture corpus and asserts equivalent output.
 *
 * Neither sanitizer is imported here: this package keeps no runtime
 * dependency, so the server adapter takes the `sanitize-html` function
 * as a parameter (the same injection pattern as `sanitizeDiagramSvg`).
 *
 * Heading ids (`h1`–`h6` only) are KEPT for in-article anchors and the
 * table of contents, but always namespaced with
 * {@link ARTICLE_HTML_HEADING_ID_PREFIX} so they cannot collide with or
 * clobber the app's own DOM ids; in-article `href="#x"` links are
 * rewritten to the same prefix so they still resolve.
 *
 * Deliberate omissions (all removed on save, not escaped):
 *   - `id` on any other tag, `name`, `class`: DOM clobbering and UI
 *     redress against the app's own ids and classes. Inline styles from
 *     the allowlist stay.
 *   - `data-*`, `aria-*`, `tabindex`, `contenteditable`, event handlers.
 *   - `srcset`, `cite`, `poster`: extra URL-bearing attributes.
 *   - `display: none`: hidden text still reaches search and the AI
 *     context, so hiding it from the human reader is a prompt-injection
 *     aid, not formatting.
 */

/** Prefix for every id kept in article HTML (headings only). */
export const ARTICLE_HTML_HEADING_ID_PREFIX = 'ws-h-';

/** Same cap as Markdown (design note: "Same size cap as markdownSource"). */
/**
 * Cap on a stored `htmlSource`, in UTF-16 code units (operator decision
 * L2: larger than the Markdown cap because pasted base64 images live
 * inline). CPU cost is bounded separately by element count and depth —
 * see {@link checkArticleHtmlLimits}.
 */
export const MAX_HTML_SOURCE = 8 * 1024 * 1024;
/** Maximum element nesting depth accepted on write. */
export const MAX_HTML_DEPTH = 200;
/** Maximum element count accepted on write. */
export const MAX_HTML_ELEMENTS = 20_000;

type TagAttributeMap = Readonly<Record<string, readonly string[]>>;

export interface ArticleHtmlIframeSource {
  readonly host: string;
  /** Path must start with this and carry at least one more character. */
  readonly pathPrefix: string;
}

export interface ArticleHtmlAllowlist {
  readonly tags: readonly string[];
  /** Allowed on every allowed tag. */
  readonly globalAttributes: readonly string[];
  /** Per-tag attributes, on top of `globalAttributes`. */
  readonly attributes: TagAttributeMap;
  /** Attributes the policy always sets; any input value is replaced. */
  readonly forcedAttributes: Readonly<Record<string, Readonly<Record<string, string>>>>;
  /** Boolean attributes: kept with an empty value. */
  readonly booleanAttributes: readonly string[];
  /** Non-boolean attributes allowed to keep an empty value. */
  readonly emptyAllowedAttributes: readonly string[];
  readonly urlSchemes: readonly string[];
  /** `data:` URLs are allowed only on `<img src>`, only for these types, only base64. */
  readonly imageDataMimeTypes: readonly string[];
  readonly cssProperties: readonly string[];
  readonly cssDisplayValues: readonly string[];
  readonly iframeSources: readonly ArticleHtmlIframeSource[];
  /** Removed tags whose CONTENT is removed too (not unwrapped). */
  readonly dropWithContent: readonly string[];
}

const BORDER_SIDES = ['top', 'right', 'bottom', 'left'] as const;
const BORDER_CORNERS = ['top-left', 'top-right', 'bottom-right', 'bottom-left'] as const;
const BOX_PROPS = (base: string) => [base, ...BORDER_SIDES.map((s) => `${base}-${s}`)];
const HEADING_TAGS = ['h1', 'h2', 'h3', 'h4', 'h5', 'h6'] as const;

export const ARTICLE_HTML_ALLOWLIST: ArticleHtmlAllowlist = {
  tags: [
    // Text blocks
    'p', 'br', 'hr', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'blockquote', 'pre',
    // Inline formatting
    'a', 'abbr', 'b', 'cite', 'code', 'del', 'em', 'i', 'ins', 'kbd', 'mark',
    'q', 's', 'samp', 'small', 'span', 'strong', 'sub', 'sup', 'time', 'u',
    'var', 'wbr',
    // Lists
    'ul', 'ol', 'li', 'dl', 'dt', 'dd',
    // Tables
    'table', 'caption', 'colgroup', 'col', 'thead', 'tbody', 'tfoot', 'tr', 'th', 'td',
    // Media
    'img', 'figure', 'figcaption', 'iframe',
    // Layout
    'div', 'section', 'article', 'aside', 'header', 'footer', 'details', 'summary',
  ],
  globalAttributes: ['title', 'lang', 'dir', 'style'],
  attributes: {
    a: ['href', 'target', 'rel'],
    img: ['src', 'alt', 'width', 'height', 'loading'],
    td: ['colspan', 'rowspan'],
    th: ['colspan', 'rowspan', 'scope'],
    col: ['span', 'width'],
    colgroup: ['span'],
    ol: ['start', 'reversed', 'type'],
    ul: ['type'],
    ...Object.fromEntries(HEADING_TAGS.map((h) => [h, ['id']])),
    li: ['value'],
    details: ['open'],
    time: ['datetime'],
    iframe: ['src', 'width', 'height', 'sandbox', 'referrerpolicy', 'allowfullscreen', 'loading'],
  },
  forcedAttributes: {
    a: { rel: 'noopener noreferrer nofollow' },
    iframe: {
      sandbox: 'allow-scripts allow-same-origin allow-presentation',
      // Operator decision D2: YouTube refuses to play an embed that sends
      // no Referer. This sends only the origin, never the path.
      referrerpolicy: 'strict-origin-when-cross-origin',
      allowfullscreen: '',
      loading: 'lazy',
    },
  },
  booleanAttributes: ['reversed', 'open', 'allowfullscreen'],
  emptyAllowedAttributes: ['alt'],
  urlSchemes: ['http', 'https', 'mailto', 'tel'],
  imageDataMimeTypes: ['image/png', 'image/jpeg', 'image/gif', 'image/webp'],
  cssProperties: [
    'color', 'background-color',
    // Shorthand accepted for a plain colour value only (see isSafeCssValue).
    'background',
    'font-weight', 'font-style', 'font-size', 'font-family',
    'text-align', 'text-decoration', 'line-height', 'vertical-align', 'white-space',
    'letter-spacing', 'text-transform', 'word-break', 'overflow-wrap',
    'width', 'max-width', 'height',
    ...BOX_PROPS('border'),
    'border-color', 'border-style', 'border-width', 'border-collapse', 'border-spacing',
    'border-radius',
    ...BORDER_SIDES.flatMap((s) => [`border-${s}-color`, `border-${s}-style`, `border-${s}-width`]),
    ...BORDER_CORNERS.map((c) => `border-${c}-radius`),
    'table-layout',
    ...BOX_PROPS('padding'),
    ...BOX_PROPS('margin'),
    'list-style-type',
    'display',
  ],
  cssDisplayValues: [
    'block', 'inline', 'inline-block', 'list-item', 'flow-root',
    'table', 'table-caption', 'table-cell', 'table-column', 'table-column-group',
    'table-footer-group', 'table-header-group', 'table-row', 'table-row-group',
  ],
  iframeSources: [
    { host: 'www.youtube.com', pathPrefix: '/embed/' },
    { host: 'www.youtube-nocookie.com', pathPrefix: '/embed/' },
    { host: 'player.vimeo.com', pathPrefix: '/video/' },
  ],
  dropWithContent: [
    'script', 'style', 'noscript', 'template', 'title', 'textarea', 'select',
    'option', 'optgroup', 'button', 'svg', 'math', 'object', 'embed', 'applet',
    'noembed', 'noframes', 'xmp', 'plaintext', 'head', 'frameset', 'frame',
    'video', 'audio', 'canvas', 'datalist',
    // DOMPurify's own FORBID_CONTENTS defaults that are not allowed tags
    // here, so the server drops their content exactly as the client does.
    'annotation-xml', 'desc', 'foreignobject', 'mi', 'mn', 'mo', 'ms', 'mtext',
  ],
};

const TAGS = new Set(ARTICLE_HTML_ALLOWLIST.tags);
const GLOBAL_ATTRS = new Set(ARTICLE_HTML_ALLOWLIST.globalAttributes);
const BOOLEAN_ATTRS = new Set(ARTICLE_HTML_ALLOWLIST.booleanAttributes);
const EMPTY_OK_ATTRS = new Set(ARTICLE_HTML_ALLOWLIST.emptyAllowedAttributes);
const URL_SCHEMES = new Set(ARTICLE_HTML_ALLOWLIST.urlSchemes);
const CSS_PROPS = new Set(ARTICLE_HTML_ALLOWLIST.cssProperties);
const DISPLAY_VALUES = new Set(ARTICLE_HTML_ALLOWLIST.cssDisplayValues);
const DATA_IMAGE_RE = new RegExp(
  `^data:(?:${ARTICLE_HTML_ALLOWLIST.imageDataMimeTypes
    .map((m) => m.replace(/[/+.]/g, (c) => `\\${c}`))
    .join('|')});base64,[A-Za-z0-9+/]+={0,2}$`,
  'i',
);

/** Every attribute name either sanitizer may ever let through. */
export function articleHtmlAttributeNames(): string[] {
  const names = new Set<string>(ARTICLE_HTML_ALLOWLIST.globalAttributes);
  for (const list of Object.values(ARTICLE_HTML_ALLOWLIST.attributes)) {
    for (const n of list) names.add(n);
  }
  return Array.from(names);
}

export function isArticleHtmlTagAllowed(tag: string): boolean {
  return TAGS.has(tag.toLowerCase());
}

function attributeAllowed(tag: string, name: string): boolean {
  return GLOBAL_ATTRS.has(name) || (ARTICLE_HTML_ALLOWLIST.attributes[tag]?.includes(name) ?? false);
}

/**
 * Bidirectional override / isolate controls (U+202A–U+202E,
 * U+2066–U+2069). Stripped from every text node and attribute value by
 * both sanitizers: they let an author make displayed text read
 * differently from the stored text (spoofed links, hidden reordering).
 */
export const ARTICLE_HTML_BIDI_RE = /[‪-‮⁦-⁩]/g;

export function stripBidiControls(text: string): string {
  return text.replace(ARTICLE_HTML_BIDI_RE, '');
}

/** One pasted `data:` image may carry at most this much base64. */
export const MAX_DATA_IMAGE_CHARS = 2 * 1024 * 1024;

/**
 * Normalise a URL attribute value the way a browser reads it, then
 * accept it only for an allowed scheme (or a relative URL). Returns the
 * value to store, or `null` to drop the attribute.
 *
 * Images (operator decision D1) are stricter than links: only images
 * stored in Weavestream (a relative / same-origin PATH) or a pasted
 * base64 raster `data:` image. Any absolute http(s) or
 * protocol-relative image URL is dropped — the sanitizer enforces this
 * on its own, independently of the CSP `img-src`.
 *
 * Browsers strip ASCII tab/LF/CR from anywhere in a URL and trim
 * surrounding whitespace, so `java\tscript:` IS `javascript:`. Entity
 * decoding has already happened by the time either sanitizer calls this
 * (htmlparser2 and the DOM both hand over decoded attribute values).
 */
export function safeArticleUrl(raw: string, kind: 'link' | 'image'): string | null {
  const value = raw.replace(/[\t\n\r]/g, '').trim();
  if (!value) return null;
  // Any other C0 control or DEL: no legitimate URL carries one, and
  // browsers differ on how they treat them before the scheme.
  if (/[\u0000-\u001f\u007f]/.test(value)) return null;
  // `\` is treated as `/` by the URL parser in special schemes; it is
  // never needed in a link we write ourselves, so refuse it outright.
  if (value.includes('\\')) return null;
  const scheme = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(value);
  if (kind === 'image') {
    if (scheme) {
      if (scheme[1]!.toLowerCase() !== 'data') return null;
      return value.length <= MAX_DATA_IMAGE_CHARS && DATA_IMAGE_RE.test(value) ? value : null;
    }
    // Protocol-relative (`//host/x`) is an external image in disguise.
    return value.startsWith('//') ? null : value;
  }
  if (!scheme) {
    // Relative URL (path, query, fragment, or protocol-relative).
    return value;
  }
  return URL_SCHEMES.has(scheme[1]!.toLowerCase()) ? value : null;
}

/**
 * An iframe `src` survives only as an https URL on an allowlisted video
 * host and path, with no credentials or port. Returns the normalised
 * URL or `null` (the caller then removes the whole iframe).
 */
export function safeArticleIframeSrc(raw: string): string | null {
  const value = raw.replace(/[\t\n\r]/g, '').trim();
  if (!/^https:\/\//i.test(value)) return null;
  if (/[\s\u0000-\u001f\u007f\\]/.test(value)) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.port) return null;
  const ok = ARTICLE_HTML_ALLOWLIST.iframeSources.some(
    (s) =>
      url.hostname === s.host &&
      url.pathname.startsWith(s.pathPrefix) &&
      url.pathname.length > s.pathPrefix.length,
  );
  return ok ? url.href : null;
}

/** Hard ceiling on one `style` attribute before any parsing. */
const MAX_STYLE_ATTR = 4000;
const MAX_CSS_VALUE = 200;

const CSS_COLOUR_RE = /^(?:#[0-9a-f]{3,8}|(?:rgba?|hsla?)\([0-9.,%\s]+\)|[a-z]{3,20})$/;

/** Properties whose numbers are lengths and get the size rules below. */
const LENGTH_PROPS = new Set(
  ARTICLE_HTML_ALLOWLIST.cssProperties.filter(
    (p) =>
      /^(?:width|max-width|height|font-size|line-height|letter-spacing|border-spacing)$/.test(p) ||
      /^(?:margin|padding)/.test(p) ||
      /radius|width$/.test(p) ||
      /^border(?:-(?:top|right|bottom|left))?$/.test(p),
  ),
);
const COLOUR_PROPS = new Set(['color', 'background-color', 'background']);

/** Per-unit maximum for any length (M1: "absurd sizes"). */
const UNIT_MAX: Readonly<Record<string, number>> = {
  px: 5000, pt: 3750, em: 100, rem: 100, ex: 200, ch: 200, '%': 100, vw: 100, vh: 100,
};
/** font-size: at or below these is treated as hidden text (2px at 16px base). */
const FONT_SIZE_MIN: Readonly<Record<string, number>> = {
  px: 2, pt: 1.5, em: 0.125, rem: 0.125, ex: 0.25, ch: 0.25, '%': 12.5, vw: 0.2, vh: 0.2,
};

/**
 * Lengths in a value, with colour literals (hex, rgb()/hsl()) removed
 * first so their digits are not mistaken for sizes. `null` when the
 * value contains a number this policy refuses outright (exponent
 * notation, or a unit it does not know).
 */
function lengthsIn(value: string): Array<{ n: number; unit: string }> | null {
  const stripped = value.replace(/#[0-9a-f]+\b/gi, ' ').replace(/\b(?:rgba?|hsla?)\([^)]*\)/gi, ' ');
  if (/\d[eE][+-]?\d/.test(stripped)) return null;
  const out: Array<{ n: number; unit: string }> = [];
  const re = /(-?)(\d*\.?\d+)([a-z%]*)/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(stripped)) !== null) {
    const unit = m[3]!.toLowerCase();
    if (unit && !(unit in UNIT_MAX)) return null;
    out.push({ n: Number(`${m[1]}${m[2]}`), unit });
  }
  return out;
}

/** Zero alpha / `transparent`: text or fill nobody can see (M1). */
function isInvisibleColour(lower: string): boolean {
  if (/\btransparent\b/.test(lower)) return true;
  const hex = /#([0-9a-f]{4}|[0-9a-f]{8})\b/.exec(lower);
  if (hex) {
    const alpha = hex[1]!.length === 4 ? hex[1]!.slice(3) : hex[1]!.slice(6);
    if (/^0+$/.test(alpha)) return true;
  }
  const fn = /\b(?:rgba?|hsla?)\(([^)]*)\)/.exec(lower);
  if (fn) {
    const parts = fn[1]!.split(/[\s,/]+/).filter(Boolean);
    if (parts.length === 4 && /^0*(?:\.0*)?%?$/.test(parts[3]!)) return true;
  }
  return false;
}

function isSafeCssValue(prop: string, value: string): boolean {
  if (!value || value.length > MAX_CSS_VALUE) return false;
  // Character allowlist. Deliberately absent: `\` (CSS escapes, which can
  // spell `url(` without the letters), `/` (comments and `/*`), `:` and
  // `;` (declaration smuggling), `@`, `!`, `<`, `>`, `&`, `*`, `{`, `}`.
  if (!/^[a-zA-Z0-9#%.,\s'"()+-]*$/.test(value)) return false;
  const lower = value.toLowerCase();
  // Only colour functions may open a parenthesis. This alone rules out
  // url(), expression(), image-set(), var(), env(), attr() and friends.
  if (lower.replace(/\b(?:rgba?|hsla?)\(/g, '').includes('(')) return false;
  if (/expression|javascript|vbscript|behavior|binding/.test(lower)) return false;
  // Unbalanced quotes would swallow the declarations that follow.
  if ((value.match(/'/g)?.length ?? 0) % 2 !== 0) return false;
  if ((value.match(/"/g)?.length ?? 0) % 2 !== 0) return false;
  if (prop === 'display') return DISPLAY_VALUES.has(lower.trim());
  // `background` can carry images, gradients and positions; only a
  // single colour value is accepted (hex, rgb/hsl function, or keyword).
  if (prop === 'background' && !CSS_COLOUR_RE.test(lower.trim())) return false;
  if (COLOUR_PROPS.has(prop) && isInvisibleColour(lower)) return false;
  if (LENGTH_PROPS.has(prop)) {
    const lengths = lengthsIn(lower);
    if (lengths === null) return false;
    for (const { n, unit } of lengths) {
      // Absurd sizes: overlays, page-wide boxes, text pushed off-screen.
      if (unit && Math.abs(n) > UNIT_MAX[unit]!) return false;
      if (!unit && n !== 0 && prop !== 'line-height') return false;
      if (!unit && prop === 'line-height' && n > 10) return false;
      // Negative values pull content over its neighbours (or off-screen);
      // only a slight negative letter-spacing is ordinary typography.
      if (n < 0 && !(prop === 'letter-spacing' && (unit === 'px' ? n >= -2 : n >= -0.1))) {
        return false;
      }
      if (prop === 'font-size' && (n === 0 || (unit && n <= FONT_SIZE_MIN[unit]!))) return false;
      if ((prop === 'width' || prop === 'height' || prop === 'max-width') && n === 0) return false;
    }
  }
  return true;
}

/** Canonical form of a colour value, for the same-colour check below. */
function colourKey(value: string): string {
  const v = value.toLowerCase().replace(/\s+/g, '');
  const named: Record<string, string> = { white: '#ffffff', black: '#000000' };
  if (named[v]) return named[v]!;
  const short = /^#([0-9a-f])([0-9a-f])([0-9a-f])$/.exec(v);
  if (short) return `#${short[1]}${short[1]}${short[2]}${short[2]}${short[3]}${short[3]}`;
  const rgb = /^rgba?\((\d{1,3}),(\d{1,3}),(\d{1,3})(?:,1(?:\.0*)?)?\)$/.exec(v);
  if (rgb) {
    return `#${[rgb[1], rgb[2], rgb[3]].map((c) => Number(c).toString(16).padStart(2, '0')).join('')}`;
  }
  return v;
}

/**
 * Keep only allowlisted declarations with safe values. Returns the
 * re-serialised value (`prop: value; prop: value`) and how many
 * declarations were dropped. Both sanitizers store exactly this string.
 *
 * Also drops `color` when it equals the element's own background
 * (white-on-white text). Limitation: contrast against an INHERITED or
 * theme background cannot be judged from one element's style.
 */
export function filterArticleStyle(raw: string): { value: string; dropped: number } {
  if (raw.length > MAX_STYLE_ATTR) return { value: '', dropped: 1 };
  const kept: Array<[string, string]> = [];
  let dropped = 0;
  for (const decl of raw.split(';')) {
    const text = decl.trim();
    if (!text) continue;
    const colon = text.indexOf(':');
    if (colon <= 0) {
      dropped++;
      continue;
    }
    const prop = text.slice(0, colon).trim().toLowerCase();
    const value = text.slice(colon + 1).trim().replace(/\s+/g, ' ');
    if (!CSS_PROPS.has(prop) || !isSafeCssValue(prop, value)) {
      dropped++;
      continue;
    }
    kept.push([prop, value]);
  }
  const bg = kept.filter(([p]) => p === 'background-color' || p === 'background').pop();
  const fg = kept.filter(([p]) => p === 'color').pop();
  let out = kept;
  if (bg && fg && colourKey(bg[1]) === colourKey(fg[1])) {
    const before = out.length;
    out = out.filter(([p]) => p !== 'color');
    dropped += before - out.length;
  }
  return { value: out.map(([p, v]) => `${p}: ${v}`).join('; '), dropped };
}

const INT_RE = /^-?\d{1,9}$/;
const SIZE_RE = /^\d{1,5}(?:%|px)?$/;
const SPAN_RE = /^\d{1,3}$/;
const LANG_RE = /^[a-zA-Z]{1,8}(?:-[a-zA-Z0-9]{1,8})*$/;
const DATETIME_RE = /^[0-9A-Za-z:.+\- ]{1,64}$/;

const ID_BODY_RE = /^[A-Za-z0-9_-]{1,100}$/;

/**
 * Namespace a heading id: `intro` → `ws-h-intro`. Already-prefixed ids
 * pass through unchanged, so the policy stays idempotent. `null` when
 * the id is not a plain token.
 */
export function articleHtmlHeadingId(raw: string): string | null {
  const value = raw.trim();
  const body = value.startsWith(ARTICLE_HTML_HEADING_ID_PREFIX)
    ? value.slice(ARTICLE_HTML_HEADING_ID_PREFIX.length)
    : value;
  return ID_BODY_RE.test(body) ? `${ARTICLE_HTML_HEADING_ID_PREFIX}${body}` : null;
}

/** In-article fragment links follow their (prefixed) heading ids. */
function articleHtmlHref(raw: string): string | null {
  const url = safeArticleUrl(raw, 'link');
  if (url === null || !url.startsWith('#')) return url;
  if (url === '#') return url;
  const id = articleHtmlHeadingId(url.slice(1));
  return id === null ? null : `#${id}`;
}

/** `null` = drop the attribute; a string = the value to store. */
function attributeValue(tag: string, name: string, raw: string): string | null {
  if (BOOLEAN_ATTRS.has(name)) return '';
  if (raw === '' && !EMPTY_OK_ATTRS.has(name)) return null;
  switch (name) {
    case 'href':
      return articleHtmlHref(raw);
    case 'id':
      return articleHtmlHeadingId(raw);
    case 'src':
      return tag === 'iframe' ? safeArticleIframeSrc(raw) : safeArticleUrl(raw, 'image');
    case 'target':
      return raw === '_blank' ? '_blank' : null;
    case 'width':
    case 'height':
      return SIZE_RE.test(raw.trim()) ? raw.trim() : null;
    case 'colspan':
    case 'rowspan':
    case 'span': {
      const v = raw.trim();
      return SPAN_RE.test(v) && Number(v) >= 1 ? v : null;
    }
    case 'scope':
      return ['row', 'col', 'rowgroup', 'colgroup'].includes(raw) ? raw : null;
    case 'start':
    case 'value':
      return INT_RE.test(raw.trim()) ? raw.trim() : null;
    case 'type':
      if (tag === 'ul') return ['disc', 'circle', 'square'].includes(raw) ? raw : null;
      return /^[1aAiI]$/.test(raw) ? raw : null;
    case 'loading':
      return raw === 'lazy' || raw === 'eager' ? raw : null;
    case 'dir':
      return raw === 'ltr' || raw === 'rtl' || raw === 'auto' ? raw : null;
    case 'lang':
      return LANG_RE.test(raw) ? raw : null;
    case 'datetime':
      return DATETIME_RE.test(raw) ? raw : null;
    case 'title':
    case 'alt':
      return raw;
    default:
      return null;
  }
}

export interface ArticleHtmlAttributeDecision {
  /** The complete attribute set to write, forced attributes included. */
  attrs: Record<string, string>;
  /** Attributes (or style declarations) removed from the input. */
  removed: number;
  /** True when the element itself must go (an iframe with no allowed src). */
  dropElement: boolean;
}

/**
 * The single attribute decision both sanitizers apply to every allowed
 * element. Pure and idempotent: feeding its output back in returns the
 * same attributes with `removed: 0`.
 */
export function applyArticleHtmlAttributePolicy(
  rawTag: string,
  input: Readonly<Record<string, string>>,
): ArticleHtmlAttributeDecision {
  const tag = rawTag.toLowerCase();
  const forced = ARTICLE_HTML_ALLOWLIST.forcedAttributes[tag] ?? {};
  const attrs: Record<string, string> = {};
  let removed = 0;
  // iframes and images exist only for their src: without an allowed one
  // the whole element goes (and counts as one removed element).
  const needsSrc = tag === 'iframe' || tag === 'img';
  let hasSrc = false;
  for (const [rawName, rawAttrValue] of Object.entries(input)) {
    const name = rawName.toLowerCase();
    const rawValue = stripBidiControls(rawAttrValue);
    if (name in forced) continue; // replaced below; never counted as a removal
    if (!attributeAllowed(tag, name)) {
      removed++;
      continue;
    }
    if (name === 'style') {
      const style = filterArticleStyle(rawValue);
      removed += style.dropped;
      if (style.value) attrs['style'] = style.value;
      continue;
    }
    const value = attributeValue(tag, name, rawValue);
    if (value === null) {
      if (!(needsSrc && name === 'src')) removed++;
      continue;
    }
    if (needsSrc && name === 'src') hasSrc = true;
    attrs[name] = value;
  }
  Object.assign(attrs, forced);
  return { attrs, removed, dropElement: needsSrc && !hasSrc };
}

// ---------------------------------------------------------------------
// Server adapter (sanitize-html, injected)
// ---------------------------------------------------------------------

/** The `sanitize-html` frame shape `exclusiveFilter` receives (subset). */
export interface ServerSanitizerFrame {
  tag: string;
  attribs: Record<string, string>;
}

/** The `sanitize-html` transform result shape (subset). */
export interface ServerSanitizerTag {
  tagName: string;
  attribs: Record<string, string>;
  text?: string;
}

/** The subset of `sanitize-html` options this module sets. */
export interface ServerSanitizerOptions {
  allowedTags: string[];
  allowedAttributes: Record<string, string[]>;
  allowedSchemes: string[];
  allowedSchemesByTag: Record<string, string[]>;
  allowProtocolRelative: boolean;
  allowedIframeHostnames: string[];
  allowIframeRelativeUrls: boolean;
  disallowedTagsMode: 'discard';
  nonTextTags: string[];
  allowedEmptyAttributes: string[];
  parseStyleAttributes: boolean;
  enforceHtmlBoundary: boolean;
  transformTags: Record<string, (tagName: string, attribs: Record<string, string>) => ServerSanitizerTag>;
  exclusiveFilter: (frame: ServerSanitizerFrame) => boolean;
  textFilter: (text: string, tagName: string) => string;
}

/** `sanitize-html`'s default export, structurally. */
export type ServerSanitizeFn = (dirty: string, options: ServerSanitizerOptions) => string;

export interface ArticleHtmlSanitizeResult {
  html: string;
  /** Elements removed (scripts, forms, disallowed iframes, unknown tags…). */
  removedElements: number;
  /** Attributes and style declarations removed from kept elements. */
  removedAttributes: number;
}

/**
 * Server-side sanitisation for every article HTML WRITE. Counts what it
 * removed (counts only — the removed content is never echoed back).
 */
export function sanitizeArticleHtmlWith(
  sanitize: ServerSanitizeFn,
  dirty: string,
): ArticleHtmlSanitizeResult {
  let removedElements = 0;
  let removedAttributes = 0;
  const allowedAttributes: Record<string, string[]> = {};
  for (const tag of ARTICLE_HTML_ALLOWLIST.tags) {
    allowedAttributes[tag] = [
      ...ARTICLE_HTML_ALLOWLIST.globalAttributes,
      ...(ARTICLE_HTML_ALLOWLIST.attributes[tag] ?? []),
    ];
  }
  const html = sanitize(dirty, {
    allowedTags: [...ARTICLE_HTML_ALLOWLIST.tags],
    allowedAttributes,
    allowedSchemes: [...ARTICLE_HTML_ALLOWLIST.urlSchemes],
    allowedSchemesByTag: { img: [...ARTICLE_HTML_ALLOWLIST.urlSchemes, 'data'] },
    allowProtocolRelative: true,
    allowedIframeHostnames: ARTICLE_HTML_ALLOWLIST.iframeSources.map((s) => s.host),
    allowIframeRelativeUrls: false,
    disallowedTagsMode: 'discard',
    nonTextTags: [...ARTICLE_HTML_ALLOWLIST.dropWithContent],
    allowedEmptyAttributes: [...ARTICLE_HTML_ALLOWLIST.emptyAllowedAttributes],
    // Styles are filtered by `filterArticleStyle` in the transform below,
    // identically to the browser; sanitize-html's own postcss pass would
    // re-serialise them differently and make the two layers disagree.
    parseStyleAttributes: false,
    enforceHtmlBoundary: false,
    transformTags: {
      // An allowed iframe never carries content: browsers treat it as
      // raw text, which is a classic mutation-XSS carrier.
      iframe: (tagName, attribs) => ({ tagName, attribs, text: '' }),
      '*': (tagName, attribs) => {
        if (!isArticleHtmlTagAllowed(tagName)) {
          removedElements++;
          return { tagName, attribs };
        }
        const decision = applyArticleHtmlAttributePolicy(tagName, attribs);
        removedAttributes += decision.removed;
        if (decision.dropElement) removedElements++;
        return { tagName, attribs: decision.attrs };
      },
    },
    exclusiveFilter: (frame) => (frame.tag === 'iframe' || frame.tag === 'img') && !frame.attribs['src'],
    textFilter: (text) => stripBidiControls(text),
  });
  return { html, removedElements, removedAttributes };
}

// ---------------------------------------------------------------------
// Write-time limits (DoS, L2)
// ---------------------------------------------------------------------

/** Raw-text elements whose content the structure scan must not count. */
const RAW_TEXT_TAGS = ['script', 'style', 'textarea', 'title', 'xmp', 'noscript', 'plaintext', 'iframe'];
const VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr',
]);

export interface ArticleHtmlStructure {
  elements: number;
  maxDepth: number;
}

/**
 * Element count and (approximate) nesting depth in ONE linear pass, so
 * the server can refuse a hostile document before sanitize-html spends
 * CPU on it. Close tags pop to the nearest matching open tag, so
 * unclosed inline tags do not inflate the depth of what follows.
 */
export function scanArticleHtmlStructure(src: string): ArticleHtmlStructure {
  const stack: string[] = [];
  let elements = 0;
  let maxDepth = 0;
  const n = src.length;
  const tagRe = /<(\/?)([a-zA-Z][a-zA-Z0-9-]*)/g;
  let i = 0;
  while (i < n) {
    const lt = src.indexOf('<', i);
    if (lt === -1) break;
    if (src.startsWith('<!--', lt)) {
      const end = src.indexOf('-->', lt + 4);
      i = end === -1 ? n : end + 3;
      continue;
    }
    tagRe.lastIndex = lt;
    const m = tagRe.exec(src);
    if (!m || m.index !== lt) {
      i = lt + 1;
      continue;
    }
    const gt = src.indexOf('>', tagRe.lastIndex);
    if (gt === -1) break;
    const name = m[2]!.toLowerCase();
    i = gt + 1;
    if (m[1] === '/') {
      const at = stack.lastIndexOf(name);
      if (at !== -1) stack.length = at;
      continue;
    }
    elements++;
    if (VOID_TAGS.has(name) || src[gt - 1] === '/') continue;
    if (RAW_TEXT_TAGS.includes(name)) {
      const close = new RegExp(`</${name}`, 'gi');
      close.lastIndex = i;
      const c = close.exec(src);
      i = c ? c.index : n;
      continue;
    }
    stack.push(name);
    if (stack.length > maxDepth) maxDepth = stack.length;
  }
  return { elements, maxDepth };
}

/**
 * Largest base64 payload of any `data:` image, found by a linear scan.
 * (The policy also drops oversized ones; this lets the server REFUSE
 * with a clear message instead of silently removing a pasted image.)
 */
function largestDataImage(src: string): number {
  const re = /data:image\/[a-zA-Z0-9.+-]{1,20};base64,/g;
  let max = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src)) !== null) {
    let j = re.lastIndex;
    while (j < src.length && /[A-Za-z0-9+/=]/.test(src[j]!)) j++;
    max = Math.max(max, j - m.index);
    re.lastIndex = j;
  }
  return max;
}

export type ArticleHtmlLimitError = { code: 'too_large' | 'too_deep' | 'too_many_elements' | 'image_too_large'; message: string };

/**
 * Cheap write-time limits, checked BEFORE sanitising. `null` = within
 * limits. Also bounds the sanitizer's worst-case output: escaping can
 * grow an attribute character up to 6x (`"` → `&quot;`) and every
 * element can gain forced attributes, so a document whose worst case
 * exceeds twice the storage cap is refused up front rather than
 * expanded and then rejected.
 */
export function checkArticleHtmlLimits(src: string): ArticleHtmlLimitError | null {
  if (src.length > MAX_HTML_SOURCE) {
    return { code: 'too_large', message: 'The article HTML is larger than 8 MB.' };
  }
  const { elements, maxDepth } = scanArticleHtmlStructure(src);
  if (elements > MAX_HTML_ELEMENTS) {
    return {
      code: 'too_many_elements',
      message: `The article HTML has more than ${MAX_HTML_ELEMENTS.toLocaleString('en-GB')} elements. Split it into smaller articles.`,
    };
  }
  if (maxDepth > MAX_HTML_DEPTH) {
    return {
      code: 'too_deep',
      message: `The article HTML is nested more than ${MAX_HTML_DEPTH} levels deep.`,
    };
  }
  if (largestDataImage(src) > MAX_DATA_IMAGE_CHARS) {
    return { code: 'image_too_large', message: 'A pasted image is larger than 2 MB. Upload it instead.' };
  }
  let specials = 0;
  for (let k = 0; k < src.length; k++) {
    const c = src.charCodeAt(k);
    if (c === 34 || c === 38 || c === 60 || c === 62) specials++;
  }
  const worstCase = src.length + specials * 5 + elements * FORCED_ATTR_BUDGET;
  if (worstCase > MAX_HTML_SOURCE * 2) {
    return { code: 'too_large', message: 'The article HTML would be too large after cleaning.' };
  }
  return null;
}

/** Upper bound on the bytes the policy can ADD to one element. */
const FORCED_ATTR_BUDGET = Math.max(
  ...Object.values(ARTICLE_HTML_ALLOWLIST.forcedAttributes).map((attrs) =>
    Object.entries(attrs).reduce((t, [k, v]) => t + k.length + v.length + 4, 0),
  ),
) + 16;

// ---------------------------------------------------------------------
// Plaintext (search index, excerpts, AI context fallbacks)
// ---------------------------------------------------------------------

const BLOCK_TAGS = new Set([
  'p', 'div', 'section', 'article', 'aside', 'header', 'footer', 'blockquote',
  'pre', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'ul', 'ol', 'li', 'dl', 'dt', 'dd',
  'table', 'caption', 'thead', 'tbody', 'tfoot', 'tr', 'figure', 'figcaption',
  'details', 'summary', 'hr', 'br',
]);
const CELL_TAGS = new Set(['td', 'th']);
const SKIP_CONTENT_TAGS = new Set(ARTICLE_HTML_ALLOWLIST.dropWithContent.concat(['iframe']));

const NAMED_ENTITIES: Record<string, string> = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ',
  copy: '©', reg: '®', trade: '™', hellip: '…', mdash: '—', ndash: '–',
  lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', bull: '•', middot: '·',
  eacute: 'é', egrave: 'è', agrave: 'à', ccedil: 'ç', uuml: 'ü', ouml: 'ö', auml: 'ä',
};

function decodeEntities(text: string): string {
  return text.replace(/&(#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z]{2,8});/g, (whole, body: string) => {
    if (body[0] === '#') {
      const code = body[1] === 'x' || body[1] === 'X' ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      if (!Number.isFinite(code) || code <= 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) {
        return whole;
      }
      return String.fromCodePoint(code);
    }
    return NAMED_ENTITIES[body] ?? whole;
  });
}

/** A `data:` URI in visible text (pasted base64): noise for search and AI. */
const DATA_URI_TEXT_RE = /\bdata:[a-z0-9.+-]+\/[a-z0-9.+-]+[^\s<]*/gi;

/**
 * Visible text of article HTML for search indexing, excerpts, the AI
 * context and the PDF export. A linear scan, not a parser: callers pass
 * HTML that the server sanitizer already produced (always-quoted
 * attributes, `>` escaped inside values), and an imperfect result on odd
 * input only affects text, never rendering.
 *
 * Only TEXT NODES contribute. Attribute text (`alt`, `title`) is never
 * extracted: it is invisible to a reader, so including it would hand
 * search and the model words a human never sees (M1). `data:` URIs and
 * bidi controls are dropped from the text as well.
 *
 * Every tag-name match runs case-insensitively on the ORIGINAL string;
 * a lower-cased copy would shift indices wherever case mapping changes
 * length (`İ` lower-cases to two code units).
 */
export function htmlToPlaintext(src: string): string {
  if (!src || typeof src !== 'string') return '';
  const n = src.length;
  const out: string[] = [];
  let preDepth = 0;
  let i = 0;
  const tagRe = /<(\/?)([a-zA-Z][a-zA-Z0-9-]*)/g;
  const pushText = (raw: string) => {
    if (!raw) return;
    const decoded = stripBidiControls(decodeEntities(raw)).replace(DATA_URI_TEXT_RE, ' ');
    out.push(preDepth > 0 ? decoded : decoded.replace(/\s+/g, ' '));
  };
  while (i < n) {
    const lt = src.indexOf('<', i);
    if (lt === -1) {
      pushText(src.slice(i));
      break;
    }
    pushText(src.slice(i, lt));
    if (src.startsWith('<!--', lt)) {
      const end = src.indexOf('-->', lt + 4);
      i = end === -1 ? n : end + 3;
      continue;
    }
    tagRe.lastIndex = lt;
    const m = tagRe.exec(src);
    if (!m || m.index !== lt) {
      pushText('<');
      i = lt + 1;
      continue;
    }
    const gt = src.indexOf('>', tagRe.lastIndex);
    if (gt === -1) break;
    const closing = m[1] === '/';
    const name = m[2]!.toLowerCase();
    const selfClosing = src[gt - 1] === '/';
    i = gt + 1;
    if (closing) {
      if (name === 'pre' && preDepth > 0) preDepth--;
      if (BLOCK_TAGS.has(name)) out.push('\n');
      else if (CELL_TAGS.has(name)) out.push(' ');
      continue;
    }
    if (SKIP_CONTENT_TAGS.has(name) && !selfClosing) {
      // Case-insensitive search for the close tag on the original string.
      const close = new RegExp(`</${name}\\b[^>]*>`, 'gi');
      close.lastIndex = i;
      const c = close.exec(src);
      i = c ? close.lastIndex : n;
      continue;
    }
    if (name === 'pre') preDepth++;
    if (BLOCK_TAGS.has(name)) out.push('\n');
    else if (CELL_TAGS.has(name)) out.push(' ');
  }
  return out
    .join('')
    .split('\n')
    .map((line) => line.replace(/[ \t]+/g, ' ').trim())
    .join('\n')
    // One newline per block boundary, as `tiptapToPlaintext` does: a
    // closing `</p>` and the next `<p>` must not leave a blank line.
    .replace(/\n{2,}/g, '\n')
    .trim();
}

/** Same semantics as `markdownExcerpt`, for article HTML. */
export function htmlExcerpt(src: string, maxChars = 280): string {
  return excerptFromPlaintext(htmlToPlaintext(src), maxChars);
}
