'use client';

import { useEffect } from 'react';
import { ARTICLE_HTML_HEADING_ID_PREFIX } from '@weavestream/shared';

/**
 * Backwards compatibility for article heading deep links.
 *
 * Heading ids are namespaced `ws-h-…`: authored ids in html articles (by
 * the sanitizers) and ids the table of contents generates for every
 * editor mode (`tocHeadingId`). An older link such as `…/article#setup`,
 * or an in-article `href="#setup"`, would otherwise land nowhere. When
 * `#x` matches no element but `ws-h-x` does, this scrolls to `ws-h-x`
 * and rewrites the URL hash to the canonical id.
 *
 * The hash is only ever used as a `getElementById` argument; it is never
 * parsed as HTML or a selector.
 */

/** The `ws-h-` heading a hash should fall back to, or null when native behaviour is right. */
export function headingAnchorFallbackTarget(doc: Document, rawHash: string): HTMLElement | null {
  const raw = rawHash.startsWith('#') ? rawHash.slice(1) : rawHash;
  if (!raw) return null;
  let id: string;
  try {
    id = decodeURIComponent(raw);
  } catch {
    // A malformed percent-escape: leave it to the browser's own handling.
    return null;
  }
  if (!id || id.startsWith(ARTICLE_HTML_HEADING_ID_PREFIX)) return null;
  if (doc.getElementById(id)) return null;
  return doc.getElementById(`${ARTICLE_HTML_HEADING_ID_PREFIX}${id}`);
}

/** Frames to wait for headings to appear (the TOC assigns ids after mount). */
const MAX_FRAMES = 30;

function jumpTo(el: HTMLElement): void {
  el.scrollIntoView({ block: 'start' });
  history.replaceState(null, '', `#${el.id}`);
}

export function HeadingAnchorFallback({ articleId }: { articleId: string }) {
  useEffect(() => {
    let raf = 0;
    let frames = 0;

    const tryHash = () => {
      const hash = window.location.hash;
      if (!hash) return;
      const el = headingAnchorFallbackTarget(document, hash);
      if (el) {
        jumpTo(el);
        return;
      }
      // Tiptap mounts asynchronously and ArticleToc assigns ids on a later
      // frame, so keep looking for a little while on first load.
      if (frames++ < MAX_FRAMES && !document.getElementById(decodeSafe(hash))) {
        raf = requestAnimationFrame(tryHash);
      }
    };

    const onHashChange = () => {
      cancelAnimationFrame(raf);
      frames = 0;
      tryHash();
    };

    const onClick = (event: MouseEvent) => {
      if (event.defaultPrevented || event.button !== 0) return;
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const target = event.target;
      if (!(target instanceof Element)) return;
      const link = target.closest('a[href^="#"]');
      if (!link || !link.closest('.sd-richtext-view')) return;
      const el = headingAnchorFallbackTarget(document, link.getAttribute('href') ?? '');
      if (!el) return;
      event.preventDefault();
      jumpTo(el);
    };

    tryHash();
    window.addEventListener('hashchange', onHashChange);
    document.addEventListener('click', onClick);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('hashchange', onHashChange);
      document.removeEventListener('click', onClick);
    };
  }, [articleId]);

  return null;
}

function decodeSafe(hash: string): string {
  try {
    return decodeURIComponent(hash.slice(1));
  } catch {
    return hash.slice(1);
  }
}
