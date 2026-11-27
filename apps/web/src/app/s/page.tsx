import type { Metadata } from 'next';
import { ShareView } from './share-view';

// Never indexed, and no Referer leaks anything to what the page links to.
// `proxy.ts` sends the same Referrer-Policy plus `Cache-Control: no-store`.
export const metadata: Metadata = {
  title: 'Shared password',
  robots: { index: false, follow: false },
  referrer: 'no-referrer',
};

/**
 * Public share-link page. Not behind sign-in. The token lives in the URL
 * FRAGMENT (`/s#<token>`), which browsers never send, so this page has no
 * token segment and does no server-side lookup: the client reads the fragment
 * and posts the token in a JSON body.
 */
export default function SharePage() {
  return <ShareView />;
}
