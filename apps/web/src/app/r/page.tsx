import type { Metadata } from 'next';
import { RequestForm } from './request-form';

export const metadata: Metadata = {
  title: 'Send details',
  robots: { index: false, follow: false },
  referrer: 'no-referrer',
};

/**
 * Public request-link page. The token lives in the URL fragment
 * (`/r#<token>`); see `/s`. The lookup returns no name and no stored value,
 * so this page can never show the customer anything already on the record.
 */
export default function RequestPage() {
  return <RequestForm />;
}
