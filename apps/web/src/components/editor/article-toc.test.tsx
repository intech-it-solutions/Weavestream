import { tocHeadingId } from './article-toc';

describe('tocHeadingId (L6)', () => {
  it('prefixes every generated id with ws-h-', () => {
    expect(tocHeadingId('Getting started', new Set())).toBe('ws-h-getting-started');
    expect(tocHeadingId('location', new Set())).toBe('ws-h-location');
    expect(tocHeadingId('!!!', new Set())).toBe('ws-h-section');
  });

  it('de-duplicates within one article', () => {
    expect(tocHeadingId('Setup', new Set(['ws-h-setup']))).toBe('ws-h-setup-2');
    expect(tocHeadingId('Setup', new Set(['ws-h-setup', 'ws-h-setup-2']))).toBe('ws-h-setup-3');
  });
});
