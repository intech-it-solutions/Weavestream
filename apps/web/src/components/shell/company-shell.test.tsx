/** @jest-environment jsdom */
import '@testing-library/jest-dom';
import { render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import type { LayoutSummary } from '@weavestream/shared';
import type { Me } from '../../lib/server-api/auth';
import type { SidebarSection } from './sidebar';

const pass = ({ children }: { children: ReactNode }) => <>{children}</>;
jest.mock('./sidebar', () => ({
  Sidebar: ({ sections }: { sections: SidebarSection[] }) => (
    <nav aria-label="sidebar">
      {sections.flatMap((s) =>
        s.items.map((i) => (
          <a key={i.id} href={i.href}>
            {`${s.title ?? ''}/${i.label}/${i.count ?? ''}`}
          </a>
        )),
      )}
    </nav>
  ),
}));
jest.mock('./mobile-nav', () => ({
  MobileShellChrome: ({ sidebar }: { sidebar: ReactNode }) => <div data-testid="drawer">{sidebar}</div>,
}));
jest.mock('../search/search-palette-provider', () => ({ SearchPaletteProvider: pass }));
jest.mock('../chat-panel/chat-panel', () => ({ ChatPanel: () => <div>chat</div> }));
jest.mock('../chat-panel/company-chat-context', () => ({ CompanyChatContext: () => null }));
jest.mock('../../lib/date-format', () => ({ getEffectiveTimezone: () => 'UTC' }));
jest.mock('../../lib/timezone-context', () => ({ TimezoneProvider: pass }));

import { CompanyShell, type CompanyShellMode } from './company-shell';

const layout = (id: string, archivedAt: string | null = null) =>
  ({ id, name: `Type ${id}`, slug: id, icon: 'server', color: '#000', archivedAt }) as unknown as LayoutSummary;
const LAYOUTS = [
  layout('used'),
  layout('empty'),
  layout('uncounted'),
  layout('archived', '2026-01-01T00:00:00.000Z'),
];
const COUNTS = { used: 2, empty: 0, archived: 5 };

const viewer = (role: Me['role']) =>
  ({
    id: 'u1',
    name: 'Dana',
    email: 'dana@example.com',
    role,
    globalAccess: role === 'OPERATOR' ? 'FULL' : 'NONE',
    platformCapabilities: [],
    preferences: { showItemCounts: true },
    memberships: [],
  }) as unknown as Me;

function layoutEntries(mode: CompanyShellMode, role: Me['role'], counts: Record<string, number> = COUNTS) {
  render(
    <CompanyShell
      me={viewer(role)}
      company={{ id: 'c1', name: 'Acme', slug: 'acme' }}
      layouts={LAYOUTS}
      counts={counts}
      mode={mode}
    >
      page
    </CompanyShell>,
  );
  const of = (nav: HTMLElement) =>
    [...nav.querySelectorAll('a')].map((a) => a.textContent!).filter((t) => t.startsWith('Layouts/'));
  const navs = screen.getAllByRole('navigation', { name: 'sidebar' });
  // The phone drawer is a second sidebar: it must not list more.
  expect(navs).toHaveLength(2);
  expect(of(navs[1]!)).toEqual(of(navs[0]!));
  return of(navs[0]!);
}

describe('CompanyShell layout list', () => {
  // Staff previewing the portal get the same list as a client user.
  it.each<Me['role']>(['CLIENT_USER', 'OPERATOR'])('portal, %s: only types with an asset to see', (role) => {
    expect(layoutEntries('portal', role)).toEqual(['Layouts/Type used/2']);
  });

  it('portal: no Layouts section when nothing is shown', () => {
    expect(layoutEntries('portal', 'CLIENT_USER', {})).toEqual([]);
  });

  it('admin: keeps empty types, never archived ones', () => {
    expect(layoutEntries('admin', 'OPERATOR')).toEqual([
      'Layouts/Type used/2',
      'Layouts/Type empty/0',
      'Layouts/Type uncounted/0',
    ]);
  });
});
