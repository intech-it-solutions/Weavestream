/** @jest-environment jsdom */
import '@testing-library/jest-dom';
import { render, screen } from '@testing-library/react';
import { UserMembershipsList } from './user-memberships';
import type { UserDetail } from '../../../../../lib/server-api/admin';

jest.mock('../../../../../lib/api', () => ({ apiFetch: jest.fn() }));
jest.mock('next/navigation', () => ({ useRouter: () => ({ refresh: jest.fn() }) }));
jest.mock('../../../../../lib/term-context', () => ({
  useTerm: () => ({ one: 'Company', other: 'Companies', possessive: "Company's" }),
}));
jest.mock('../../../../../components/memberships/password-access-field', () => ({
  PasswordAccessField: () => null,
  PasswordAccessTag: () => null,
}));
jest.mock('../../../../../components/ui', () => ({
  Btn: ({ children }: { children: React.ReactNode }) => <button>{children}</button>,
  CompanyPicker: () => null,
  DataTable: ({ rows, empty }: { rows: Array<{ company: { name: string } }>; empty: string }) => (
    <div>{rows.length === 0 ? empty : rows.map((r) => r.company.name).join()}</div>
  ),
  Dialog: () => null,
  Field: () => null,
  Icon: new Proxy({}, { get: () => null }),
  Input: () => null,
  MobileCardRow: () => null,
  Select: () => null,
  Tag: () => null,
  useToast: () => ({ push: jest.fn() }),
}));

const SHOWN = { id: 'm-1', role: 'FULL', revokedAt: null, company: { id: 'c-1', name: 'Acme', slug: 'acme' } };

function show(memberships: unknown[], hiddenMembershipCount?: number) {
  const user = { id: 'u-1', name: 'Una', role: 'CONTRACTOR', globalAccess: null, memberships, hiddenMembershipCount };
  const me = { role: 'OPERATOR', memberships: [], platformCapabilities: ['USER_MANAGE'] };
  render(<UserMembershipsList user={user as unknown as UserDetail} me={me as never} canManageUser />);
}

describe('memberships of companies the viewer cannot open', () => {
  it('are counted under the ones that are shown', () => {
    show([SHOWN], 2);
    expect(screen.getByText('Acme')).toBeInTheDocument();
    expect(screen.getByText("and 2 more companies you can't open")).toBeInTheDocument();
  });

  it('are not reported as no memberships when all are hidden', () => {
    show([], 1);
    expect(screen.getByText('This user has memberships in 1 company, none of which you can open.')).toBeInTheDocument();
    expect(screen.queryByText(/no company memberships/)).not.toBeInTheDocument();
  });

  it.each([[0], [undefined]])('say nothing when there are none (%s)', (count) => {
    show([], count);
    expect(screen.getByText(/has no company memberships/)).toBeInTheDocument();
    expect(screen.queryByText(/you can't open/)).not.toBeInTheDocument();
  });
});
