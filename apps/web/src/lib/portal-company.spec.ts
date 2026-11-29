jest.mock('next/navigation', () => ({
  notFound: () => {
    throw new Error('NOT_FOUND');
  },
}));
jest.mock('./server-api/core', () => ({ serverApiFetch: jest.fn() }));

import { findPortalCompany, resolvePortalCompany } from './portal-company';
import type { Me } from './server-api/auth';

const company = { id: 'c-1', name: 'Acme', slug: 'acme' };
const client = (memberships: unknown[]) =>
  ({ role: 'CLIENT_USER', globalAccess: 'NONE', platformCapabilities: [], memberships }) as unknown as Me;

describe('findPortalCompany for a client user', () => {
  it('finds a company the API lists', async () => {
    expect(await findPortalCompany(client([{ company }]), 'acme')).toEqual(company);
  });

  // The API leaves a company with its portal off out of the memberships, so a
  // closed portal and an unknown address look the same.
  it('finds nothing for a closed portal or an unknown address, without throwing', async () => {
    expect(await findPortalCompany(client([]), 'acme')).toBeNull();
    expect(await findPortalCompany(client([{ company }]), 'other')).toBeNull();
  });

  it('pages still end in not-found', async () => {
    await expect(resolvePortalCompany(client([]), 'acme')).rejects.toThrow('NOT_FOUND');
  });
});
