import { Prisma } from '@prisma/client';
import {
  clientCompanySql,
  clientCompanyWhere,
  clientFieldOnly,
  clientOnly,
  clientRecordSql,
  isClientReader,
  isShownToClients,
} from './client-visibility.js';

const shown = {
  visibleToClients: true,
  archivedAt: null,
  company: { portalEnabled: true, archivedAt: null },
};

describe('client visibility', () => {
  it.each(['SUPER_ADMIN', 'OPERATOR', 'CONTRACTOR'])('adds nothing for %s', (role) => {
    expect(isClientReader(role)).toBe(false);
    expect(clientOnly(role)).toEqual({});
    expect(clientFieldOnly(role)).toEqual({});
  });

  it.each(['CLIENT_USER', 'PARTNER', undefined, null])('restricts %p to shown records', (role) => {
    expect(isClientReader(role)).toBe(true);
    expect(clientOnly(role)).toEqual({
      visibleToClients: true,
      archivedAt: null,
      company: { portalEnabled: true, archivedAt: null },
    });
    expect(clientFieldOnly(role)).toEqual({ visibleToClients: true, archivedAt: null });
  });

  it('a company counts only with its portal on and not archived', () => {
    expect(clientCompanyWhere()).toEqual({ portalEnabled: true, archivedAt: null });
  });

  it('every part of the row rule can refuse on its own', () => {
    expect(isShownToClients(shown)).toBe(true);
    expect(isShownToClients({ ...shown, visibleToClients: false })).toBe(false);
    expect(isShownToClients({ ...shown, archivedAt: new Date() })).toBe(false);
    expect(isShownToClients({ ...shown, company: { portalEnabled: false, archivedAt: null } })).toBe(false);
    expect(isShownToClients({ ...shown, company: { portalEnabled: true, archivedAt: new Date() } })).toBe(false);
    expect(isShownToClients({ ...shown, company: null })).toBe(false);
  });

  it('the SQL names the same columns and binds no values', () => {
    const record = clientRecordSql('a');
    expect(record.values).toEqual([]);
    expect(record.sql.replace(/\s+/g, ' ')).toBe(
      '(a.visible_to_clients = TRUE AND a.archived_at IS NULL AND ' +
        'EXISTS ( SELECT 1 FROM companies portal_co WHERE portal_co.id = a.company_id ' +
        'AND portal_co.portal_enabled = TRUE AND portal_co.archived_at IS NULL ))',
    );
    expect(clientCompanySql('u').sql).toContain('portal_co.id = u.company_id');
  });

  it('every column the SQL names exists with the type it is used as', () => {
    const field = (model: string, name: string) =>
      Prisma.dmmf.datamodel.models.find((m) => m.name === model)!.fields.find((f) => f.name === name);
    for (const model of ['Asset', 'Article', 'Password', 'MonitoredDomain']) {
      expect(field(model, 'visibleToClients')).toMatchObject({ type: 'Boolean', dbName: 'visible_to_clients' });
      expect(field(model, 'archivedAt')).toMatchObject({ type: 'DateTime', dbName: 'archived_at' });
      expect(field(model, 'companyId')).toMatchObject({ dbName: 'company_id' });
    }
    expect(field('Company', 'portalEnabled')).toMatchObject({ type: 'Boolean', dbName: 'portal_enabled' });
  });

  it('refuses an alias that is not a plain identifier', () => {
    expect(() => clientRecordSql('a; drop')).toThrow();
  });
});
