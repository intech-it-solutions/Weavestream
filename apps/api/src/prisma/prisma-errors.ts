/**
 * Structural check for Prisma's P2002 unique-constraint violation.
 * Duck-typed on `code` rather than `instanceof
 * PrismaClientKnownRequestError` so callers (and their specs) don't
 * depend on the generated client's error classes.
 */
export function isUniqueConstraintError(error: unknown): boolean {
  return Boolean(
    error && typeof error === 'object' && 'code' in error && error.code === 'P2002',
  );
}

/**
 * A transaction that was rolled back because the database was busy: out of
 * time or no connection (P2028), a write conflict or deadlock (P2034), or a
 * raw statement ended by a deadlock or a lock timeout (P2010 with SQLSTATE).
 */
export function isBusyDatabaseError(error: unknown): boolean {
  const { code, meta } = (error ?? {}) as { code?: unknown; meta?: { code?: unknown } };
  return (
    code === 'P2028' ||
    code === 'P2034' ||
    (code === 'P2010' && (meta?.code === '40P01' || meta?.code === '55P03'))
  );
}
