import type { Logger } from '@nestjs/common';
import type { PrismaClient } from '@prisma/client';

const DAY_MS = 24 * 60 * 60 * 1000;
/** Dead links, and submissions nobody reviewed, are kept this long. */
export const STALE_LINK_RETENTION_DAYS = 30;

/** Every ciphertext column on a submission; null once it is decided. */
export const SUBMISSION_WIPED = {
  passwordCiphertext: null,
  usernameCiphertext: null,
  urlCiphertext: null,
  notesCiphertext: null,
  totpSecretCiphertext: null,
} as const;

/** What a decided submission must not keep: the values and the submitter's IP. */
export const SUBMISSION_DECIDED_CLEARED = { ...SUBMISSION_WIPED, submitterIp: null } as const;

type PruneClient = Pick<PrismaClient, 'passwordShareLink' | 'passwordLinkSubmission'>;

/**
 * Housekeeping with no scheduler to hang it on. Run from link creation, the
 * settings toggle and the staff submissions list:
 *
 * 1. drops links that expired more than 30 days ago;
 * 2. drops PENDING submissions nobody reviewed in 30 days (values go too);
 * 3. SWEEP: nulls the values and the submitter IP on any submission that is
 *    no longer PENDING. Accept, reject and supersede already do this in the
 *    same transaction as the decision; the sweep is the backstop so a row can
 *    never keep ciphertext past its decision.
 *
 * `companyId` limits it to one company; omit it for the whole instance.
 * Best effort: a failure is logged without content and never reaches the
 * caller.
 */
export async function pruneStalePasswordLinks(
  prisma: PruneClient,
  logger: Pick<Logger, 'warn'>,
  companyId?: string,
): Promise<void> {
  try {
    const cutoff = new Date(Date.now() - STALE_LINK_RETENTION_DAYS * DAY_MS);
    const scope = companyId ? { companyId } : {};
    await prisma.passwordShareLink.deleteMany({ where: { ...scope, expiresAt: { lt: cutoff } } });
    await prisma.passwordLinkSubmission.deleteMany({
      where: { ...scope, status: 'PENDING', submittedAt: { lt: cutoff } },
    });
    await prisma.passwordLinkSubmission.updateMany({
      where: {
        ...scope,
        status: { not: 'PENDING' },
        OR: [
          { passwordCiphertext: { not: null } },
          { usernameCiphertext: { not: null } },
          { urlCiphertext: { not: null } },
          { notesCiphertext: { not: null } },
          { totpSecretCiphertext: { not: null } },
          { submitterIp: { not: null } },
        ],
      },
      data: { ...SUBMISSION_DECIDED_CLEARED },
    });
  } catch (err) {
    logger.warn(`Could not prune stale password links: ${(err as Error).name}`);
  }
}
