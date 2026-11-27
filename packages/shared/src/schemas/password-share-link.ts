import { z } from 'zod';
import { optionalHttpUrlSchema } from './http-url.js';
import { passwordNotesSchema, totpAlgoSchema, totpConfigSchema } from './password.js';

/**
 * Password share links and password request links.
 *
 * A SHARE link lets an anonymous holder view one password (plus chosen
 * extra fields) a limited number of times. A REQUEST link lets an anonymous
 * holder SUBMIT the fields staff asked for and nothing else: it never returns
 * any stored value, and what is submitted waits in a review queue (it never
 * writes the password). Both are possession-based: the token is the only
 * credential, and it is shown once, at creation.
 *
 * The token travels in the URL FRAGMENT (`/s#<token>`, `/r#<token>`), which a
 * browser never sends, and in the JSON body of the public API calls. It is
 * never in a URL path or query string, so no access log can record it.
 */

export const PASSWORD_SHARE_LINK_KINDS = ['SHARE', 'REQUEST'] as const;
export const passwordShareLinkKindSchema = z.enum(PASSWORD_SHARE_LINK_KINDS);
export type PasswordShareLinkKind = z.infer<typeof passwordShareLinkKindSchema>;

/** Extra fields a SHARE link may show next to the password. */
export const PASSWORD_SHARE_FIELDS = ['username', 'url', 'totp', 'notes'] as const;
export const passwordShareFieldSchema = z.enum(PASSWORD_SHARE_FIELDS);
export type PasswordShareField = z.infer<typeof passwordShareFieldSchema>;

/** Fields a REQUEST link may ask the customer to supply. */
export const PASSWORD_REQUEST_FIELDS = ['username', 'password', 'url', 'totp', 'notes'] as const;
export const passwordRequestFieldSchema = z.enum(PASSWORD_REQUEST_FIELDS);
export type PasswordRequestField = z.infer<typeof passwordRequestFieldSchema>;

export const PASSWORD_LINK_MAX_EXPIRY_HOURS = 720; // 30 days
export const PASSWORD_SHARE_DEFAULT_EXPIRY_HOURS = 24;
export const PASSWORD_REQUEST_DEFAULT_EXPIRY_HOURS = 72;
export const PASSWORD_SHARE_DEFAULT_MAX_VIEWS = 1;
export const PASSWORD_SHARE_MAX_VIEWS = 10;
export const PASSWORD_LINK_MESSAGE_MAX = 500;

// No `.default(...)` on the optional knobs: Zod 4 applies an inner default
// even when the key is omitted, and the API applies the documented defaults
// itself (see the PASSWORD_*_DEFAULT_* constants).
const expiresInHoursSchema = z.number().int().min(1).max(PASSWORD_LINK_MAX_EXPIRY_HOURS);
const messageSchema = z.string().trim().max(PASSWORD_LINK_MESSAGE_MAX);
const dedupe = <T extends string>(values: T[]): T[] => Array.from(new Set(values));

export const createPasswordShareLinkSchema = z.object({
  kind: z.literal('share'),
  fields: z.array(passwordShareFieldSchema).max(8).transform(dedupe).optional(),
  expiresInHours: expiresInHoursSchema.optional(),
  maxViews: z.number().int().min(1).max(PASSWORD_SHARE_MAX_VIEWS).optional(),
  message: messageSchema.optional(),
  /** Required (and audited) when the password has `requireReasonToView`. */
  reason: z.string().trim().min(1).max(500).optional(),
}).strict();

export const createPasswordRequestLinkSchema = z.object({
  kind: z.literal('request'),
  fields: z.array(passwordRequestFieldSchema).min(1).max(10).transform(dedupe),
  expiresInHours: expiresInHoursSchema.optional(),
  message: messageSchema.optional(),
}).strict();

/** Body of `POST /companies/:companyId/passwords/:id/share-links`. */
export const createPasswordLinkSchema = z.discriminatedUnion('kind', [
  createPasswordShareLinkSchema,
  createPasswordRequestLinkSchema,
]);
export type CreatePasswordLinkInput = z.infer<typeof createPasswordLinkSchema>;

/**
 * Derived state of a link. `disabled` means the instance switch is off or
 * the password is archived: the link is kept but answers as unavailable.
 */
export const PASSWORD_LINK_STATUSES = ['active', 'expired', 'used', 'revoked', 'disabled'] as const;
export const passwordLinkStatusSchema = z.enum(PASSWORD_LINK_STATUSES);
export type PasswordLinkStatus = z.infer<typeof passwordLinkStatusSchema>;

/** One row of the staff list. NEVER carries a token or its hash. */
export const passwordLinkSummarySchema = z.object({
  id: z.guid(),
  kind: passwordShareLinkKindSchema,
  fields: z.array(passwordRequestFieldSchema),
  message: z.string().nullable(),
  expiresAt: z.string().datetime({ offset: true }),
  /** Share links only; 1 for a request link. */
  maxViews: z.number().int(),
  viewCount: z.number().int(),
  createdBy: z.object({ id: z.guid(), name: z.string() }),
  createdAt: z.string().datetime({ offset: true }),
  revokedAt: z.string().datetime({ offset: true }).nullable(),
  consumedAt: z.string().datetime({ offset: true }).nullable(),
  status: passwordLinkStatusSchema,
});
export type PasswordLinkSummary = z.infer<typeof passwordLinkSummarySchema>;

/** `GET /companies/:companyId/passwords/:id/share-links` */
export const passwordLinkListResponseSchema = z.object({
  items: z.array(passwordLinkSummarySchema),
});
export type PasswordLinkListResponse = z.infer<typeof passwordLinkListResponseSchema>;

/**
 * `POST .../share-links` response. `url` carries the token and is returned
 * only here, once: it cannot be recovered afterwards.
 */
export const createPasswordLinkResponseSchema = z.object({
  link: passwordLinkSummarySchema,
  url: z.string(),
});
export type CreatePasswordLinkResponse = z.infer<typeof createPasswordLinkResponseSchema>;

/**
 * Body of `POST /public/password-links/lookup` and `/reveal`. The token is
 * length-capped only: a malformed token must reach the service and get the
 * same 404 as an unknown one, not a distinguishable 400.
 */
export const publicPasswordLinkTokenBodySchema = z.object({ token: z.string().max(256) }).strict();
export type PublicPasswordLinkTokenBody = z.infer<typeof publicPasswordLinkTokenBodySchema>;

/**
 * `POST /public/password-links/lookup`. Metadata only, never consumes a view.
 * A request link carries no name and no existing data.
 */
export const publicPasswordLinkMetaSchema = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('share'),
    title: z.string(),
    fields: z.array(passwordShareFieldSchema),
    message: z.string().nullable(),
    expiresAt: z.string().datetime({ offset: true }),
    viewsLeft: z.number().int().min(0),
  }),
  z.object({
    kind: z.literal('request'),
    fields: z.array(passwordRequestFieldSchema),
    message: z.string().nullable(),
    expiresAt: z.string().datetime({ offset: true }),
  }),
]);
export type PublicPasswordLinkMeta = z.infer<typeof publicPasswordLinkMetaSchema>;

/**
 * `POST /public/password-links/reveal`. The password is always
 * present; each other key is present only when the creator chose it, and is
 * `null` when the record has no value for it. `totp` is the CURRENT CODE,
 * never the secret.
 */
export const publicPasswordLinkRevealSchema = z.object({
  password: z.string(),
  username: z.string().nullable().optional(),
  url: z.string().nullable().optional(),
  notes: z.string().nullable().optional(),
  totp: z
    .object({
      code: z.string(),
      algorithm: totpAlgoSchema,
      digits: z.number().int(),
      period: z.number().int(),
      validUntil: z.string().datetime({ offset: true }),
    })
    .nullable()
    .optional(),
  viewsLeft: z.number().int().min(0),
});
export type PublicPasswordLinkReveal = z.infer<typeof publicPasswordLinkRevealSchema>;

/**
 * The fields a customer may send through a request link. Same field rules as
 * `updatePasswordSchema`. Unknown keys are rejected here; the API also
 * rejects keys that were not requested, and requires every requested key.
 * A value of `null`/empty is not accepted: the customer fills the blanks.
 */
export const submitPasswordLinkSchema = z
  .object({
    username: z.string().min(1).max(200).optional(),
    password: z.string().min(1).max(1024).optional(),
    url: optionalHttpUrlSchema.min(1).optional(),
    totp: totpConfigSchema.optional(),
    notes: passwordNotesSchema.min(1).optional(),
  })
  .strict();
export type SubmitPasswordLinkInput = z.infer<typeof submitPasswordLinkSchema>;

/** Body of `POST /public/password-links/submit`: the token plus the fields. */
export const submitPasswordLinkBodySchema = z
  .object({ token: z.string().max(256), ...submitPasswordLinkSchema.shape })
  .strict();
export type SubmitPasswordLinkBody = z.infer<typeof submitPasswordLinkBodySchema>;

/** `POST /public/password-links/submit` response. Never echoes input. */
export const submitPasswordLinkResponseSchema = z.object({ ok: z.literal(true) });
export type SubmitPasswordLinkResponse = z.infer<typeof submitPasswordLinkResponseSchema>;

// ---------------------------------------------------------------------
// Review queue for customer submissions (staff side)
// ---------------------------------------------------------------------

export const PASSWORD_SUBMISSION_STATUSES = ['PENDING', 'ACCEPTED', 'REJECTED', 'SUPERSEDED'] as const;
export const passwordSubmissionStatusSchema = z.enum(PASSWORD_SUBMISSION_STATUSES);
export type PasswordSubmissionStatus = z.infer<typeof passwordSubmissionStatusSchema>;

/** One queue row. Names which fields were sent, never a value. */
export const passwordSubmissionSummarySchema = z.object({
  id: z.guid(),
  status: passwordSubmissionStatusSchema,
  fields: z.array(passwordRequestFieldSchema),
  submittedAt: z.string().datetime({ offset: true }),
  submitterIp: z.string().nullable(),
  decidedAt: z.string().datetime({ offset: true }).nullable(),
  decidedBy: z.object({ id: z.guid(), name: z.string() }).nullable(),
  /** The password was edited after this was submitted: accepting overwrites newer data. */
  passwordChangedSinceSubmission: z.boolean(),
});
export type PasswordSubmissionSummary = z.infer<typeof passwordSubmissionSummarySchema>;

/** `GET /companies/:companyId/passwords/:id/submissions` */
export const passwordSubmissionListResponseSchema = z.object({
  items: z.array(passwordSubmissionSummarySchema),
});
export type PasswordSubmissionListResponse = z.infer<typeof passwordSubmissionListResponseSchema>;

/**
 * `POST .../submissions/:submissionId/reveal`: the submitted values, so staff
 * can check them before deciding. A key is present only if it was submitted.
 */
export const passwordSubmissionRevealSchema = z.object({
  username: z.string().optional(),
  password: z.string().optional(),
  url: z.string().optional(),
  notes: z.string().optional(),
  totp: z
    .object({
      secret: z.string(),
      algorithm: totpAlgoSchema,
      digits: z.number().int(),
      period: z.number().int(),
    })
    .optional(),
});
export type PasswordSubmissionReveal = z.infer<typeof passwordSubmissionRevealSchema>;

/** `POST .../submissions/:submissionId/accept` */
export const passwordSubmissionAcceptResponseSchema = z.object({
  ok: z.literal(true),
  /** True when the password was edited after the submission: staff overwrote newer data. */
  passwordChangedSinceSubmission: z.boolean(),
});
export type PasswordSubmissionAcceptResponse = z.infer<typeof passwordSubmissionAcceptResponseSchema>;

export const PASSWORD_SUBMISSION_ACCEPT_CHANGE_REASON =
  'Accepted customer submission via request link';
