-- Password share links and password request links.
--
-- A SHARE link lets an anonymous holder view one password a limited number of
-- times; a REQUEST link lets an anonymous holder submit the fields staff asked
-- for, which then wait for staff review (password_link_submissions). Only the SHA-256 hash of the token is stored. The instance switch is
-- off by default, so existing instances behave as before until an admin turns
-- it on. Numbered 0100 on purpose: 0096 to 0099 are taken by open PRs.
CREATE TYPE "PasswordShareLinkKind" AS ENUM ('SHARE', 'REQUEST');

ALTER TABLE "system_settings"
    ADD COLUMN "password_share_links_enabled" BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE "password_share_links" (
    "id"            UUID                    NOT NULL DEFAULT gen_random_uuid(),
    "company_id"    UUID                    NOT NULL,
    "password_id"   UUID                    NOT NULL,
    "kind"          "PasswordShareLinkKind" NOT NULL,
    "token_hash"    TEXT                    NOT NULL,
    "fields"        TEXT[]                  NOT NULL DEFAULT ARRAY[]::TEXT[],
    "message"       TEXT,
    "max_views"     INTEGER                 NOT NULL DEFAULT 1,
    "view_count"    INTEGER                 NOT NULL DEFAULT 0,
    "expires_at"    TIMESTAMP(3)            NOT NULL,
    "created_by_id" UUID                    NOT NULL,
    "created_at"    TIMESTAMP(3)            NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "revoked_at"    TIMESTAMP(3),
    "revoked_by_id" UUID,
    "consumed_at"   TIMESTAMP(3),
    -- The creator gave a reason when the password required one to view.
    "reason_given"  BOOLEAN                 NOT NULL DEFAULT false,

    CONSTRAINT "password_share_links_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "password_share_links_fields_check"
        CHECK ("fields" <@ ARRAY['username', 'password', 'url', 'totp', 'notes']::TEXT[]),
    CONSTRAINT "password_share_links_share_fields_check"
        CHECK ("kind" <> 'SHARE' OR NOT ("fields" && ARRAY['password']::TEXT[])),
    CONSTRAINT "password_share_links_request_fields_check"
        CHECK ("kind" <> 'REQUEST' OR cardinality("fields") >= 1),
    CONSTRAINT "password_share_links_views_check"
        CHECK ("max_views" BETWEEN 1 AND 10 AND "view_count" >= 0),
    CONSTRAINT "password_share_links_message_check"
        CHECK ("message" IS NULL OR char_length("message") <= 500),
    -- A request link is single use; only a share link has a view budget.
    CONSTRAINT "password_share_links_request_single_use_check"
        CHECK ("kind" <> 'REQUEST' OR "max_views" = 1),
    CONSTRAINT "password_share_links_expiry_check"
        CHECK ("expires_at" > "created_at")
);

CREATE UNIQUE INDEX "password_share_links_token_hash_key" ON "password_share_links"("token_hash");
CREATE INDEX "password_share_links_company_password_idx" ON "password_share_links"("company_id", "password_id");
CREATE INDEX "password_share_links_expires_idx" ON "password_share_links"("expires_at");

ALTER TABLE "password_share_links"
    ADD CONSTRAINT "password_share_links_company_id_fkey"
    FOREIGN KEY ("company_id") REFERENCES "companies"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "password_share_links"
    ADD CONSTRAINT "password_share_links_password_id_fkey"
    FOREIGN KEY ("password_id") REFERENCES "passwords"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "password_share_links"
    ADD CONSTRAINT "password_share_links_created_by_id_fkey"
    FOREIGN KEY ("created_by_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "password_share_links"
    ADD CONSTRAINT "password_share_links_revoked_by_id_fkey"
    FOREIGN KEY ("revoked_by_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Customer submissions through a request link. They wait here for staff review
-- and never write the password row. Ciphertexts are NULLed once a decision is
-- made (by the service, in the same step), so only a PENDING row holds secrets.
CREATE TYPE "PasswordLinkSubmissionStatus" AS ENUM ('PENDING', 'ACCEPTED', 'REJECTED', 'SUPERSEDED');

CREATE TABLE "password_link_submissions" (
    "id"                      UUID                           NOT NULL DEFAULT gen_random_uuid(),
    "company_id"              UUID                           NOT NULL,
    "password_id"             UUID                           NOT NULL,
    "link_id"                 UUID,
    "fields"                  TEXT[]                         NOT NULL DEFAULT ARRAY[]::TEXT[],
    "password_ciphertext"     TEXT,
    "username_ciphertext"     TEXT,
    "url_ciphertext"          TEXT,
    "notes_ciphertext"        TEXT,
    "totp_secret_ciphertext"  TEXT,
    "totp_algorithm"          "TotpAlgo",
    "totp_digits"             INTEGER,
    "totp_period"             INTEGER,
    "submitted_at"            TIMESTAMP(3)                   NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "submitter_ip"            TEXT,
    "status"                  "PasswordLinkSubmissionStatus" NOT NULL DEFAULT 'PENDING',
    "decided_by_id"           UUID,
    "decided_at"              TIMESTAMP(3),

    CONSTRAINT "password_link_submissions_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "password_link_submissions_fields_check"
        CHECK ("fields" <@ ARRAY['username', 'password', 'url', 'totp', 'notes']::TEXT[])
);

CREATE UNIQUE INDEX "password_link_submissions_link_id_key" ON "password_link_submissions"("link_id");
CREATE INDEX "password_link_submissions_company_password_status_idx"
    ON "password_link_submissions"("company_id", "password_id", "status");

ALTER TABLE "password_link_submissions"
    ADD CONSTRAINT "password_link_submissions_company_id_fkey"
    FOREIGN KEY ("company_id") REFERENCES "companies"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "password_link_submissions"
    ADD CONSTRAINT "password_link_submissions_password_id_fkey"
    FOREIGN KEY ("password_id") REFERENCES "passwords"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "password_link_submissions"
    ADD CONSTRAINT "password_link_submissions_link_id_fkey"
    FOREIGN KEY ("link_id") REFERENCES "password_share_links"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "password_link_submissions"
    ADD CONSTRAINT "password_link_submissions_decided_by_id_fkey"
    FOREIGN KEY ("decided_by_id") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;
