-- Client portal default deny. Client users see a record only when its own flag
-- says so and the portal is on for its company. Everything starts hidden.
--
-- Additive: new columns, one new table, new defaults. Existing `true` values of
-- asset_fields, articles, article drafts and search_index are reset to false and cannot be
-- restored from the database. passwords and monitored_domains already start
-- hidden and are not changed.
--
-- Rollback: code from before this migration ignores the new columns and shows
-- every asset again. Deactivate every client user before going back.
--
-- Deploy: stop the worker, every sync and the old API first. It is not meant to
-- run beside them; the rules below only limit the harm if it does.
--
-- If it fails, nothing is changed (one transaction), but the migration runner
-- records the failure and every later start of the API refuses to migrate. The
-- api container then restarts over and over, so the failure cannot be cleared
-- inside it. With the operator's yes, in this order:
--   1. Stop the worker, the old API and whatever else held the lock, and stop
--      the new api container.
--   2. Run a one-off container of the new api image, on the same network and
--      with the same environment (DATABASE_URL), with this command only:
--        cd /app/packages/db && ./node_modules/.bin/prisma migrate resolve --rolled-back 0104_client_default_deny
--      With compose: docker compose run --rm --no-deps api sh -c "<the command>"
--      It only marks the record; it does not migrate.
--   3. Start the api again. It runs the migration from the beginning.
--
-- Locks: all of them are taken up front, before anything is changed, and the
-- wait for each is short, so a running request is not queued behind a migration
-- that cannot get in. The order is the one a record write takes them in: the
-- record, its search row, then its company (foreign key). It is not a proof
-- against deadlock: LOCK TABLE takes its tables one after another, and a
-- transaction that reads a company first and a record later takes them the
-- other way round. Then Postgres, or the timeout, ends one of the two. Hence
-- the first rule: stop the writers.
-- The ALTERs do not rewrite a table (constant defaults). The time held is the
-- search_index reset: one UPDATE of every asset and upload row, about a second
-- per 10,000 rows. article_versions needs no lock of its own: its rows are only
-- written by a transaction that holds its article.

BEGIN;

SET LOCAL lock_timeout = '3s';

LOCK TABLE "assets", "articles", "uploads", "asset_fields", "search_index", "companies"
  IN ACCESS EXCLUSIVE MODE;
-- What the foreign keys of the new table take.
LOCK TABLE "asset_layouts", "users" IN SHARE ROW EXCLUSIVE MODE;

ALTER TABLE "companies"
  ADD COLUMN "portal_enabled" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "client_contact_visible" BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE "assets" ADD COLUMN "visible_to_clients" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "uploads" ADD COLUMN "visible_to_clients" BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE "asset_fields" ALTER COLUMN "visible_to_clients" SET DEFAULT false;
ALTER TABLE "articles" ALTER COLUMN "visible_to_clients" SET DEFAULT false;
ALTER TABLE "search_index" ALTER COLUMN "visible_to_clients" SET DEFAULT false;

-- A rule makes NEW assets of one type in one company start shown. It grants
-- nothing by itself and removing it hides nothing.
CREATE TABLE "client_visibility_type_rules" (
  "id" UUID NOT NULL,
  "company_id" UUID NOT NULL,
  "layout_id" UUID NOT NULL,
  "created_by" UUID,
  "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "client_visibility_type_rules_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "client_visibility_type_rules_company_layout_uniq"
  ON "client_visibility_type_rules" ("company_id", "layout_id");
CREATE INDEX "client_visibility_type_rules_layout_idx"
  ON "client_visibility_type_rules" ("layout_id");

ALTER TABLE "client_visibility_type_rules"
  ADD CONSTRAINT "client_visibility_type_rules_company_id_fkey"
  FOREIGN KEY ("company_id") REFERENCES "companies"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "client_visibility_type_rules"
  ADD CONSTRAINT "client_visibility_type_rules_layout_id_fkey"
  FOREIGN KEY ("layout_id") REFERENCES "asset_layouts"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "client_visibility_type_rules"
  ADD CONSTRAINT "client_visibility_type_rules_created_by_fkey"
  FOREIGN KEY ("created_by") REFERENCES "users"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Resets. The article trigger (0009) clears each article's search row.
UPDATE "asset_fields" SET "visible_to_clients" = false WHERE "visible_to_clients";
UPDATE "articles" SET "visible_to_clients" = false WHERE "visible_to_clients";
-- A draft stores the value Publish will apply; until now that started as true.
UPDATE "article_versions" SET "visible_to_clients" = false WHERE "is_draft" AND "visible_to_clients";

-- No asset field is client visible any more, so no asset has public text.
UPDATE "search_index"
SET "visible_to_clients" = false,
    "body_public" = ''
WHERE "entity_type" = 'asset';
UPDATE "search_index"
SET "visible_to_clients" = false
WHERE "entity_type" NOT IN ('asset', 'password', 'domain')
  AND "visible_to_clients";

-- Search rows of assets copy the asset's flag. Whatever the writer says, the
-- asset row decides, so a process still running the old code (which wrote
-- `true`) cannot show one.
CREATE OR REPLACE FUNCTION search_index_asset_visibility() RETURNS trigger AS $$
BEGIN
    NEW."visible_to_clients" := coalesce(
        (SELECT a."visible_to_clients" FROM "assets" a WHERE a."id" = NEW."entity_id"),
        false
    );
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER "search_index_asset_visibility_biu"
    BEFORE INSERT OR UPDATE ON "search_index"
    FOR EACH ROW WHEN (NEW."entity_type" = 'asset')
    EXECUTE FUNCTION search_index_asset_visibility();

-- A flag changed without a reindex is still copied. The public text is rebuilt
-- by SearchIndexService in the same transaction as a change made in the app.
CREATE OR REPLACE FUNCTION assets_search_visibility() RETURNS trigger AS $$
BEGIN
    UPDATE "search_index"
    SET "visible_to_clients" = NEW."visible_to_clients"
    WHERE "entity_type" = 'asset' AND "entity_id" = NEW."id";
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER "assets_search_visibility_au"
    AFTER UPDATE OF "visible_to_clients" ON "assets"
    FOR EACH ROW WHEN (OLD."visible_to_clients" IS DISTINCT FROM NEW."visible_to_clients")
    EXECUTE FUNCTION assets_search_visibility();

-- Uploads: 0009 wrote a constant `true`; copy the upload's own flag instead.
-- Search still checks every upload hit against its parent.
CREATE OR REPLACE FUNCTION search_index_upsert_upload() RETURNS trigger AS $$
BEGIN
    IF NEW."deleted_at" IS NOT NULL THEN
        DELETE FROM "search_index"
        WHERE "entity_type" = 'upload' AND "entity_id" = NEW."id";
        RETURN NEW;
    END IF;

    INSERT INTO "search_index" (
        "entity_type", "entity_id", "company_id", "title",
        "body_public", "body_internal", "visible_to_clients",
        "layout_id", "archived_at", "updated_at"
    ) VALUES (
        'upload', NEW."id", NEW."company_id", NEW."filename",
        NEW."filename",
        NEW."filename",
        NEW."visible_to_clients",
        NULL,
        NULL,
        NEW."created_at"
    )
    ON CONFLICT ("entity_type", "entity_id") DO UPDATE
    SET "company_id"         = EXCLUDED."company_id",
        "title"              = EXCLUDED."title",
        "body_public"        = EXCLUDED."body_public",
        "body_internal"      = EXCLUDED."body_internal",
        "visible_to_clients" = EXCLUDED."visible_to_clients",
        "updated_at"         = EXCLUDED."updated_at";
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

COMMIT;
