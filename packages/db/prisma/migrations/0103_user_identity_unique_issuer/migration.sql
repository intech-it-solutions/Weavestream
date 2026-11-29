-- One linked account per user and issuer, on every database.
--
-- 0096 creates this unique index. A database that ran an earlier 0096 has a
-- plain index on "user_id" instead, so the rule was only a read-then-insert
-- check there. This brings both to the same state and is a no-op on a
-- database that already has it.
--
-- Nothing is ever deleted. If a user has two links at one issuer, this stops
-- and changes nothing: an administrator decides which link is the right one.
DO $$
DECLARE
    duplicates bigint;
BEGIN
    SELECT count(*) INTO duplicates
    FROM (
        SELECT 1
        FROM "user_identities"
        GROUP BY "user_id", "issuer"
        HAVING count(*) > 1
    ) AS d;
    IF duplicates > 0 THEN
        RAISE EXCEPTION
            '% user(s) have more than one single sign-on link at the same issuer. Nothing was changed. Remove the wrong links, mark this migration as rolled back (prisma migrate resolve --rolled-back 0103_user_identity_unique_issuer), then deploy again.',
            duplicates;
    END IF;
END
$$;

-- Created before the old index is dropped, so lookups by user are always
-- indexed. It fails by itself on a duplicate written since the check above.
CREATE UNIQUE INDEX IF NOT EXISTS "user_identities_user_id_issuer_key"
    ON "user_identities"("user_id", "issuer");

-- IF NOT EXISTS goes by name alone: make sure the index is the one meant.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_index i
        WHERE i.indexrelid = to_regclass('"user_identities_user_id_issuer_key"')
          AND i.indrelid = to_regclass('"user_identities"')
          AND i.indisunique
          AND i.indisvalid
          AND i.indpred IS NULL
          AND (
              SELECT array_agg(a.attname::text ORDER BY k.ord)
              FROM unnest(i.indkey::smallint[]) WITH ORDINALITY AS k(attnum, ord)
              JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
          ) = ARRAY['user_id', 'issuer']
    ) THEN
        RAISE EXCEPTION 'user_identities_user_id_issuer_key exists but is not the unique index on (user_id, issuer).';
    END IF;
END
$$;

DROP INDEX IF EXISTS "user_identities_user_id_idx";
