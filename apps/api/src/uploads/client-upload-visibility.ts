// SPDX-License-Identifier: AGPL-3.0-or-later

import { Prisma } from '@prisma/client';

/** Elements of a JSONB value; none when it is not an array. Pass a column, never input. */
export function jsonArraySql(value: Prisma.Sql): Prisma.Sql {
  return Prisma.sql`jsonb_array_elements(CASE WHEN jsonb_typeof(${value}) = 'array' THEN ${value} ELSE '[]'::jsonb END)`;
}

/**
 * SQL form of the CLIENT_USER read rule for one upload row, for queries that
 * cannot afford to check rows one by one (search paging and totals).
 *
 * It must stay in step with `UploadsService.assertReadable`, which is the
 * rule of record; `search.client-uploads.db.spec.ts` runs both over the same
 * fixtures and compares them. Parent by `attached_to_type`:
 *
 *   password     -> visible, non-archived password of the same company
 *   asset_field  -> visible, non-archived field
 *   article      -> with a parent: visible, non-archived article; without one:
 *                   embedded in the live body (content, markdown_source or html_source, first non-null) of a visible, non-archived article
 *   asset        -> linked to an asset that is not in the same company any
 *                   more (purged): not readable. Otherwise:
 *                   held by a FILE field value: only if at least one such field
 *                   is visible and not archived; otherwise, when linked to an
 *                   asset, readable unless the asset's version history held it
 *                   in a field now hidden, archived or gone; when unlinked,
 *                   only for its uploader
 *   anything else, including no type -> not readable
 *
 * Upload ids inside JSON were stored as typed, so they are compared in
 * lower case (`uploads.id` is a uuid, whose text form is lower case).
 *
 * A soft-deleted upload is not readable. `uploadAlias` is the alias of the
 * `uploads` row in the surrounding query (a constant of the caller, never
 * user input); the actor id is a bound value.
 */
export function clientReadableUploadSql(uploadAlias: 'u', actorId: string): Prisma.Sql {
  const u = Prisma.raw(uploadAlias);
  // An `asset_field_values afv` row whose array holds this upload. Unnested
  // rather than `@>`: containment is case-sensitive.
  const valueHoldsUpload = Prisma.sql`EXISTS (
            SELECT 1 FROM ${jsonArraySql(Prisma.sql`afv.value`)} AS held(elem)
            WHERE jsonb_typeof(held.elem) = 'object'
              AND lower(held.elem ->> 'uploadId') = ${u}.id::text
          )`;
  return Prisma.sql`(
    ${u}.deleted_at IS NULL
    AND CASE ${u}.attached_to_type
      WHEN 'password' THEN ${u}.attached_to_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM passwords p
        WHERE p.id = ${u}.attached_to_id AND p.company_id = ${u}.company_id
          AND p.archived_at IS NULL AND p.visible_to_clients = TRUE
      )
      WHEN 'asset_field' THEN ${u}.attached_to_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM asset_fields f
        WHERE f.id = ${u}.attached_to_id AND f.visible_to_clients = TRUE AND f.archived_at IS NULL
      )
      WHEN 'article' THEN CASE
        WHEN ${u}.attached_to_id IS NOT NULL THEN EXISTS (
          SELECT 1 FROM articles a
          WHERE a.id = ${u}.attached_to_id AND a.company_id = ${u}.company_id
            AND a.visible_to_clients = TRUE AND a.archived_at IS NULL
        )
        ELSE EXISTS (
          SELECT 1 FROM articles a
          WHERE a.company_id = ${u}.company_id
            AND a.visible_to_clients = TRUE AND a.archived_at IS NULL
            AND COALESCE(a.content::text, a.markdown_source, a.html_source)
                ILIKE '%' || ${u}.id::text || '%'
            AND COALESCE(a.content::text, a.markdown_source, a.html_source)
                ~* ('/api/v1/companies/[0-9a-f-]{36}/uploads/' || ${u}.id::text)
        ) END
      WHEN 'asset' THEN CASE
        WHEN ${u}.attached_to_id IS NOT NULL AND NOT EXISTS (
          SELECT 1 FROM assets pa
          WHERE pa.id = ${u}.attached_to_id AND pa.company_id = ${u}.company_id
        ) THEN FALSE
        WHEN EXISTS (
          SELECT 1 FROM asset_field_values afv
          JOIN asset_fields f ON f.id = afv.asset_field_id AND f.field_type = 'FILE'
          WHERE afv.company_id = ${u}.company_id
            AND f.visible_to_clients = TRUE AND f.archived_at IS NULL
            AND ${valueHoldsUpload}
        ) THEN TRUE
        WHEN EXISTS (
          SELECT 1 FROM asset_field_values afv
          JOIN asset_fields f ON f.id = afv.asset_field_id AND f.field_type = 'FILE'
          WHERE afv.company_id = ${u}.company_id
            AND ${valueHoldsUpload}
        ) THEN FALSE
        WHEN ${u}.attached_to_id IS NOT NULL THEN NOT EXISTS (
          SELECT 1 FROM asset_versions v
          CROSS JOIN LATERAL jsonb_each(
            CASE WHEN jsonb_typeof(v.field_values) = 'object' THEN v.field_values ELSE '{}'::jsonb END
          ) AS k(field_id, field_value)
          CROSS JOIN LATERAL ${jsonArraySql(Prisma.sql`k.field_value`)} AS e(elem)
          LEFT JOIN asset_fields af ON af.id::text = k.field_id
          WHERE v.company_id = ${u}.company_id
            AND v.asset_id = ${u}.attached_to_id
            AND jsonb_typeof(e.elem) = 'object'
            AND lower(e.elem ->> 'uploadId') = ${u}.id::text
            AND (af.id IS NULL OR af.visible_to_clients = FALSE OR af.archived_at IS NOT NULL)
        )
        ELSE COALESCE(${u}.uploader_id = ${actorId}::uuid, FALSE) END
      ELSE FALSE
    END
  )`;
}
