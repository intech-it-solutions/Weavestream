// SPDX-License-Identifier: AGPL-3.0-or-later

import { Prisma } from '@prisma/client';
import { clientCompanySql, clientRecordSql } from '../client-visibility/client-visibility.js';

/** Elements of a JSONB value; none when it is not an array. Pass a column, never input. */
export function jsonArraySql(value: Prisma.Sql): Prisma.Sql {
  return Prisma.sql`jsonb_array_elements(CASE WHEN jsonb_typeof(${value}) = 'array' THEN ${value} ELSE '[]'::jsonb END)`;
}

/**
 * SQL form of the client read rule for one upload row, for queries that
 * cannot afford to check rows one by one (search paging and totals).
 *
 * It must stay in step with `UploadsService.clientReadableUploads`, which is
 * the rule of record; `search.client-uploads.db.spec.ts` runs both over the
 * same fixtures and compares them. "Shown" is `client-visibility.ts`: portal
 * on, own flag, not archived. By `attached_to_type`:
 *
 *   password     -> shown password
 *   asset_field  -> the field is visible, and a visible FILE field of a shown
 *                   asset holds the upload
 *   article      -> with a parent: shown article; without one: embedded in the
 *                   live body (content, markdown_source or html_source, first
 *                   non-null) of a shown article
 *   asset        -> linked to an asset that is not shown (or is gone): not
 *                   readable. Otherwise held by a FILE field value: only if a
 *                   visible field of a shown asset holds it. Held by none: a
 *                   panel attachment, readable with its own flag, unless the
 *                   asset's version history held it in a field now hidden,
 *                   archived or gone. Unlinked and held by none: not readable
 *   anything else, including no type -> not readable
 *
 * The logo of a company whose portal is on is readable whatever it is
 * attached to. Upload ids inside JSON are compared in lower case
 * (`uploads.id` is a uuid, whose text form is lower case).
 *
 * A soft-deleted upload is not readable. `uploadAlias` is the alias of the
 * `uploads` row in the surrounding query (a constant of the caller, never
 * user input).
 */
export function clientReadableUploadSql(uploadAlias: 'u'): Prisma.Sql {
  const u = Prisma.raw(uploadAlias);
  // One pass over the company's FILE values: TRUE when a visible field of a
  // shown asset holds the upload, FALSE when only others do, NULL when none
  // does. A simple CASE evaluates its operand once.
  const held = Prisma.sql`(
          SELECT bool_or(f.visible_to_clients AND f.archived_at IS NULL AND ${clientRecordSql('ha')})
          FROM asset_field_values afv
          JOIN asset_fields f ON f.id = afv.asset_field_id AND f.field_type = 'FILE'
          JOIN assets ha ON ha.id = afv.asset_id AND ha.company_id = afv.company_id
          CROSS JOIN LATERAL ${jsonArraySql(Prisma.sql`afv.value`)} AS held(elem)
          WHERE afv.company_id = ${u}.company_id
            AND jsonb_typeof(held.elem) = 'object'
            AND lower(held.elem ->> 'uploadId') = ${u}.id::text
        )`;
  return Prisma.sql`(
    ${u}.deleted_at IS NULL
    AND ${clientCompanySql(uploadAlias)}
    AND (EXISTS (
      SELECT 1 FROM companies logo_co
      WHERE logo_co.id = ${u}.company_id AND logo_co.logo_upload_id = ${u}.id
    ) OR CASE ${u}.attached_to_type
      WHEN 'password' THEN ${u}.attached_to_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM passwords p
        WHERE p.id = ${u}.attached_to_id AND p.company_id = ${u}.company_id
          AND ${clientRecordSql('p')}
      )
      WHEN 'asset_field' THEN ${u}.attached_to_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM asset_fields f
        WHERE f.id = ${u}.attached_to_id AND f.visible_to_clients = TRUE AND f.archived_at IS NULL
      ) AND COALESCE(${held}, FALSE)
      WHEN 'article' THEN CASE
        WHEN ${u}.attached_to_id IS NOT NULL THEN EXISTS (
          SELECT 1 FROM articles a
          WHERE a.id = ${u}.attached_to_id AND a.company_id = ${u}.company_id
            AND ${clientRecordSql('a')}
        )
        ELSE EXISTS (
          SELECT 1 FROM articles a
          WHERE a.company_id = ${u}.company_id
            AND ${clientRecordSql('a')}
            AND COALESCE(a.content::text, a.markdown_source, a.html_source)
                ILIKE '%' || ${u}.id::text || '%'
            AND COALESCE(a.content::text, a.markdown_source, a.html_source)
                ~* ('/api/v1/companies/[0-9a-f-]{36}/uploads/' || ${u}.id::text)
        ) END
      WHEN 'asset' THEN CASE
        WHEN ${u}.attached_to_id IS NOT NULL AND NOT EXISTS (
          SELECT 1 FROM assets pa
          WHERE pa.id = ${u}.attached_to_id AND pa.company_id = ${u}.company_id
            AND ${clientRecordSql('pa')}
        ) THEN FALSE
        ELSE CASE ${held}
        WHEN TRUE THEN TRUE
        WHEN FALSE THEN FALSE
        ELSE ${u}.attached_to_id IS NOT NULL AND ${u}.visible_to_clients = TRUE AND NOT EXISTS (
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
        END
      END
      ELSE FALSE
    END)
  )`;
}
