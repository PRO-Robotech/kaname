-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Ограничивается условиями по данным. Продолжение записи проверяется отдельно.
WITH inputs AS (
  SELECT current_database()::text AS database_name,
         NOT pg_is_in_recovery() AS primary_server,
         current_setting('transaction_read_only') = 'on'
           AND current_setting('transaction_isolation') = 'repeatable read' AS read_only_snapshot,
         current_setting('row_security') = 'off' AS unfiltered_read,
         nullif(current_setting('kaname.invite_expected_database', true), '') AS expected_database,
         nullif(current_setting('kaname.invite_writer_retired_at', true), '') AS supplied_retirement,
         transaction_timestamp() AS checked_at
), evidence AS (
  SELECT inputs.*,
         primary_server AND read_only_snapshot AND unfiltered_read
           AND database_name IS NOT DISTINCT FROM expected_database AS count_available,
         CASE WHEN supplied_retirement ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'
                AND pg_input_is_valid(supplied_retirement, 'timestamp with time zone')
              THEN supplied_retirement::timestamptz END AS retired_at
    FROM inputs
)
SELECT database_name, primary_server, count_available, checked_at, retired_at,
       retired_at + interval '168 hours' AS retention_boundary,
       remaining.old_rows,
       remaining.unfinished_rows,
       remaining.latest_created_at,
       remaining.latest_modified_at,
       array_remove(ARRAY[
         CASE WHEN expected_database IS NULL THEN 'missing_database'
              WHEN database_name <> expected_database THEN 'wrong_database' END,
         CASE WHEN NOT primary_server THEN 'standby_server' END,
         CASE WHEN NOT read_only_snapshot THEN 'unsafe_snapshot' END,
         CASE WHEN NOT unfiltered_read THEN 'row_security_on' END,
         CASE WHEN supplied_retirement IS NULL THEN 'missing_retirement_time'
              WHEN retired_at IS NULL THEN 'invalid_retirement_time'
              WHEN retired_at > checked_at THEN 'retirement_time_in_future'
              WHEN retired_at + interval '168 hours' > checked_at THEN 'retention_time_pending' END,
         CASE WHEN remaining.old_rows > 0 THEN 'old_rows_present' END,
         CASE WHEN remaining.unfinished_rows > 0 THEN 'unfinished_rows_present' END
       ], NULL) AS data_blockers
  FROM evidence
  LEFT JOIN LATERAL (
    SELECT count(*) AS old_rows,
           count(*) FILTER (WHERE NOT done) AS unfinished_rows,
           max(created_at) AS latest_created_at,
           max(modified_at) AS latest_modified_at
      FROM kaname.operations
     WHERE evidence.count_available
       AND (metadata_type = 'kaname.cloud.iam.v1.InviteUserMetadata'
            OR metadata_type LIKE '%/kaname.cloud.iam.v1.InviteUserMetadata')
  ) AS remaining ON evidence.count_available;
