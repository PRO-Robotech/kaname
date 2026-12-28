-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Match the population of ListActiveBindingIDsChunk in the production adapter.
-- A startup observes the frozen census, which can differ from the current
-- population after Newman. Verify its full membership and exact ACKs here.
WITH population AS (
    SELECT count(*) AS active,
           encode(sha256(convert_to(coalesce(json_agg(id ORDER BY id)::text, '[]'), 'UTF8')), 'hex') AS fingerprint
    FROM kaname.access_bindings
    WHERE status = 'ACTIVE' AND id > ''
), startup_reports AS (
    SELECT coalesce(json_agg(json_build_object(
        'pass_id', r.pass_id, 'trigger', r.trigger_name,
        'started_at', r.started_at, 'finished_at', r.finished_at,
        'size', r.expected, 'fingerprint', r.fingerprint,
        'origin', encode(sha256(convert_to(jsonb_build_array(
            r.pass_id,
            (SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname = current_database()),
            extract(epoch FROM pg_catalog.pg_postmaster_start_time())
        )::text, 'UTF8')), 'hex')
    )), '[]') AS reports
    FROM kaname.binding_reconcile_report r
    CROSS JOIN LATERAL (
        SELECT count(*) AS size,
               count(*) FILTER (WHERE c.result = 'converged' AND a.outcome = 'converged'
                   AND c.generation BETWEEN a.first_generation AND a.generation
                   AND c.xmin = a.xmin AND c.finished_at BETWEEN a.claimed_at AND a.completed_at
                   AND a.claimed_at >= r.started_at AND a.completed_at BETWEEN a.claimed_at AND r.finished_at
               ) AS witnessed,
               encode(sha256(convert_to(coalesce(json_agg(c.binding_id ORDER BY c.binding_id)::text, '[]'), 'UTF8')), 'hex') AS fingerprint
        FROM kaname.binding_reconcile_census c
        LEFT JOIN kaname.binding_reconcile_completion a
            ON a.binding_id = c.binding_id AND a.generation = c.observed_generation
        WHERE c.pass_id = r.pass_id
    ) members
    WHERE NOT pg_is_in_recovery() AND r.trigger_name = 'startup' AND r.expected > 0
      AND r.started_at < r.finished_at AND r.failed = 0 AND r.deferred = 0
      AND r.expected = r.examined AND r.examined = r.converged AND r.converged = r.witnessed
      AND r.expected = members.size AND members.size = members.witnessed AND r.fingerprint = members.fingerprint
)
SELECT json_build_object(
    'time', to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'active', population.active,
    'fingerprint', population.fingerprint,
    'startup_reports', startup_reports.reports
)
FROM population CROSS JOIN startup_reports;
