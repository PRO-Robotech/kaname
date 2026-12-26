-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The runner substitutes two checked epoch nanosecond literals. Use the
-- completion timestamp for both sides of an ACK at a window boundary.
WITH period AS (
    SELECT to_timestamp($1::numeric/1000000000) AS start_at,
           to_timestamp($2::numeric/1000000000) AS end_at
), observations AS MATERIALIZED (
    SELECT o.*,c.completed_at,c.outcome AS completed_outcome
    FROM kaname.binding_reconcile_observation o
    FULL JOIN kaname.binding_reconcile_completion c
      ON (c.binding_id,c.generation,c.claimed_at,c.worker)=(o.binding_id,o.generation,o.claimed_at,o.worker)
    CROSS JOIN period p
    WHERE coalesce(c.completed_at,o.finished_at)>=p.start_at AND coalesce(c.completed_at,o.finished_at)<p.end_at
), attempts AS MATERIALIZED (
    SELECT a.value AS entry FROM observations o CROSS JOIN LATERAL jsonb_array_elements(o.attempts) a
), failure_reasons(label) AS (
    VALUES ('snapshot'),('scope'),('clock'),('40001'),('40P01'),('54000'),('55P03'),('57014'),
           ('42501'),('22023'),('23505'),('deadline'),('other'),('missing')
), attempt_paths(label) AS (
    VALUES ('accounts'),('global'),('legacy'),('snapshot'),('other'),('missing')
), failed_attempts AS (
    -- Attempts are recorded in execution order. Count one sample per failed
    -- ACK, including older rows and failures without an instrumented attempt.
    SELECT coalesce(reason.label,CASE WHEN latest.state IS NULL THEN 'missing' ELSE 'other' END) AS reason,
           coalesce(path.label,CASE WHEN latest.path IS NULL THEN 'missing' ELSE 'other' END) AS path
    FROM observations o
    CROSS JOIN LATERAL (
        SELECT coalesce(nullif(o.attempts->-1->'failure','null'::jsonb),
                        nullif(o.attempts->-1->'conflict','null'::jsonb)) AS state,
               nullif(o.attempts->-1->'path','null'::jsonb) AS path
    ) latest
    LEFT JOIN failure_reasons reason ON to_jsonb(reason.label)=latest.state
    LEFT JOIN attempt_paths path ON to_jsonb(path.label)=latest.path
    WHERE o.outcome='failed'
), samples AS (
    SELECT 'queue_ms' AS name,extract(epoch FROM (claimed_at-queued_at))*1000 AS ms FROM observations
    UNION ALL
    SELECT k.metric,(entry->>k.key)::numeric/1000000 FROM attempts
      CROSS JOIN (VALUES ('attempt_ms','elapsed_ns'),('lock_wait_ms','lock_wait_ns'),
                         ('lock_hold_ms','lock_hold_ns'),('apply_ms','apply_ns')) k(metric,key)
      WHERE entry ? k.key
), stats AS (
    SELECT name,json_build_object('count',count(*),'p50',percentile_disc(0.50) WITHIN GROUP (ORDER BY ms),
        'p95',percentile_disc(0.95) WITHIN GROUP (ORDER BY ms),
        'p99',percentile_disc(0.99) WITHIN GROUP (ORDER BY ms),'max',max(ms)) AS series
    FROM samples GROUP BY name
), workers AS (
    -- pgxpool counters are cumulative within a process. Deltas are lower
    -- bounds across the first and last observed ACK per individual worker.
    SELECT worker,max(pool_waits)-min(pool_waits) AS waits,
        max(pool_wait_ns)-min(pool_wait_ns) AS wait_ns,
        max(pool_cancelled)-min(pool_cancelled) AS cancelled
    FROM observations GROUP BY worker
)
SELECT json_build_object(
    'timings',(SELECT json_object_agg(name,series) FROM stats),
    'acknowledgements',count(*),
    'confirmed',count(*) FILTER (WHERE completed_at IS NOT NULL AND completed_outcome='converged'
                                   AND outcome='converged'),
    'distinct_receipts',count(DISTINCT (binding_id,generation)),
    'unmatched',count(*) FILTER (WHERE outcome IS DISTINCT FROM completed_outcome),
    'failure_observations',json_build_object(
        'failed',count(*) FILTER (WHERE outcome='failed'),
        'deferred',count(*) FILTER (WHERE outcome='deferred' OR completed_outcome='deferred'),
        'by_reason',(SELECT json_object_agg(label,n) FROM (
            SELECT label,count(reason) AS n FROM failure_reasons LEFT JOIN failed_attempts ON label=reason GROUP BY label
        ) totals),
        'by_path',(SELECT json_object_agg(label,n) FROM (
            SELECT label,count(path) AS n FROM attempt_paths LEFT JOIN failed_attempts ON label=path GROUP BY label
        ) totals)),
    'recovered_receipts',count(*) FILTER (WHERE recovered),
    'attempts',(SELECT count(*) FROM attempts),
    'retries',sum(greatest(jsonb_array_length(attempts)-1,0)),
    'conflicts',(SELECT json_build_object(
        'snapshot',count(*) FILTER (WHERE entry->>'conflict'='snapshot'),
        'scope',count(*) FILTER (WHERE entry->>'conflict'='scope'),
        'clock',count(*) FILTER (WHERE entry->>'conflict'='clock'),
        '40001',count(*) FILTER (WHERE entry->>'conflict'='40001'),
        '40P01',count(*) FILTER (WHERE entry->>'conflict'='40P01')) FROM attempts),
    'incomplete',count(*) FILTER (WHERE pool_in_use NOT BETWEEN 0 AND pool_capacity OR pool_capacity<=0
        OR queued_at>claimed_at OR finished_at<claimed_at
        OR (jsonb_array_length(attempts)=0 AND NOT recovered))
        + (SELECT count(*) FROM attempts WHERE
               (entry->>'path' IN ('accounts','global','legacy','snapshot') AND (entry->>'elapsed_ns')::bigint>0
                AND (NOT entry ? 'conflict' OR entry->>'conflict' IN ('scope','clock','snapshot','40001','40P01'))
                AND (NOT entry ? 'lock_hold_ns' OR (entry->>'lock_hold_ns')::bigint>0 AND entry ? 'lock_wait_ns')
                AND (NOT entry ? 'apply_ns' OR (entry->>'apply_ns')::bigint BETWEEN 1 AND (entry->>'lock_hold_ns')::bigint))
               IS DISTINCT FROM true),
    'workers',(SELECT count(*) FROM workers),
    'pool_max_in_use',max(pool_in_use),'pool_capacity',max(pool_capacity),
    'pool_waits_observed',(SELECT sum(waits) FROM workers),
    'pool_wait_ms_observed',(SELECT sum(wait_ns)/1000000 FROM workers),
    'pool_cancellations_observed',(SELECT sum(cancelled) FROM workers)
) FROM observations;
