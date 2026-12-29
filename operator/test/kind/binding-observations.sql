-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The runner substitutes two checked epoch nanosecond literals. Use the
-- completion timestamp for both sides of an ACK at a window boundary.
WITH period AS (
    SELECT to_timestamp($1::numeric/1000000000) AS start_at,
           to_timestamp($2::numeric/1000000000) AS end_at
), observations AS MATERIALIZED (
    -- Both rows are inserted by the ACK statement. Keep key-matched rows
    -- with a different transaction or outcome in the window as mismatches.
    SELECT o.*,c.outcome AS completed_outcome,
           coalesce(c.binding_id,o.binding_id) AS receipt_binding_id,
           coalesce(c.generation,o.generation) AS receipt_generation,
           c.xmin=o.xmin AND c.outcome=o.outcome AND c.completed_at>=c.claimed_at
             AND count(o.binding_id) OVER (
                 PARTITION BY coalesce(c.binding_id,o.binding_id),coalesce(c.generation,o.generation),
                              coalesce(c.claimed_at,o.claimed_at),coalesce(c.worker,o.worker))=1 AS exact_ack
    FROM kaname.binding_reconcile_observation o
    FULL JOIN kaname.binding_reconcile_completion c
      ON (c.binding_id,c.generation,c.claimed_at,c.worker)=(o.binding_id,o.generation,o.claimed_at,o.worker)
    CROSS JOIN period p
    WHERE coalesce(c.completed_at,o.finished_at)>=p.start_at AND coalesce(c.completed_at,o.finished_at)<p.end_at
), attempt_values AS (
    SELECT entry,entry->>'path' AS path,entry->>'conflict' AS conflict,entry->>'failure' AS failure,
           entry->'staged' AS staged,entry->'apply_phases' AS apply_phases,
           CASE WHEN jsonb_typeof(entry->'elapsed_ns')='number' THEN (entry->>'elapsed_ns')::numeric END AS elapsed,
           CASE WHEN jsonb_typeof(entry->'lock_wait_ns')='number' THEN (entry->>'lock_wait_ns')::numeric END AS waited,
           CASE WHEN jsonb_typeof(entry->'lock_hold_ns')='number' THEN (entry->>'lock_hold_ns')::numeric END AS held,
           CASE WHEN jsonb_typeof(entry->'apply_ns')='number' THEN (entry->>'apply_ns')::numeric END AS applied,
           CASE WHEN jsonb_typeof(entry->'staged_reached')='number' THEN (entry->>'staged_reached')::numeric END AS staged_reached,
           CASE WHEN jsonb_typeof(entry->'apply_reached')='number' THEN (entry->>'apply_reached')::numeric END AS apply_reached,
           attempt_no=jsonb_array_length(o.attempts) AS terminal,o.outcome,o.recovered
    FROM observations o CROSS JOIN LATERAL jsonb_array_elements(o.attempts) WITH ORDINALITY a(entry,attempt_no)
), attempts AS MATERIALIZED (
    SELECT *,(
        CASE WHEN jsonb_typeof(entry)='object' THEN
            entry - ARRAY['path','conflict','conflict_stage','failure','elapsed_ns','lock_wait_ns','lock_hold_ns',
                          'apply_ns','skipped_apply','staged','staged_reached','apply_phases','apply_reached','project_verifier','empty_account',
                          'project_census','project_coordinates'] = '{}'::jsonb
        ELSE false END
        AND path IN ('accounts','global','legacy','snapshot')
        AND (NOT entry ? 'empty_account' OR (
             entry->'empty_account'='true'::jsonb AND path='accounts' AND terminal
             AND NOT entry ?| ARRAY['skipped_apply','conflict','failure']
             AND entry ? 'staged_reached' AND staged ? 'writer_prepare_ns' AND NOT staged ? 'rr_command_spool_ns'
             AND apply_phases ?& ARRAY['receipt_ns','commit_ns'] AND NOT apply_phases ? 'rollback_ns'
             AND apply_phases->'execute_commands_ns'='0'::jsonb) IS TRUE)
        AND (NOT entry ?| ARRAY['project_census','project_coordinates'] OR (
             terminal AND outcome='converged' AND NOT entry ?| ARRAY['skipped_apply','conflict','failure','empty_account']
             AND apply_phases ?& ARRAY['receipt_ns','commit_ns'] AND NOT apply_phases ? 'rollback_ns'
             AND entry->>'project_census' IN ('target_v1','scoped_v1','full_v3')
             AND jsonb_typeof(entry->'project_coordinates')='number'
             AND entry->>'project_coordinates' ~ '^(0|100000|[1-9][0-9]{0,4})$'
             AND (entry->>'project_census'<>'target_v1' OR (
                  path='global' AND entry->'project_coordinates'='2'::jsonb AND NOT entry ? 'project_verifier'))
        ) IS TRUE)
        AND (NOT entry ? 'project_verifier' OR (
             path='global' AND entry->'project_verifier' IN ('"v2"'::jsonb,'"v3"'::jsonb,'"v4"'::jsonb,'"v5"'::jsonb)
             AND staged ? 'epoch_guard_ns') IS TRUE)
        AND elapsed BETWEEN 1 AND 9223372036854775807 AND elapsed=trunc(elapsed)
        AND (NOT entry ? 'conflict' OR conflict IN ('scope','clock','snapshot','40001','40P01'))
        AND (NOT entry ? 'failure' OR failure IN ('cleanup','54000','55P03','57014','42501','22023','23505','deadline','other'))
        AND (NOT entry ? 'conflict_stage' OR (
             terminal AND outcome='failed' AND NOT recovered AND conflict='snapshot'
             AND entry->>'conflict_stage' IN (
                 'snapshot_capture','pre_admission_epoch',
                 'rebase_publication_v1','rebase_publication_v2','rebase_publication_v3',
                 'rebase_publication_v4','rebase_publication_v5','rebase_account_v1','rebase_project_v1',
                 'epoch_lock','epoch_recheck','empty_account_verify','empty_account_receipt')
        ) IS TRUE)
        AND NOT (entry ? 'conflict' AND entry ? 'failure')
        AND (NOT entry ? 'lock_wait_ns' OR waited BETWEEN 1 AND elapsed AND waited=trunc(waited))
        AND (NOT entry ? 'lock_hold_ns' OR waited>0 AND held BETWEEN 1 AND elapsed-waited AND held=trunc(held))
        AND (NOT entry ? 'apply_ns' OR applied<=held AND applied=trunc(applied)
             AND (applied>=1 OR applied=0 AND entry ?& ARRAY['apply_phases','apply_reached']))
        -- Old receipts can omit staged data or the independently recorded mask.
        -- When present, each mask bit must have a duration, including zero.
        AND CASE WHEN staged IS NULL THEN NOT entry ? 'staged_reached'
                 WHEN path='legacy' OR jsonb_typeof(staged)<>'object' THEN false
                 ELSE staged ? 'before_primary_acquire_ns'
                      AND (path<>'snapshot' OR conflict IS NULL OR staged ? 'primary_acquire_ns')
                      AND (conflict NOT IN ('scope','clock','snapshot') OR conflict IS NULL OR staged ? 'rr_capture_ns')
                      AND (conflict IS DISTINCT FROM 'snapshot' OR staged ? 'rr_verify_ns')
                      AND CASE WHEN staged ? 'before_rr_ns' THEN staged ?& ARRAY[
                                    'primary_acquire_ns','spool_close_ns','after_spool_close_ns']
                                    AND staged ?| ARRAY['spool_hijack_ns','spool_reset_ns']
                               ELSE NOT staged ?| ARRAY[
                                    'rr_begin_ns','spool_hijack_ns','spool_close_ns','after_spool_close_ns','spool_reset_ns'] END
                      -- The reset is attempted only after a successful writer COMMIT.
                      -- A failed reset still records the fallback hijack.
                      AND (NOT staged ? 'spool_reset_ns' OR (
                           entry ? 'staged_reached' AND apply_phases ? 'commit_ns'
                           AND NOT apply_phases ? 'rollback_ns'
                           AND NOT entry ?| ARRAY['conflict','failure','skipped_apply']))
                      AND (staged ? 'rr_begin_ns' OR NOT staged ? 'rr_spool_setup_ns')
                      AND (staged ? 'rr_spool_setup_ns')=(staged ? 'rr_finish_ns')
                      AND (staged ? 'rr_spool_setup_ns')=(staged ? 'before_writer_admission_ns')
                      AND (staged ? 'rr_spool_setup_ns' OR NOT staged ? 'rr_capture_ns')
                      AND (staged ? 'rr_capture_ns' OR NOT staged ?| ARRAY['rr_verify_ns','rr_command_spool_ns'])
                      -- Reaching writer admission implies snapshot verification succeeded.
                      AND CASE WHEN waited IS NOT NULL THEN staged ?& ARRAY['rr_verify_ns','after_writer_ns']
                               ELSE NOT staged ? 'after_writer_ns' END
                      AND (staged ? 'epoch_guard_ns')=(held IS NOT NULL)
                      AND CASE WHEN applied IS NOT NULL OR entry ? 'skipped_apply' THEN staged ? 'writer_prepare_ns'
                               ELSE held IS NOT NULL OR NOT staged ? 'writer_prepare_ns' END
                      AND (staged ? 'pre_apply_rollback_ns')=(held IS NOT NULL AND applied IS NULL)
                      AND (SELECT count(*)=count(ns) AND count(*)=count(ordinality)
                                  AND bool_and(ns BETWEEN 0 AND 9223372036854775807 AND scale(ns)=0)
                                  AND sum(ns)+coalesce(waited,0)+coalesce(applied,0)=elapsed
                                  AND coalesce(sum(ns) FILTER (WHERE key IN (
                                      'epoch_guard_ns','writer_prepare_ns','pre_apply_rollback_ns')),0)
                                      +coalesce(applied,0)=coalesce(held,0)
                                  AND (NOT entry ? 'staged_reached' OR scale(staged_reached)=0
                                       AND bit_or(1 << (ordinality::int-1))=staged_reached)
                           FROM (SELECT key,CASE WHEN jsonb_typeof(value)='number' THEN value::numeric END AS ns
                                 FROM jsonb_each(staged)) durations
                           -- Ordered as bindingStagePhase in the Go timer, excluding pause.
                           LEFT JOIN unnest(ARRAY[
                               'before_primary_acquire_ns','primary_acquire_ns','before_rr_ns','rr_begin_ns',
                               'rr_spool_setup_ns','rr_capture_ns','rr_command_spool_ns','rr_verify_ns','rr_finish_ns',
                               'before_writer_admission_ns','epoch_guard_ns','writer_prepare_ns','pre_apply_rollback_ns',
                               'after_writer_ns','spool_hijack_ns','spool_close_ns','after_spool_close_ns','spool_reset_ns'
                           ]) WITH ORDINALITY AS phase(name,ordinality) ON phase.name=durations.key)
                 END
        -- Old attempts can omit both fields. The independent reached mask
        -- catches an omitted phase even when its duration was zero.
        AND CASE WHEN NOT entry ?| ARRAY['apply_phases','apply_reached']
                      THEN applied IS NULL OR NOT entry ? 'staged_reached'
                 WHEN jsonb_typeof(apply_phases) IS DISTINCT FROM 'object' OR staged IS NULL
                      OR apply_reached IS NULL OR apply_reached NOT BETWEEN 1 AND 63 OR scale(apply_reached)<>0
                      OR path NOT IN ('accounts','global') OR applied IS NULL OR scale(applied)<>0 THEN false
                 ELSE apply_phases ? 'rejections_ns'
                      AND (NOT apply_phases ? 'execute_commands_ns' OR apply_phases ? 'read_commands_ns')
                      AND (NOT apply_phases ? 'receipt_ns' OR apply_phases ? 'execute_commands_ns')
                      AND (NOT apply_phases ? 'commit_ns' OR apply_phases ? 'receipt_ns')
                      AND CASE WHEN apply_phases ? 'rollback_ns' THEN entry ?| ARRAY['conflict','failure']
                               ELSE apply_phases ? 'commit_ns'
                                    -- Deferred commands can be reported after a successful COMMIT.
                                    AND (NOT entry ?| ARRAY['conflict','failure']
                                         OR terminal AND outcome='deferred' AND failure='other') END
                      AND (SELECT count(*)=count(ns) AND count(*)=count(phase_bit)
                                  AND bool_and(ns BETWEEN 0 AND 9223372036854775807 AND scale(ns)=0)
                                  AND sum(ns)=applied AND bit_or(phase_bit)=apply_reached
                           FROM (SELECT CASE WHEN jsonb_typeof(value)='number' THEN value::numeric END AS ns,
                                        CASE key WHEN 'rejections_ns' THEN 1 WHEN 'read_commands_ns' THEN 2
                                                 WHEN 'execute_commands_ns' THEN 4 WHEN 'receipt_ns' THEN 8
                                                 WHEN 'commit_ns' THEN 16 WHEN 'rollback_ns' THEN 32 END AS phase_bit
                                 FROM jsonb_each(apply_phases)) durations)
                 END
        -- Stage names accounts/global are assigned just before writer
        -- admission. A snapshot alone never reaches that point.
        AND (path<>'snapshot' OR NOT entry ?| ARRAY['lock_wait_ns','lock_hold_ns','apply_ns'])
        AND (path NOT IN ('accounts','global') OR waited>0)
        AND (path<>'legacy' OR NOT entry ? 'lock_hold_ns' OR entry ? 'apply_ns')
        -- Only the locked inactive/expired early return skips application
        -- after successful writer admission. Absence of a sample is not proof.
        AND (NOT entry ? 'skipped_apply' OR entry->'skipped_apply'='true'::jsonb
             AND path IN ('accounts','global') AND held>0 AND NOT entry ?| ARRAY['apply_ns','conflict','failure'])
        AND (entry ?| ARRAY['conflict','failure'] OR path='snapshot'
             OR held>0 AND (applied IS NOT NULL OR entry->'skipped_apply'='true'::jsonb))
        AND (terminal OR entry ? 'conflict')
        AND (outcome<>'converged' OR recovered OR NOT terminal OR NOT entry ?| ARRAY['conflict','failure'])
    ) IS TRUE AS complete
    FROM attempt_values
), failure_reasons(label) AS (
    VALUES ('snapshot'),('scope'),('clock'),('40001'),('40P01'),('54000'),('55P03'),('57014'),
           ('42501'),('22023'),('23505'),('deadline'),('other'),('missing')
), attempt_paths(label) AS (
    VALUES ('accounts'),('global'),('legacy'),('snapshot'),('other'),('missing')
), failed_attempts AS (
    -- Count one refusal per ACK. A capacity error at any attempt or a final
    -- transaction conflict remains a refusal even if a durable receipt was
    -- recovered. An earlier conflict followed by success is a measured retry.
    SELECT coalesce(reason.label,CASE WHEN latest.state IS NULL THEN 'missing' ELSE 'other' END) AS reason,
           coalesce(path.label,CASE WHEN latest.path IS NULL THEN 'missing' ELSE 'other' END) AS path
    FROM observations o
    CROSS JOIN LATERAL (
        SELECT coalesce(jsonb_path_query_first(o.attempts, 'strict $[*] ? (@.failure == "54000")'),
                        o.attempts->-1) AS entry
    ) diagnostic
    CROSS JOIN LATERAL (
        SELECT coalesce(nullif(diagnostic.entry->'failure','null'::jsonb),
                        nullif(diagnostic.entry->'conflict','null'::jsonb)) AS state,
               nullif(diagnostic.entry->'path','null'::jsonb) AS path
    ) latest
    LEFT JOIN failure_reasons reason ON to_jsonb(reason.label)=latest.state
    LEFT JOIN attempt_paths path ON to_jsonb(path.label)=latest.path
    WHERE o.outcome='failed' OR latest.state='"54000"'::jsonb
       OR (o.outcome='converged' AND latest.state IN ('"40001"'::jsonb,'"40P01"'::jsonb))
), samples AS (
    SELECT 'queue_ms' AS name,extract(epoch FROM (claimed_at-queued_at))*1000 AS ms
    FROM observations WHERE queued_at<=claimed_at
    UNION ALL
    SELECT k.metric,k.ns/1000000 FROM attempts
      CROSS JOIN LATERAL (VALUES ('attempt_ms',elapsed),('lock_wait_ms',waited),
                                ('lock_hold_ms',held),('apply_ms',applied)) k(metric,ns)
      WHERE complete AND k.ns IS NOT NULL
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
    'confirmed',count(*) FILTER (WHERE exact_ack AND completed_outcome='converged'),
    'distinct_receipts',count(DISTINCT (receipt_binding_id,receipt_generation)),
    'unmatched',count(*) FILTER (WHERE exact_ack IS NOT TRUE),
    'failure_observations',json_build_object(
        'failed',(SELECT count(*) FROM failed_attempts),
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
        OR pool_waits<0 OR pool_wait_ns<0 OR pool_cancelled<0
        OR queued_at>claimed_at OR finished_at<claimed_at
        OR (jsonb_array_length(attempts)=0 AND NOT recovered))
        + (SELECT count(*) FROM attempts WHERE NOT complete),
    'workers',(SELECT count(*) FROM workers),
    'pool_max_in_use',max(pool_in_use),'pool_capacity',max(pool_capacity),
    'pool_waits_observed',(SELECT sum(waits) FROM workers),
    'pool_wait_ms_observed',(SELECT sum(wait_ns)/1000000 FROM workers),
    'pool_cancellations_observed',(SELECT sum(cancelled) FROM workers)
) FROM observations;
