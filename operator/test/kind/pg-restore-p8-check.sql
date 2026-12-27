-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Compare one captured pass with its durable census, report and acknowledgments.
-- Read-only control inputs exercise the same checks in the same DB snapshot.
WITH plan AS MATERIALIZED (
    SELECT * FROM kind_restore_p8.plan WHERE singleton
), expected AS MATERIALIZED (
    SELECT key AS binding_id,value::bigint AS generation FROM plan, jsonb_each(expected)
), reference AS (
    SELECT count(*) AS size,min(binding_id) AS sample,
           encode(sha256(convert_to(json_agg(binding_id ORDER BY binding_id)::text,'UTF8')),'hex') AS fingerprint
    FROM expected
), report AS MATERIALIZED (
    SELECT r.* FROM plan p JOIN kaname.binding_reconcile_report r ON r.pass_id=p.pass_id
), variants(name) AS (
    VALUES ('actual'),('missing_id'),('different_id'),('wrong_generation'),
           ('missing_ack'),('stale_ack'),('stale_report')
), members AS (
    SELECT v.name,
           CASE WHEN v.name='different_id' AND c.binding_id=ref.sample THEN c.binding_id||'/control'
                ELSE c.binding_id END AS binding_id,
           CASE WHEN v.name='wrong_generation' AND c.binding_id=ref.sample THEN c.generation+1
                ELSE c.generation END AS generation,
           c.result,
           (a.outcome='converged' AND c.xmin=a.xmin
             AND c.generation BETWEEN a.first_generation AND a.generation
             AND c.finished_at BETWEEN p.planned_at AND r.finished_at
             AND (CASE WHEN v.name='stale_ack' AND c.binding_id=ref.sample
                       THEN p.activated_at ELSE a.claimed_at END)>=p.planned_at
             AND a.completed_at BETWEEN a.claimed_at AND r.finished_at) IS TRUE AS acknowledged
    FROM report r JOIN kaname.binding_reconcile_census c USING(pass_id)
    CROSS JOIN plan p CROSS JOIN reference ref CROSS JOIN variants v
    LEFT JOIN kaname.binding_reconcile_completion a
        ON (a.binding_id,a.generation)=(c.binding_id,c.observed_generation)
        AND NOT (v.name='missing_ack' AND c.binding_id=ref.sample)
    WHERE NOT (v.name='missing_id' AND c.binding_id=ref.sample)
), totals AS (
    SELECT m.name,count(*) AS planned,count(e.binding_id) AS matched,
           count(*) FILTER (WHERE m.result='converged') AS converged,
           count(*) FILTER (WHERE m.acknowledged) AS witnessed,
           encode(sha256(convert_to(json_agg(m.binding_id ORDER BY m.binding_id)::text,'UTF8')),'hex') AS fingerprint
    FROM members m LEFT JOIN expected e USING(binding_id,generation)
    GROUP BY m.name
), published AS (
    -- The reduced report is internally consistent. It can only pass if the
    -- verifier trusts a planner that left a source binding out of its census.
    SELECT v.name,r.pass_id,r.trigger_name,r.finished_at,
           CASE WHEN v.name='stale_report' THEN p.activated_at ELSE r.started_at END AS started_at,
           r.expected-(v.name='missing_id')::int AS expected,
           r.examined-(v.name='missing_id')::int AS examined,
           r.converged-(v.name='missing_id')::int AS converged,
           r.witnessed-(v.name='missing_id')::int AS witnessed,r.deferred,r.failed,
           CASE WHEN v.name IN ('missing_id','different_id') THEN t.fingerprint
                ELSE r.fingerprint END AS fingerprint
    FROM report r CROSS JOIN plan p CROSS JOIN variants v LEFT JOIN totals t ON t.name=v.name
), outcomes AS (
    SELECT r.name,ref.size AS expected,
           coalesce(t.planned,0) AS planned,coalesce(t.converged,0) AS converged,
           coalesce(t.witnessed,0) AS witnessed,r.deferred,r.failed,
           (ref.size>0 AND ref.size=t.planned AND ref.size=t.matched
             AND ref.size=t.converged AND ref.size=t.witnessed
             AND ref.fingerprint=t.fingerprint AND ref.fingerprint=r.fingerprint
             AND ref.size=r.expected AND r.expected=r.examined
             AND r.examined=r.converged AND r.converged=r.witnessed
             AND r.deferred=0 AND r.failed=0
             AND r.pass_id IS DISTINCT FROM p.restored_pass_id
             AND r.trigger_name=p.trigger_name AND r.trigger_name IN ('startup','periodic')
             AND r.started_at=p.started_at
             AND p.activated_at<p.started_at AND p.started_at<=p.planned_at
             AND p.planned_at<r.finished_at) IS TRUE AS valid
    FROM published r CROSS JOIN plan p CROSS JOIN reference ref LEFT JOIN totals t ON t.name=r.name
)
SELECT coalesce((
    SELECT jsonb_build_object(
        'status',CASE WHEN o.valid AND n.rejected=6 THEN 'verified' ELSE 'invalid' END,
        'expected',o.expected,'planned',o.planned,'converged',o.converged,'witnessed',o.witnessed,
        'deferred',o.deferred,'failed',o.failed,'controls',n.rejected)
    FROM outcomes o CROSS JOIN LATERAL (
        SELECT count(*) FILTER (WHERE NOT valid) AS rejected FROM outcomes WHERE name<>'actual'
    ) n
    WHERE o.name='actual'
),'{"status":"pending"}'::jsonb);
