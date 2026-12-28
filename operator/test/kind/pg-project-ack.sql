-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- $1 maps each binding to its exact requested generation and pass at submission.
-- A worker may coalesce subsequent requests. A completed P8 alone is never evidence here.
WITH expected AS (
    SELECT key AS id,(value->>'ordinal')::int AS ordinal,
           (value->>'generation')::bigint AS generation,(value->>'pass_id')::uuid AS pass_id
    FROM jsonb_each($1::jsonb)
), proof AS (
    SELECT e.ordinal,e.generation,count(c.binding_id) AS receipts,
           bool_and(c.xmin=o.xmin AND c.outcome='converged' AND o.outcome=c.outcome
                    AND c.completed_at>=c.claimed_at AND NOT o.recovered
                    AND (origin.full_pass IS TRUE OR origin.sweep IS TRUE)
                    AND b.status='ACTIVE' AND b.resource_type='project' AND b.subject_type='user'
                    AND b.role_id='rol21232f297a57a5a74'
                    AND (SELECT count(*)=2 AND count(*) FILTER (WHERE t.source='binding')=1
                           AND count(*) FILTER (WHERE t.source='member' AND t.member_object_type='iam.project'
                                                 AND t.member_object_id=b.resource_id)=1
                           AND bool_and(t.object='project:'||b.resource_id)
                         FROM kaname.access_binding_emitted_tuples t
                         WHERE t.binding_id=b.id AND t.fga_user='user:'||b.subject_id
                           AND t.relation='admin' AND t.object LIKE 'project:%')
                    AND (SELECT count(*)=1 FROM kaname.relation_fact r
                         WHERE (r.object_type,r.object_id,r.subject,r.relation)=
                               ('project',b.resource_id,'user:'||b.subject_id,'admin'))
                    AND a->>'path'='global' AND NOT (a ?| ARRAY['conflict','failure','skipped_apply'])
                    AND a->'project_verifier' IN ('"v2"'::jsonb,'"v3"'::jsonb,'"v4"'::jsonb,'"v5"'::jsonb)
                    AND jsonb_typeof(a->'staged'->'epoch_guard_ns')='number'
                    AND jsonb_typeof(a->'apply_phases'->'commit_ns')='number') AS valid,
           bool_or(origin.sweep) AS sweep,bool_or(origin.full_pass) AS full_pass,
           bool_or(p.binding_id IS NOT NULL) AS p8_observed,
           min(c.worker) AS worker,min(a->>'project_verifier') AS verifier
    FROM expected e
    LEFT JOIN ONLY kaname.access_bindings b ON b.id=e.id
    LEFT JOIN kaname.binding_reconcile_completion c ON c.binding_id=e.id
        AND e.generation BETWEEN c.first_generation AND c.generation
    LEFT JOIN kaname.binding_reconcile_observation o
        ON (c.binding_id,c.generation,c.claimed_at,c.worker)=(o.binding_id,o.generation,o.claimed_at,o.worker)
    LEFT JOIN kaname.binding_reconcile_work w ON w.binding_id=c.binding_id
    LEFT JOIN kaname.binding_reconcile_census p ON (p.binding_id,p.observed_generation)=(c.binding_id,c.generation)
    LEFT JOIN kaname.binding_reconcile_census planned ON (planned.pass_id,planned.binding_id)=(w.pass_id,w.binding_id)
    CROSS JOIN LATERAL (
        SELECT w.xmin=c.xmin AND (w.completed,w.last_worker,w.claimed_at)=(c.generation,c.worker,c.claimed_at)
               AS same_ack
    ) AS queue_version
    CROSS JOIN LATERAL (
        SELECT p.binding_id IS NOT NULL AND p.xmin=c.xmin AND p.result=c.outcome
                AND p.generation BETWEEN c.first_generation AND c.generation
                AND p.finished_at IS NOT NULL
                AND (w.xmin IS DISTINCT FROM c.xmin
                     OR (same_ack AND w.pass_id=p.pass_id AND w.pass_result=p.result)) AS full_pass,
               -- Every sweep needs evidence from the queue row and its pass boundary.
               p.binding_id IS NULL AND w.completed>=c.generation AND (
                   -- Every new P8 assigns a fresh pass ID. An unchanged ID since
                   -- submission also attests the pass after another queue write.
                   ((same_ack OR w.pass_id IS NOT DISTINCT FROM e.pass_id) AND (
                       (w.pass_id IS NULL AND w.pass_result IS NULL)
                       OR (planned.generation<=planned.observed_generation
                           AND planned.observed_generation<c.first_generation AND planned.xmin<>c.xmin
                           AND planned.finished_at<=c.claimed_at AND planned.result=w.pass_result)
                   ))
                   -- A newer P8 can be planned during an older claim. Only the
                   -- ACK's own queue version can attest this unprocessed pass.
                   OR (same_ack AND planned.generation>c.generation AND planned.observed_generation IS NULL
                       AND planned.finished_at IS NULL AND planned.result IS NULL AND w.pass_result IS NULL)
               ) IS TRUE AS sweep
    ) AS origin
    CROSS JOIN LATERAL (SELECT o.attempts->-1 AS a) AS terminal
    GROUP BY e.id,e.ordinal,e.generation
)
-- Keep each submitted generation visible, even when other tickets are still
-- pending or have failed. The reader checks the worker privately against its
-- ready-image map and emits only the ordinal, source and fixed result classes.
SELECT jsonb_agg(jsonb_build_object(
    'ordinal',ordinal,'generation',generation::text,
    'source',CASE WHEN receipts<>1 THEN 'unresolved'
                  WHEN sweep IS TRUE THEN 'selector'
                  WHEN p8_observed IS TRUE THEN 'p8'
                  ELSE 'unresolved' END,
    'status',CASE WHEN receipts=0 THEN 'pending'
                  WHEN receipts>1 THEN 'duplicate_receipt'
                  WHEN sweep IS NOT TRUE AND full_pass IS NOT TRUE THEN 'invalid_origin'
                  WHEN valid IS NOT TRUE THEN 'invalid_receipt'
                  ELSE 'converged' END,
    'worker',CASE WHEN receipts=1 THEN worker END,
    'verifier',CASE WHEN receipts=1 AND verifier IN ('v2','v3','v4','v5') THEN verifier END
) ORDER BY ordinal)
FROM proof;
