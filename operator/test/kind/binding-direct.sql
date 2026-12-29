-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The caller supplies validated IDs for exactly one synthetic public POST.
-- A work receipt and its observation are inserted together by FinishBinding.
-- The application transaction is earlier and records applied_generation.
WITH grant_row AS (
    SELECT b.* FROM ONLY kaname.access_bindings b
    WHERE b.id = '$binding' AND b.resource_id = '$account' AND b.resource_type = 'account'
      AND b.granted_by_user_id = '$owner' AND b.role_id = '$role'
      AND b.subject_type = 'user' AND b.subject_id = '$reader'
      AND b.target->'resources' = jsonb_build_array(jsonb_build_object('type','iam.project','id','$project'))
      AND b.expires_at IS NULL
), subjects AS (
    SELECT count(*) = 1 AND bool_and((s.subject_type,s.subject_id,s.resource_type,s.resource_id)
                                      = ('user','$reader','account','$account')) AS matched
    FROM ONLY kaname.access_binding_subjects s WHERE s.binding_id = '$binding'
), contributions AS (
    SELECT count(*) AS total, count(*) FILTER (WHERE t.fga_user = 'user:$reader'
           AND t.object = 'project:$project' AND t.source = 'member'
           AND t.member_object_type = 'iam.project' AND t.member_object_id = '$project'
           AND t.relation = 'v_get') AS matched
    FROM ONLY kaname.access_binding_emitted_tuples t WHERE t.binding_id = '$binding'
), completions AS (
    SELECT c.generation, c.worker, c.completed_at, o.attempts
    FROM ONLY kaname.binding_reconcile_completion c
    JOIN ONLY kaname.binding_reconcile_observation o ON
      (o.binding_id,o.generation,o.claimed_at,o.worker,o.outcome) =
      (c.binding_id,c.generation,c.claimed_at,c.worker,c.outcome) AND o.xmin = c.xmin
    JOIN ONLY kaname.binding_reconcile_work w ON w.binding_id=c.binding_id
    WHERE c.binding_id='$binding' AND c.first_generation=1 AND c.generation>=1
      AND c.outcome='converged' AND NOT o.recovered
      AND o.queued_at<=c.claimed_at AND c.claimed_at<=o.finished_at AND c.claimed_at<=c.completed_at
      AND w.completed>=c.generation AND w.applied_generation>=c.generation
      AND (w.applied_generation>c.generation OR w.applied_result='converged')
)
SELECT json_build_object(
    'status', (SELECT status FROM grant_row), 'subjects', (SELECT matched FROM subjects),
    'matched', (SELECT matched FROM contributions), 'total', (SELECT total FROM contributions),
    -- Soft revoke keeps the historical ledger. Check the explicit withdrawal
    -- and any remaining live grant separately from those rows.
    'withdrawn', (SELECT status='REVOKED' AND revoked_by_user_id='$owner'
                    AND revoked_at IS NOT NULL AND revocation_reason='REVOKE' FROM grant_row),
    'direct_fact', EXISTS (
        SELECT FROM ONLY kaname.relation_fact f
        WHERE (f.object_type,f.object_id,f.subject,f.relation)=('project','$project','user:$reader','v_get')
    ),
    'receipts', (SELECT coalesce(json_agg(json_build_object(
        'generation', generation, 'worker', worker,
        'finished_ns', (extract(epoch FROM completed_at)*1000000000)::bigint,
        'attempts', attempts)), '[]'::json) FROM completions)
);
