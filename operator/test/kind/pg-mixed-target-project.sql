-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The project read is verified via the public API on each pod. The durable
-- contribution is the exact member verb recorded for this binding.
SELECT coalesce(jsonb_agg(jsonb_build_object(
  'generation',c.generation::text,'first_generation',c.first_generation::text,
  'worker',c.worker,'source',CASE WHEN p.pass_id IS NULL THEN 'selector' ELSE 'p8' END,
  'pass',p.pass_id,'planned_generation',p.generation::text,'xid',c.xmin::text,
  'claimed_at',c.claimed_at,'completed_at',c.completed_at,
  'census',a->'project_census','coordinates',a->'project_coordinates',
  'commit_ns',a->'apply_phases'->'commit_ns','receipt_ns',a->'apply_phases'->'receipt_ns')
  ORDER BY c.generation),'[]')
FROM ONLY kaname.binding_reconcile_completion c
JOIN ONLY kaname.binding_reconcile_observation o
  ON (c.binding_id,c.generation,c.claimed_at,c.worker)=(o.binding_id,o.generation,o.claimed_at,o.worker)
  AND c.xmin=o.xmin AND c.outcome='converged' AND o.outcome=c.outcome AND NOT o.recovered
  AND o.queued_at<=c.claimed_at AND c.completed_at>=c.claimed_at AND o.finished_at>=c.claimed_at
JOIN ONLY kaname.binding_reconcile_work w ON w.binding_id=c.binding_id AND w.completed>=c.generation
  AND (w.applied_generation>c.generation OR w.applied_generation=c.generation AND w.applied_result='converged')
JOIN ONLY kaname.access_bindings b ON b.id=c.binding_id AND b.status='ACTIVE' AND b.expires_at IS NULL
  AND (b.resource_type,b.resource_id,b.role_id,b.subject_type,b.subject_id)=('account','$account','$role','user','$member')
  AND b.target=jsonb_build_object('resources',jsonb_build_array(jsonb_build_object('type','iam.project','id','$project')))
JOIN ONLY kaname.projects j ON j.id='$project' AND j.account_id='$account'
JOIN ONLY kaname.users u ON u.id='$member' AND u.invite_status='ACTIVE'
JOIN ONLY kaname.memberships m ON m.account_id='$account' AND m.user_id=u.id AND m.state='ACTIVE'
LEFT JOIN ONLY kaname.binding_reconcile_census p ON (p.binding_id,p.observed_generation)=(c.binding_id,c.generation)
LEFT JOIN ONLY kaname.binding_reconcile_report r ON r.pass_id=p.pass_id
CROSS JOIN LATERAL (SELECT o.attempts->-1 AS a) terminal
WHERE c.binding_id='$binding' AND $filter
  AND (p.pass_id IS NULL OR (
    p.xmin=c.xmin AND p.result=c.outcome AND p.generation BETWEEN c.first_generation AND c.generation
    AND r.trigger_name IN ('startup','periodic')
    AND r.started_at<=c.claimed_at AND p.finished_at BETWEEN r.started_at AND r.finished_at
    AND c.completed_at<=r.finished_at))
  AND a->>'path'='global' AND NOT (a ?| ARRAY['conflict','failure','skipped_apply'])
  AND (SELECT count(*)=1 FROM ONLY kaname.access_binding_subjects s
       WHERE s.binding_id=b.id AND
         (s.subject_type,s.subject_id,s.resource_type,s.resource_id)=('user','$member','account','$account'))
  AND EXISTS (
    SELECT FROM ONLY kaname.access_binding_emitted_tuples t
    WHERE t.binding_id=b.id AND t.source='member' AND t.relation='v_get' AND
      (t.member_object_type,t.member_object_id,t.object,t.fga_user)=
      ('iam.project','$project','project:$project','user:$member'));
