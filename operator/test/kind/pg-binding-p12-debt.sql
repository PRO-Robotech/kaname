-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- All evidence comes from one snapshot. Only the validated synthetic pairs
-- and their exact receipts can contribute to the result.
WITH requested(ordinal, account_id, owner_id, reader_id, role_id, project_id, binding_id, operation_id) AS (
    VALUES /* P12_PAIRS */
), pairs AS MATERIALIZED (
    SELECT *, 'Create access binding (user/' || reader_id || ' → ' || role_id || ' on account/' || account_id || ')' AS description
    FROM requested
), constants AS (
    SELECT 'type.googleapis.com/kaname.cloud.iam.v1.CreateAccessBindingMetadata'::text AS metadata,
           'type.googleapis.com/kaname.cloud.iam.v1.AccessBinding'::text AS response
), pair_bindings AS MATERIALIZED (
    SELECT p.ordinal, b.id, b.status, p.binding_id
    FROM pairs p JOIN ONLY kaname.access_bindings b
      ON (b.resource_type,b.resource_id,b.role_id,b.granted_by_user_id,b.subject_type,b.subject_id)
         = ('account',p.account_id,p.role_id,p.owner_id,'user',p.reader_id)
     AND b.target->'resources'=jsonb_build_array(jsonb_build_object('type','iam.project','id',p.project_id))
), operation_keys AS (
    SELECT p.ordinal, o.id FROM pairs p JOIN ONLY kaname.operations o ON o.id=p.operation_id
    UNION ALL
    SELECT p.ordinal, o.id FROM pairs p JOIN ONLY kaname.operations o ON o.resource_id=p.binding_id
    CROSS JOIN constants c WHERE p.operation_id IS NULL AND o.metadata_type=c.metadata
), exact_operations AS MATERIALIZED (
    SELECT p.ordinal, o.id, a.target_id AS candidate, o.created_at,
           CASE WHEN a.operation_id IS NULL THEN 'unverified'
                WHEN o.execution_review IS NOT NULL OR o.execution_due_at IS NULL THEN 'unverified'
                WHEN NOT o.done THEN 'pending'
                WHEN o.execution_effect='applied' AND o.execution_token IS NOT NULL
                  AND o.error_code IS NULL AND o.response_type=c.response AND o.response_data IS NOT NULL
                  THEN 'applied'
                WHEN o.execution_effect IS NULL AND a.target_generation IS NULL AND o.error_code>0
                  AND o.response_type IS NULL AND o.response_data IS NULL THEN 'refused'
                ELSE 'unverified' END AS outcome,
           NOT o.done OR o.execution_review IS NOT NULL AS pending,
           NOT o.done AND o.execution_token IS NOT NULL AS claimed
    FROM operation_keys k
    JOIN pairs p USING (ordinal)
    JOIN ONLY kaname.operations o ON o.id=k.id
    CROSS JOIN constants c
    LEFT JOIN kaname.operation_admissions a ON a.operation_id=o.id AND a.issued_at=o.created_at
      AND (a.principal_type,a.principal_id,a.account_id,a.metadata_type)=('user',p.owner_id,p.account_id,c.metadata)
      AND a.target_type='iam.accessBinding' AND a.target_id=o.resource_id
      AND a.target_id ~ '^acb[a-z0-9]{17}$' AND a.project_id IS NULL AND NOT a.mirror AND a.proposed
      AND (p.binding_id IS NULL OR p.binding_id=a.target_id)
    WHERE (o.principal_type,o.principal_id,o.account_id,o.metadata_type)=('user',p.owner_id,p.account_id,c.metadata)
), identities AS MATERIALIZED (
    SELECT ordinal, id FROM pair_bindings
    UNION
    SELECT ordinal, candidate FROM exact_operations WHERE candidate IS NOT NULL
    UNION
    SELECT ordinal, binding_id FROM pairs WHERE binding_id IS NOT NULL
), signatures AS (
    SELECT DISTINCT account_id, owner_id, reader_id, role_id, description FROM pairs
), unaccounted_operations AS (
    -- The server description lacks the project. Use it only to disprove
    -- absence and flag extra work, never to attribute an operation to a POST.
    SELECT o.created_at, NOT o.done OR o.execution_review IS NOT NULL AS pending,
           NOT o.done AND o.execution_token IS NOT NULL AS claimed
    FROM signatures s JOIN ONLY kaname.operations o
      ON (o.account_id,o.principal_id,o.description)=(s.account_id,s.owner_id,s.description)
    CROSS JOIN constants c
    WHERE o.principal_type='user' AND o.metadata_type=c.metadata
      AND NOT EXISTS (SELECT FROM exact_operations e WHERE e.id=o.id)
      AND (o.id=ANY(ARRAY[/* P12_PRIOR_OPERATIONS */]::text[]) AND o.done
               AND o.execution_due_at IS NOT NULL AND o.execution_review IS NULL
               AND (o.execution_effect='applied' OR (o.execution_effect IS NULL AND o.error_code>0))) IS NOT TRUE
      -- An earlier POST can have the same description for a different
      -- project. Exclude it only when its admitted binding proves the other
      -- project, even if that binding has subsequently been revoked.
      AND NOT EXISTS (
          SELECT FROM kaname.operation_admissions a
          JOIN ONLY kaname.access_bindings b ON b.id=a.target_id
          WHERE a.operation_id=o.id AND a.issued_at=o.created_at AND a.target_id=o.resource_id
            AND (a.target_type,a.account_id,a.principal_type,a.principal_id,a.metadata_type)=
                ('iam.accessBinding',s.account_id,'user',s.owner_id,c.metadata)
            AND a.proposed AND NOT a.mirror AND a.target_generation IS NOT NULL
            AND (b.resource_type,b.resource_id,b.role_id,b.granted_by_user_id,b.subject_type,b.subject_id)=
                ('account',s.account_id,s.role_id,s.owner_id,'user',s.reader_id)
            AND b.target->'resources'=jsonb_build_array(jsonb_build_object(
                'type','iam.project','id',b.target#>>'{resources,0,id}'
            ))
            AND b.target#>>'{resources,0,id}' ~ '^prj[a-z0-9]{17}$'
            AND NOT EXISTS (
                SELECT FROM pairs p WHERE p.description=s.description AND p.owner_id=s.owner_id
                   AND p.project_id=b.target#>>'{resources,0,id}'
            )
      )
), reconciles AS MATERIALIZED (
    SELECT i.ordinal, d.id, d.object_id, d.event_type, d.created_at,
           d.sent_at IS NOT NULL AS sent, a.event_id IS NOT NULL AS has_attempt, a.token IS NOT NULL AS claimed,
           coalesce(d.sent_at IS NOT NULL AND r.reconciled AND
             (r.generation IS NULL OR EXISTS (
                 SELECT FROM kaname.binding_reconcile_completion c
                 WHERE c.binding_id=r.binding_id AND c.generation>=r.generation
                   AND c.outcome='converged' AND c.xmin=r.xmin
             )),false) AS acknowledged
    FROM identities i JOIN ONLY kaname.resource_reconcile_outbox d
      ON d.object_type='iam.accessBinding' AND d.object_id=i.id
    LEFT JOIN kaname.resource_reconcile_attempt a ON a.event_id=d.id
    LEFT JOIN kaname.binding_reconcile_event r ON (r.binding_id,r.event_id)=(i.id,d.id)
), audits AS MATERIALIZED (
    SELECT i.ordinal, a.event_type, a.created_at, a.status='sent' AND a.sent_at IS NOT NULL AS sent,
           d.event_id IS NOT NULL AS claimed,
           (a.tenant_account_id,a.event_payload->>'subject_type',a.event_payload->>'subject_id',
            a.event_payload->>'resource_type',a.event_payload->>'resource_id',a.event_payload->>'role_id')=
           (p.account_id,'user',p.reader_id,'account',p.account_id,p.role_id) AS exact_grant
    FROM identities i
    JOIN pairs p USING (ordinal)
    JOIN ONLY kaname.audit_outbox a
      ON a.tenant_account_id=p.account_id AND a.event_payload->>'binding_id'=i.id
    LEFT JOIN kaname.audit_delivery d ON d.event_id=a.id
), binding_work AS MATERIALIZED (
    SELECT i.ordinal, w.queued_at, w.requested-w.completed AS waiting,
           num_nonnulls(w.lease_token,w.lease_until,w.lease_generation,w.holder,w.fenced_token)>0 AS claimed,
           w.failures
    FROM identities i JOIN kaname.binding_reconcile_work w ON w.binding_id=i.id
), binding_events AS MATERIALIZED (
    SELECT i.ordinal, e.created_at,
           NOT e.reconciled OR NOT EXISTS (
               SELECT FROM reconciles d WHERE d.ordinal=i.ordinal AND d.id=e.event_id AND d.object_id=i.id
           ) AS pending
    FROM identities i JOIN kaname.binding_reconcile_event e ON e.binding_id=i.id
), expiry_attempts AS MATERIALIZED (
    SELECT i.ordinal, e.available_at, e.token IS NOT NULL AS claimed
    FROM identities i JOIN kaname.binding_expiry_attempt e ON e.binding_id=i.id
), debt(kind, amount, since) AS (
    SELECT 'operations', 1::bigint, created_at FROM exact_operations WHERE pending UNION ALL
    SELECT 'operations', 1, created_at FROM unaccounted_operations WHERE pending UNION ALL
    SELECT 'operation_claims', 1, created_at FROM exact_operations WHERE claimed UNION ALL
    SELECT 'operation_claims', 1, created_at FROM unaccounted_operations WHERE claimed UNION ALL
    SELECT 'reconcile_delivery', 1, created_at FROM reconciles WHERE NOT sent OR has_attempt UNION ALL
    SELECT 'reconcile_claims', 1, created_at FROM reconciles WHERE claimed UNION ALL
    SELECT 'binding_generations', waiting, queued_at FROM binding_work WHERE waiting>0 UNION ALL
    SELECT 'binding_claims', 1, queued_at FROM binding_work WHERE claimed UNION ALL
    SELECT 'binding_event_ack', 1, created_at FROM binding_events WHERE pending UNION ALL
    SELECT 'audit_delivery', 1, created_at FROM audits WHERE NOT sent OR claimed UNION ALL
    SELECT 'audit_claims', 1, created_at FROM audits WHERE claimed UNION ALL
    SELECT 'binding_expiry', 1, available_at FROM expiry_attempts
), debt_totals AS (
    SELECT kind, sum(amount)::bigint AS depth,
           greatest(0, ceil(extract(epoch FROM statement_timestamp()-min(since))*1000))::bigint AS oldest_ms
    FROM debt GROUP BY kind
), binding_summary AS (
    SELECT ordinal, count(*) AS bindings, bool_or(id=binding_id AND status='ACTIVE') AS confirmed
    FROM pair_bindings GROUP BY ordinal
), operation_summary AS (
    SELECT ordinal, count(*) AS operations, min(outcome) AS outcome
    FROM exact_operations GROUP BY ordinal
), reconcile_summary AS (
    SELECT d.ordinal, count(*) AS events,
           count(*) FILTER (WHERE d.object_id=p.binding_id AND d.event_type='mirror.upsert'
             AND d.acknowledged AND NOT d.has_attempt) AS acknowledgements
    FROM reconciles d JOIN pairs p USING (ordinal) GROUP BY d.ordinal
), audit_summary AS (
    SELECT ordinal, count(*) AS events,
           count(*) FILTER (WHERE event_type='iam.access_binding.granted' AND exact_grant
             AND sent AND NOT claimed) AS acknowledgements
    FROM audits GROUP BY ordinal
), work_summary AS (
    SELECT ordinal, count(*) AS work_rows, sum(failures) AS failures, sum(waiting)::bigint AS waiting,
           count(*) FILTER (WHERE claimed) AS claims
    FROM binding_work GROUP BY ordinal
), event_summary AS (
    SELECT ordinal, count(*) AS events, count(*) FILTER (WHERE pending) AS pending
    FROM binding_events GROUP BY ordinal
), expiry_summary AS (
    SELECT ordinal, count(*) AS attempts FROM expiry_attempts GROUP BY ordinal
), effect_summary AS (
    SELECT i.ordinal, bool_or(
        EXISTS (SELECT FROM ONLY kaname.access_bindings b WHERE b.id=i.id)
        OR EXISTS (SELECT FROM kaname.access_binding_subjects s WHERE s.binding_id=i.id)
        OR EXISTS (SELECT FROM kaname.access_binding_target_members m WHERE m.binding_id=i.id)
        OR EXISTS (SELECT FROM kaname.access_binding_emitted_tuples t WHERE t.binding_id=i.id)
        OR EXISTS (SELECT FROM ONLY kaname.resource_mirror m WHERE m.object_type='iam.accessBinding' AND m.object_id=i.id)
        OR EXISTS (SELECT FROM kaname.operation_live_instances m WHERE m.object_type='iam.accessBinding' AND m.object_id=i.id)
    ) AS present
    FROM identities i GROUP BY i.ordinal
)
SELECT json_build_object(
    'primary', current_setting('server_version_num')::int / 10000=16
               AND current_setting('transaction_read_only')='on' AND NOT pg_is_in_recovery(),
    'unaccounted_operations', (SELECT count(*) FROM unaccounted_operations),
    'debt', coalesce((SELECT json_object_agg(kind,json_build_array(depth,oldest_ms)) FROM debt_totals),'{}'::json),
    'rows', (SELECT json_agg(json_build_object(
        'ordinal', p.ordinal,
        'bindings', coalesce(b.bindings,0),
        'confirmed_binding', coalesce(b.confirmed,false),
        'operations', coalesce(o.operations,0),
        'operation_outcome', o.outcome,
        'candidate_effect', coalesce(f.present,false),
        'own_contribution', EXISTS (
            SELECT FROM kaname.access_binding_emitted_tuples t
            WHERE t.binding_id=p.binding_id AND t.source='member'
              AND t.member_object_type='iam.project' AND t.member_object_id=p.project_id
              AND t.fga_user='user:'||p.reader_id AND t.relation='v_get' AND t.object='project:'||p.project_id
        ),
        'reconcile_rows', coalesce(d.events,0),
        'reconcile_ack', coalesce(d.acknowledgements,0),
        'audit_rows', coalesce(a.events,0),
        'audit_ack', coalesce(a.acknowledgements,0),
        'work_rows', coalesce(w.work_rows,0),
        'generation_failures', coalesce(w.failures,0),
        'pending_generations', coalesce(w.waiting,0),
        'binding_claims', coalesce(w.claims,0),
        'binding_events', coalesce(e.events,0),
        'pending_binding_events', coalesce(e.pending,0),
        'expiry_attempts', coalesce(x.attempts,0)
    ) ORDER BY p.ordinal)
    FROM pairs p
    LEFT JOIN binding_summary b USING (ordinal)
    LEFT JOIN operation_summary o USING (ordinal)
    LEFT JOIN effect_summary f USING (ordinal)
    LEFT JOIN reconcile_summary d USING (ordinal)
    LEFT JOIN audit_summary a USING (ordinal)
    LEFT JOIN work_summary w USING (ordinal)
    LEFT JOIN event_summary e USING (ordinal)
    LEFT JOIN expiry_summary x USING (ordinal))
);
