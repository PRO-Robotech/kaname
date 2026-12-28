-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- $1 is the exact list of synthetic registrations from this test. Only
-- publish work. The live binding workers own the lease, effects and ACK.
WITH expected AS MATERIALIZED (
    SELECT value AS email,ordinal FROM jsonb_array_elements_text($1::jsonb) WITH ORDINALITY AS input(value,ordinal)
), targets AS MATERIALIZED (
    SELECT e.email,b.id,e.ordinal
    FROM expected e
    JOIN ONLY kaname.users u ON u.email=e.email AND u.invite_status='ACTIVE'
    JOIN ONLY kaname.accounts a ON a.id=u.account_id AND a.owner_user_id=u.id
    JOIN ONLY kaname.projects p ON p.account_id=a.id AND p.name='default'
    JOIN ONLY kaname.access_bindings b ON b.resource_id=p.id AND b.resource_type='project'
        AND b.subject_type='user' AND b.subject_id=u.id AND b.role_id='rol21232f297a57a5a74'
        AND b.status='ACTIVE' AND b.expires_at IS NULL AND NOT b.deletion_protection
        AND b.target='{"allInScope":true}'::jsonb
), queued AS (
    INSERT INTO kaname.binding_reconcile_work AS w(binding_id)
    SELECT id FROM targets
    WHERE (SELECT count(*)=count(DISTINCT email) AND count(*)=count(DISTINCT id)
                  AND count(*)=(SELECT count(*) FROM expected) FROM targets)
    ORDER BY id
    ON CONFLICT (binding_id) DO UPDATE SET
        requested=w.requested+1,
        queued_at=CASE WHEN w.completed=w.requested THEN statement_timestamp() ELSE w.queued_at END,
        available_at=CASE WHEN w.completed=w.requested THEN statement_timestamp()
            WHEN w.failures>0 THEN w.available_at ELSE least(w.available_at,statement_timestamp()) END
    RETURNING binding_id,requested,pass_id
)
-- The returned pass is from the very row that submitted this generation,
-- before a worker can claim it or another planner can attach a new pass.
-- The input ordinal is the public label. The binding and pass IDs stay in the probe.
SELECT jsonb_object_agg(queued.binding_id,jsonb_build_object(
    'ordinal',targets.ordinal,'generation',queued.requested::text,'pass_id',queued.pass_id))
FROM queued JOIN targets ON targets.id=queued.binding_id;
