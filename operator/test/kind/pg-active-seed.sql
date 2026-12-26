-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

SET LOCAL ROLE kaname_migrator;
-- Changing the fixture binding deadline participates in the Gen1 writer
-- protocol. Enter before any DDL or DML and keep the effective role until commit.
DO $entry$
BEGIN
    PERFORM kaname.authority_installation_enter_v2('binding');
END;
$entry$;

CREATE SCHEMA kind_aa_fixture;
CREATE TABLE kind_aa_fixture.target (
    purpose text PRIMARY KEY,
    subject_id text NOT NULL,
    account_id text NOT NULL,
    project_id text NOT NULL,
    binding_id text NOT NULL UNIQUE,
    audit_id text NOT NULL,
    old_lease uuid NOT NULL DEFAULT gen_random_uuid(),
    generation bigint,
    recoveries bigint,
    event_id bigint
);

-- These grants and their audit were created by the real login-lane API.
-- Reserve only work for those isolated objects. The fixture never records a
-- completed effect on behalf of the real worker.
INSERT INTO kind_aa_fixture.target (purpose,subject_id,account_id,project_id,binding_id,audit_id)
SELECT purpose,u.id,a.id,p.id,b.id,au.id
FROM (VALUES ('queue'),('expiry')) v(purpose)
JOIN kaname.users u ON u.email='aa-'||current_setting('kind_aa.run')||'-'||purpose||'@kaname.example.test'
JOIN kaname.accounts a ON a.id=u.account_id AND a.owner_user_id=u.id
JOIN kaname.projects p ON p.account_id=a.id AND p.name='default'
JOIN kaname.access_bindings b ON b.resource_id=p.id AND b.resource_type='project'
    AND b.subject_type='user' AND b.subject_id=u.id AND b.role_id='rol21232f297a57a5a74'
    AND b.status='ACTIVE' AND b.expires_at IS NULL AND NOT b.deletion_protection
JOIN kaname.audit_outbox au ON au.event_type='iam.user.registered'
    AND au.event_payload->>'user_id'=u.id AND au.tenant_account_id=a.id
JOIN kaname.access_binding_emitted_tuples t ON t.binding_id=b.id
    AND t.source='binding'
    AND (t.fga_user,t.relation,t.object)=('user:'||u.id,'admin','project:'||p.id);

WITH queued AS (
    INSERT INTO kaname.binding_reconcile_work AS w(binding_id)
    SELECT binding_id FROM kind_aa_fixture.target WHERE purpose='queue'
    ON CONFLICT (binding_id) DO UPDATE
        SET requested=w.requested+1,queued_at=clock_timestamp(),available_at=clock_timestamp()
        WHERE w.lease_token IS NULL AND w.completed=w.requested
    RETURNING binding_id,requested,recoveries
)
UPDATE kind_aa_fixture.target f SET generation=q.requested,recoveries=q.recoveries
FROM queued q WHERE f.binding_id=q.binding_id;

-- Claim with an UPDATE so versions which stamp the fenced generation on
-- UPDATE OF lease_generation exercise their usual trigger.
UPDATE kaname.binding_reconcile_work w SET
    lease_generation=f.generation,lease_token=f.old_lease,holder='kind-abandoned',
    claimed_at=clock_timestamp(),lease_until=clock_timestamp()+current_setting('kind_aa.lease')::interval
FROM kind_aa_fixture.target f
WHERE f.purpose='queue' AND w.binding_id=f.binding_id AND w.requested=f.generation;

WITH published AS (
    INSERT INTO kaname.resource_reconcile_outbox (object_type,object_id,event_type)
    SELECT 'iam.accessBinding',binding_id,'mirror.upsert'
    FROM kind_aa_fixture.target WHERE purpose='queue'
    RETURNING id,object_id
), saved AS (
    UPDATE kind_aa_fixture.target f SET event_id=p.id FROM published p WHERE f.binding_id=p.object_id
    RETURNING f.event_id,f.old_lease
)
INSERT INTO kaname.resource_reconcile_attempt(event_id,token,holder,lease_until)
SELECT event_id,old_lease,'kind-abandoned',clock_timestamp()+current_setting('kind_aa.lease')::interval
FROM saved;

-- Change only the fixture grant's deadline. The product is responsible for
-- the expiry transition, removing its sources, and emitting its audit.
UPDATE kaname.access_bindings b SET expires_at=clock_timestamp()
FROM kind_aa_fixture.target f WHERE f.purpose='expiry' AND b.id=f.binding_id;
INSERT INTO kaname.binding_expiry_attempt (binding_id,token,holder,lease_until)
SELECT binding_id,old_lease,'kind-abandoned',clock_timestamp()+current_setting('kind_aa.lease')::interval
FROM kind_aa_fixture.target WHERE purpose='expiry';

DO $fixture$
BEGIN
    IF (SELECT count(*) FROM kind_aa_fixture.target) <> 2 OR NOT EXISTS (
        SELECT FROM kind_aa_fixture.target WHERE purpose='queue' AND generation IS NOT NULL AND event_id IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'Could not reserve two real registration bindings and their abandoned work';
    END IF;
END;
$fixture$;

CREATE VIEW kind_aa_fixture.pending AS
SELECT jsonb_build_object(
    'work', (SELECT jsonb_build_object('binding',w.binding_id,'completed',w.completed,'lease',w.lease_token,
        'leasedGeneration',w.lease_generation,'holder',w.holder,'claimedAt',w.claimed_at,
        'leaseUntil',w.lease_until,'recoveries',w.recoveries) FROM kaname.binding_reconcile_work w
        JOIN kind_aa_fixture.target f USING(binding_id) WHERE f.purpose='queue'
        AND w.completed<f.generation AND w.requested>=f.generation AND w.lease_token=f.old_lease AND w.lease_generation=f.generation
        AND w.lease_until>statement_timestamp()),
    'event', (SELECT to_jsonb(o) FROM kaname.resource_reconcile_outbox o
        JOIN kind_aa_fixture.target f ON f.event_id=o.id WHERE f.purpose='queue' AND o.sent_at IS NULL),
    'delivery', (SELECT to_jsonb(a) FROM kaname.resource_reconcile_attempt a
        JOIN kind_aa_fixture.target f USING(event_id) WHERE f.purpose='queue' AND a.token=f.old_lease AND NOT a.applied
        AND a.lease_until>statement_timestamp()),
    'expiry', (SELECT to_jsonb(a) FROM kaname.binding_expiry_attempt a
        JOIN kind_aa_fixture.target f USING(binding_id) JOIN kaname.access_bindings b ON b.id=f.binding_id
        WHERE f.purpose='expiry' AND a.token=f.old_lease AND a.lease_until>statement_timestamp()
        AND b.status='ACTIVE' AND b.expires_at<=statement_timestamp()),
    'audit', (SELECT jsonb_agg(to_jsonb(a)-'attempts'-'status'-'sent_at'-'next_attempt_at'-'last_error' ORDER BY f.purpose)
        FROM kind_aa_fixture.target f JOIN kaname.audit_outbox a ON a.id=f.audit_id)
) AS evidence;

CREATE VIEW kind_aa_fixture.recovered AS
SELECT
    (SELECT count(*)=2 AND bool_and(EXISTS (
        SELECT FROM kaname.audit_outbox a WHERE a.id=f.audit_id AND a.event_type='iam.user.registered'
          AND a.event_payload->>'user_id'=f.subject_id AND a.tenant_account_id=f.account_id
    )) FROM kind_aa_fixture.target f)
    AND EXISTS (
        SELECT FROM kind_aa_fixture.target f
        JOIN kaname.access_bindings b ON b.id=f.binding_id AND b.status='ACTIVE' AND b.expires_at IS NULL
        JOIN kaname.resource_reconcile_outbox o ON o.id=f.event_id AND o.sent_at IS NOT NULL
        JOIN kaname.binding_reconcile_event e ON (e.binding_id,e.event_id)=(f.binding_id,f.event_id) AND e.reconciled
        WHERE f.purpose='queue'
        AND NOT EXISTS (SELECT FROM kaname.resource_reconcile_attempt a WHERE a.event_id=f.event_id)
        AND (SELECT count(*)=1 FROM kaname.binding_reconcile_completion c
            WHERE c.binding_id=f.binding_id AND f.generation BETWEEN c.first_generation AND c.generation
              AND c.outcome='converged' AND c.recoveries>f.recoveries
              AND c.worker LIKE '%-api-%' AND c.worker<>'kind-abandoned')
        AND (SELECT count(*)=1 FROM kaname.binding_reconcile_completion c
            WHERE c.binding_id=f.binding_id AND e.generation BETWEEN c.first_generation AND c.generation
              AND c.outcome='converged')
        AND (SELECT count(*)=2 AND count(*) FILTER(WHERE t.source='binding')=1
                AND count(*) FILTER(WHERE t.source='member' AND t.member_object_type='iam.project'
                                    AND t.member_object_id=f.project_id)=1
                AND bool_and(t.object='project:'||f.project_id)
            FROM kaname.access_binding_emitted_tuples t WHERE t.binding_id=f.binding_id
              AND t.fga_user='user:'||f.subject_id AND t.relation='admin' AND t.object LIKE 'project:%')
        AND (SELECT count(*)=1 FROM kaname.relation_fact r
            WHERE (r.object_type,r.object_id,r.subject,r.relation)=('project',f.project_id,'user:'||f.subject_id,'admin'))
    )
    AND EXISTS (
        SELECT FROM kind_aa_fixture.target f
        JOIN kaname.access_bindings b ON b.id=f.binding_id AND b.status='REVOKED'
            AND b.revocation_reason='EXPIRED' AND b.revoked_at>=b.expires_at
        WHERE f.purpose='expiry'
        AND NOT EXISTS (SELECT FROM kaname.binding_expiry_attempt a WHERE a.binding_id=f.binding_id)
        AND NOT EXISTS (SELECT FROM kaname.access_binding_emitted_tuples t WHERE t.binding_id=f.binding_id)
        AND NOT EXISTS (SELECT FROM kaname.access_binding_target_members m WHERE m.binding_id=f.binding_id)
        AND NOT EXISTS (
            SELECT FROM kaname.relation_fact r
            WHERE (r.object_type,r.object_id,r.subject,r.relation)=('project',f.project_id,'user:'||f.subject_id,'admin')
            AND NOT EXISTS (SELECT FROM kaname.access_binding_emitted_tuples t
                JOIN kaname.access_bindings live ON live.id=t.binding_id AND live.status='ACTIVE'
                    AND (live.expires_at IS NULL OR live.expires_at>statement_timestamp())
                WHERE (t.object,t.fga_user,t.relation)=('project:'||f.project_id,'user:'||f.subject_id,'admin'))
        )
        AND (SELECT count(*)=1 AND bool_and(a.tenant_account_id IS NULL
              AND a.event_payload->>'actor'='system:expiry'
              AND a.event_payload->>'subject_id'=f.subject_id
              AND a.event_payload->>'resource_id'=f.project_id
              AND a.event_payload->>'role_id'=b.role_id)
            FROM kaname.audit_outbox a WHERE a.event_type='iam.access_binding.revoked'
            AND a.event_payload->>'binding_id'=f.binding_id)
    ) AS verified;
