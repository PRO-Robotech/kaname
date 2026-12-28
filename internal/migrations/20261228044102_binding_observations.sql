-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
-- One bounded set of monotonic measurements per acknowledged attempt.
-- No user input, token or diagnostic error text is part of the payload.
CREATE TABLE kaname.binding_reconcile_observation (
    binding_id text NOT NULL,
    generation bigint NOT NULL,
    worker text NOT NULL,
    claimed_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    queued_at timestamptz NOT NULL,
    outcome text NOT NULL CHECK(outcome IN ('converged','deferred','failed')),
    recovered boolean NOT NULL,
    attempts jsonb NOT NULL CHECK(jsonb_typeof(attempts)='array'),
    pool_in_use integer NOT NULL,
    pool_capacity integer NOT NULL,
    pool_waits bigint NOT NULL,
    pool_wait_ns bigint NOT NULL,
    pool_cancelled bigint NOT NULL
);
CREATE INDEX binding_reconcile_observation_age ON kaname.binding_reconcile_observation(finished_at);

-- +goose StatementBegin
DO $grants$
DECLARE
    actor name;
    item record;
BEGIN
    SELECT r.rolname INTO actor FROM pg_roles r
    JOIN kaname.authority_role_actor_login a ON r.oid=a.runtime_oid AND r.rolname=a.runtime_name
    WHERE a.singleton;
    -- Existing installations reuse their login roles. An object's owner may
    -- have granted default DML to a different, narrower executor. Remove
    -- inherited object defaults without affecting grants on unrelated tables.
    FOR item IN
        SELECT DISTINCT c.oid::regclass AS relation, acl.grantee, r.rolname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid=c.relnamespace
        CROSS JOIN LATERAL aclexplode(c.relacl) acl
        LEFT JOIN pg_roles r ON r.oid=acl.grantee
        WHERE n.nspname='kaname' AND c.relname IN (
            'binding_reconcile_observation','binding_reconcile_completion',
            'binding_reconcile_schedule','binding_reconcile_work','binding_reconcile_census',
            'binding_reconcile_event','binding_reconcile_report','resource_reconcile_attempt',
            'binding_expiry_attempt','oauth_quota_pace','oauth_quota_failed_proofs')
        AND acl.grantee<>c.relowner AND (acl.grantee=0 OR r.rolname IS DISTINCT FROM actor)
        AND (acl.grantee=0 OR EXISTS (
            SELECT FROM pg_default_acl d CROSS JOIN LATERAL aclexplode(d.defaclacl) da
            WHERE d.defaclrole=c.relowner AND d.defaclobjtype='r'
              AND d.defaclnamespace IN (0,n.oid) AND da.grantee=acl.grantee))
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE %s FROM %s CASCADE', item.relation,
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;
    IF actor IS NOT NULL THEN
        EXECUTE format('GRANT SELECT,INSERT,DELETE ON kaname.binding_reconcile_observation TO %I',actor);
    END IF;
END
$grants$;
-- +goose StatementEnd

-- +goose Down
-- A downgrade never restores broad default privileges on delivery receipts.
DROP TABLE kaname.binding_reconcile_observation;
