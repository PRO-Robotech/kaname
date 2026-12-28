-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
-- +kacho point-of-no-return: recovery admission requires a durable work item
SET LOCAL lock_timeout = '10s';

-- A NULL recipient must never be looked up when this item is consumed.
-- Do not persist the supplied address, a code or its verifier here.
CREATE TABLE kaname.recovery_dispatch (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id text,
    salt bytea NOT NULL CHECK (octet_length(salt) = 16),
    address_witness bytea NOT NULL CHECK (octet_length(address_witness) = 32),
    requested_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    available_at timestamptz NOT NULL,
    failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
    CHECK (expires_at > requested_at)
);
CREATE INDEX recovery_dispatch_due ON kaname.recovery_dispatch (available_at, id);
CREATE INDEX recovery_dispatch_recipient ON kaname.recovery_dispatch (user_id, id);

-- The historical Gen1 bootstrap grants TRUNCATE on ordinary tables and
-- SELECT on all tables. Apply exactly the upgrade-time grants, including
-- when a fresh runtime is enrolled after this migration.
-- +goose StatementBegin
CREATE FUNCTION kaname.limit_worker_grants_v1(actor regrole) RETURNS void
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $limit$
DECLARE runtime_name name;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    SELECT rolname INTO STRICT runtime_name FROM pg_catalog.pg_roles WHERE oid=actor::oid;
    EXECUTE format('REVOKE TRUNCATE ON TABLE
        kaname.recovery_dispatch, kaname.audit_delivery, kaname.invite_mail_delivery,
        kaname.binding_reconcile_work, kaname.binding_reconcile_schedule,
        kaname.binding_reconcile_census, kaname.binding_reconcile_report,
        kaname.binding_reconcile_event, kaname.binding_reconcile_completion,
        kaname.binding_reconcile_observation, kaname.resource_reconcile_attempt,
        kaname.binding_expiry_attempt, kaname.role_selector_verbs_work,
        kaname.role_selector_verbs_completion, kaname.orphan_scope_work,
        kaname.startup_sweep_schedule, kaname.oauth_quota_pace, kaname.oauth_quota_failed_proofs
        FROM %I', runtime_name);
    EXECUTE format('REVOKE SELECT ON TABLE kaname.authority_oauth_quota_key FROM %I', runtime_name);
    EXECUTE format('REVOKE UPDATE ON TABLE kaname.binding_reconcile_observation FROM %I', runtime_name);
    EXECUTE format('REVOKE INSERT ON TABLE kaname.role_selector_verbs_work FROM %I', runtime_name);
    EXECUTE format('REVOKE INSERT,DELETE ON TABLE kaname.binding_reconcile_schedule,
        kaname.startup_sweep_schedule FROM %I', runtime_name);
    EXECUTE format('REVOKE INSERT,UPDATE,DELETE,TRUNCATE ON TABLE kaname.delivery_protocol FROM %I', runtime_name);
    EXECUTE format('GRANT UPDATE(singleton) ON TABLE kaname.delivery_protocol TO %I', runtime_name);
END
$limit$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.limit_worker_grants_v1(regrole) FROM PUBLIC;

-- +goose StatementBegin
DO $dispatch$
DECLARE actor name; item record;
BEGIN
    SELECT r.rolname INTO actor FROM pg_catalog.pg_roles r
    JOIN kaname.authority_role_actor_login a ON r.oid=a.runtime_oid AND r.rolname=a.runtime_name
    WHERE a.singleton;

    FOR item IN
        SELECT DISTINCT acl.grantee, r.rolname
        FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) acl
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=acl.grantee
        WHERE c.oid='kaname.recovery_dispatch'::regclass AND acl.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE kaname.recovery_dispatch FROM %s CASCADE',
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;
    IF actor IS NOT NULL THEN
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE kaname.recovery_dispatch TO %I', actor);
        PERFORM kaname.limit_worker_grants_v1(quote_ident(actor)::regrole);
    END IF;
END
$dispatch$;
-- +goose StatementEnd

-- +goose Down
LOCK TABLE kaname.recovery_dispatch IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $pending$
BEGIN
    IF EXISTS (SELECT FROM kaname.recovery_dispatch) THEN
        RAISE EXCEPTION 'drain recovery requests before rollback' USING ERRCODE='55000';
    END IF;
END
$pending$;
-- +goose StatementEnd
DROP TABLE kaname.recovery_dispatch;
DROP FUNCTION kaname.limit_worker_grants_v1(regrole);
