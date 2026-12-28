-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
-- The outbox row is part of the signed resource protocol. Keep its exact
-- shape during rolling updates and keep the co-committed event immutable.
CREATE TABLE kaname.resource_reconcile_attempt (
    event_id bigint PRIMARY KEY REFERENCES kaname.resource_reconcile_outbox(id) ON DELETE CASCADE,
    token uuid,
    holder text,
    lease_until timestamptz,
    available_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    applied boolean NOT NULL DEFAULT false,
    CHECK (num_nonnulls(token,holder,lease_until) IN (0,3))
);

-- An expiry claim is keyed by the binding. The signed withdrawal still
-- rechecks the actual term, the current status and the affected subjects.
-- There is no FK back to IAM. Taking a claim cannot lock the grant graph.
CREATE TABLE kaname.binding_expiry_attempt (
    binding_id text PRIMARY KEY,
    token uuid,
    holder text,
    lease_until timestamptz,
    available_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    failures integer NOT NULL DEFAULT 0,
    CHECK (num_nonnulls(token,holder,lease_until) IN (0,3))
);
CREATE INDEX binding_expiry_attempt_due ON kaname.binding_expiry_attempt(available_at,binding_id);

-- +goose StatementBegin
DO $roles$
DECLARE actor record;
BEGIN
    FOR actor IN SELECT r.rolname FROM pg_catalog.pg_roles r
        JOIN kaname.authority_role_actor_login a ON r.oid=a.runtime_oid AND r.rolname=a.runtime_name
        WHERE a.singleton
    LOOP
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE kaname.resource_reconcile_attempt,
            kaname.binding_expiry_attempt TO %I', actor.rolname);
    END LOOP;
END
$roles$;

-- Both generations of readers call the existing due function. An outstanding
-- claim remains invisible to a previous binary until the lease expires.
CREATE OR REPLACE FUNCTION kaname.resource_reconcile_is_due_v1(p_event_id bigint) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $due$
DECLARE invoker oid;
BEGIN
 SELECT r.oid INTO STRICT invoker FROM pg_catalog.pg_roles r
 WHERE r.rolname=coalesce(nullif(current_setting('role'),'none'),session_user);
 IF NOT has_table_privilege(invoker,'kaname.resource_reconcile_outbox'::regclass,'SELECT') THEN
  RAISE EXCEPTION 'reconcile event reader required' USING ERRCODE='42501';END IF;
 RETURN NOT EXISTS(SELECT 1 FROM kaname.resource_reconcile_event_defer d
  WHERE d.event_id=p_event_id AND d.ready_at>statement_timestamp())
 AND NOT EXISTS(SELECT FROM kaname.resource_reconcile_attempt a WHERE a.event_id=p_event_id
    AND (a.lease_until>statement_timestamp() OR a.available_at>statement_timestamp()));
END;
$due$;

-- A pre-upgrade worker may already have read the event. It cannot retire
-- another worker's in-flight event or advance its failure counter. Current
-- ACKs end the attempt under the same outbox row lock before this update.
CREATE FUNCTION kaname._resource_reconcile_attempt_guard_v1() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
BEGIN
    IF EXISTS(SELECT FROM kaname.resource_reconcile_attempt
              WHERE event_id=OLD.id AND lease_until>clock_timestamp()) THEN
        RAISE EXCEPTION 'reconcile event is leased' USING ERRCODE='55P03';
    END IF;
    RETURN NEW;
END
$guard$;
REVOKE ALL ON FUNCTION kaname._resource_reconcile_attempt_guard_v1() FROM PUBLIC;
CREATE TRIGGER resource_reconcile_attempt_guard
    BEFORE UPDATE OF sent_at,attempt_count,last_error ON kaname.resource_reconcile_outbox
    FOR EACH ROW EXECUTE FUNCTION kaname._resource_reconcile_attempt_guard_v1();
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.resource_reconcile_is_due_v1(p_event_id bigint) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $due$
DECLARE invoker oid;
BEGIN
 SELECT r.oid INTO STRICT invoker FROM pg_catalog.pg_roles r
 WHERE r.rolname=coalesce(nullif(current_setting('role'),'none'),session_user);
 IF NOT has_table_privilege(invoker,'kaname.resource_reconcile_outbox'::regclass,'SELECT') THEN
  RAISE EXCEPTION 'reconcile event reader required' USING ERRCODE='42501';END IF;
 RETURN NOT EXISTS(SELECT 1 FROM kaname.resource_reconcile_event_defer d
  WHERE d.event_id=p_event_id AND d.ready_at>statement_timestamp());
END;
$due$;
-- +goose StatementEnd
DROP TRIGGER resource_reconcile_attempt_guard ON kaname.resource_reconcile_outbox;
DROP FUNCTION kaname._resource_reconcile_attempt_guard_v1();
DROP TABLE kaname.binding_expiry_attempt;
DROP TABLE kaname.resource_reconcile_attempt;
