-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SET LOCAL lock_timeout = '10s';

-- The three legacy keys still interoperate with older startup processes.
-- A census marker shares a finished read, never a running repair.
CREATE TABLE kaname.startup_sweep_schedule (
    kind bigint PRIMARY KEY,
    origin jsonb,
    finished_at timestamptz
);
INSERT INTO kaname.startup_sweep_schedule(kind)
VALUES (1330860887), (1330467671), (1330466894); -- OSSW, OMSW, OMPN

-- The durable unit is an absent account/project, not the process that found it.
-- A row remains pending until the installation writer commits the recheck,
-- withdrawal (if needed), outbox and its conditional removal together.
CREATE TABLE kaname.orphan_scope_work (
    resource_type text NOT NULL CHECK (resource_type IN ('account','project')),
    resource_id text NOT NULL,
    generation uuid NOT NULL DEFAULT gen_random_uuid(),
    lease_token uuid,
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
    PRIMARY KEY (resource_type, resource_id)
);
CREATE INDEX orphan_scope_work_due ON kaname.orphan_scope_work(available_at, resource_type, resource_id);

-- +goose StatementBegin
DO $work$
DECLARE actor name; item record;
BEGIN
    SELECT r.rolname INTO actor FROM pg_catalog.pg_roles r
    JOIN kaname.authority_role_actor_login a ON r.oid=a.runtime_oid AND r.rolname=a.runtime_name
    WHERE a.singleton;

    FOR item IN
        SELECT DISTINCT c.oid::regclass AS relation, acl.grantee, r.rolname
        FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) acl
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=acl.grantee
        WHERE c.oid IN ('kaname.startup_sweep_schedule'::regclass, 'kaname.orphan_scope_work'::regclass)
          AND acl.grantee<>c.relowner AND (acl.grantee=0 OR r.rolname IS DISTINCT FROM actor)
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE %s FROM %s CASCADE', item.relation,
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;

    IF actor IS NOT NULL THEN
        EXECUTE format('GRANT SELECT, UPDATE ON TABLE kaname.startup_sweep_schedule TO %I', actor);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE kaname.orphan_scope_work TO %I', actor);
    END IF;
END
$work$;
-- +goose StatementEnd

-- +goose Down
SET LOCAL lock_timeout = '10s';
-- Match the planner's schedule → work order even when it is still running.
LOCK TABLE kaname.startup_sweep_schedule, kaname.orphan_scope_work IN ACCESS EXCLUSIVE MODE;
-- +goose StatementBegin
DO $pending$
BEGIN
    IF EXISTS (SELECT FROM kaname.orphan_scope_work) THEN
        RAISE EXCEPTION 'drain pending scope withdrawals before dropping the queue' USING ERRCODE='55000';
    END IF;
END
$pending$;
-- +goose StatementEnd
DROP TABLE kaname.orphan_scope_work;
DROP TABLE kaname.startup_sweep_schedule;
