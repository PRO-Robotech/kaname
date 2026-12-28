-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1262
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
-- One short transaction per schedule, no leader connection. Rows with a
-- finished generation stay as receipts until the binding leaves the inventory.
CREATE TABLE kaname.binding_reconcile_schedule (
    kind text PRIMARY KEY,
    started_at timestamptz,
    pass_id uuid,
    size bigint NOT NULL DEFAULT 0,
    trigger_name text,
    finished_at timestamptz
);
INSERT INTO kaname.binding_reconcile_schedule(kind) VALUES ('sweep'), ('converge');

CREATE TABLE kaname.binding_reconcile_work (
    binding_id text PRIMARY KEY,
    requested bigint NOT NULL DEFAULT 1,
    completed bigint NOT NULL DEFAULT 0,
    queued_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    available_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    last_event bigint,
    lease_token uuid,
    lease_until timestamptz,
    holder text,
    claimed_at timestamptz,
    pass_id uuid,
    pass_result text,
    pass_attempts integer NOT NULL DEFAULT 0,
    failures integer NOT NULL DEFAULT 0,
    last_success_at timestamptz,
    last_worker text,
    successes bigint NOT NULL DEFAULT 0,
    recoveries bigint NOT NULL DEFAULT 0,
    CONSTRAINT binding_reconcile_progress CHECK (completed >= 0 AND requested >= completed),
    CONSTRAINT binding_reconcile_owner CHECK (
       (lease_token IS NULL AND lease_until IS NULL AND holder IS NULL)
       OR (lease_token IS NOT NULL AND lease_until IS NOT NULL AND holder IS NOT NULL AND completed < requested)
    )
);
CREATE INDEX binding_reconcile_due ON kaname.binding_reconcile_work (available_at, queued_at, binding_id)
    WHERE completed < requested;
CREATE INDEX binding_reconcile_pass ON kaname.binding_reconcile_work (pass_id, pass_result)
    WHERE pass_id IS NOT NULL;

-- Fresh installations use the normal runtime table grant. An already
-- enrolled runtime must also be able to consume work immediately on upgrade.
-- +goose StatementBegin
DO $work$
DECLARE actor record;
BEGIN
    FOR actor IN SELECT r.rolname FROM pg_catalog.pg_roles r
        JOIN kaname.authority_role_actor_login a ON r.oid=a.runtime_oid AND r.rolname=a.runtime_name
        WHERE a.singleton
    LOOP
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE kaname.binding_reconcile_work TO %I', actor.rolname);
        EXECUTE format('GRANT SELECT, UPDATE ON TABLE kaname.binding_reconcile_schedule TO %I', actor.rolname);
    END LOOP;
END
$work$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE kaname.binding_reconcile_work;
DROP TABLE kaname.binding_reconcile_schedule;
