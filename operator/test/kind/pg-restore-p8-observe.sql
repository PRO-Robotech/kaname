-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Used only on the disposable fresh-cluster logical restore, before the API
-- can start. The observer follows the statement trigger in binding-window.py.
BEGIN;
SET LOCAL lock_timeout='5s';
CREATE SCHEMA kind_restore_p8;
COMMENT ON SCHEMA kind_restore_p8 IS 'Kaname Kind fresh-cluster logical restore P8 observer';
REVOKE ALL ON SCHEMA kind_restore_p8 FROM PUBLIC;

CREATE TABLE kind_restore_p8.plan (
    singleton boolean PRIMARY KEY CHECK (singleton),
    activated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    restored_pass_id uuid,
    pass_id uuid,
    started_at timestamptz,
    planned_at timestamptz,
    trigger_name text,
    expected jsonb
);
INSERT INTO kind_restore_p8.plan(singleton,restored_pass_id)
SELECT true,pass_id FROM kaname.binding_reconcile_schedule WHERE kind='converge';

CREATE FUNCTION kind_restore_p8.store_plan(
    planned_pass uuid, planned_start timestamptz, planned_trigger text, obligations jsonb
) RETURNS void LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $store$
    UPDATE kind_restore_p8.plan SET pass_id=planned_pass,started_at=planned_start,
        planned_at=statement_timestamp(),trigger_name=planned_trigger,expected=obligations
    WHERE singleton AND pass_id IS NULL AND planned_pass IS DISTINCT FROM restored_pass_id
        AND planned_start>activated_at
$store$;

CREATE FUNCTION kind_restore_p8.capture_plan()
RETURNS trigger LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $capture$
DECLARE
    planned_pass uuid;
    planned_start timestamptz;
    planned_trigger text;
    obligations jsonb;
BEGIN
    -- The planner creates the schedule and INSERTs into the queue in the same
    -- transaction. Ordinary sweep and event INSERTs cannot select this row.
    SELECT s.pass_id,s.started_at,s.trigger_name INTO planned_pass,planned_start,planned_trigger
    FROM kaname.binding_reconcile_schedule s
    CROSS JOIN kind_restore_p8.plan p
    WHERE s.kind='converge' AND s.pass_id IS NOT NULL AND s.finished_at IS NULL
        AND s.xmin=pg_current_xact_id_if_assigned()::xid
        AND p.pass_id IS NULL AND s.pass_id IS DISTINCT FROM p.restored_pass_id
        AND s.started_at>p.activated_at;
    IF FOUND THEN
        -- Read the complete source population under the planner's statement
        -- snapshot before the queue INSERT can write its first row. For each
        -- ID the contract requires the next generation, including new rows.
        SELECT coalesce(jsonb_object_agg(b.id,coalesce(w.requested,0)+1),'{}'::jsonb)
        INTO obligations
        FROM kaname.access_bindings b
        LEFT JOIN kaname.binding_reconcile_work w ON w.binding_id=b.id
        WHERE b.status='ACTIVE';
        PERFORM kind_restore_p8.store_plan(planned_pass,planned_start,planned_trigger,obligations);
    END IF;
    RETURN NULL;
END
$capture$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA kind_restore_p8 FROM PUBLIC;
CREATE TRIGGER kind_restore_p8 BEFORE INSERT ON kaname.binding_reconcile_work
FOR EACH STATEMENT EXECUTE FUNCTION kind_restore_p8.capture_plan();
COMMIT;
