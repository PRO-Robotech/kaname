-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

BEGIN;
SET LOCAL lock_timeout='5s';
DO $cleanup$
DECLARE
    observer regnamespace := to_regnamespace('kind_restore_p8');
    trigger_function oid;
BEGIN
    SELECT tgfoid INTO trigger_function FROM pg_catalog.pg_trigger
    WHERE tgrelid='kaname.binding_reconcile_work'::regclass AND tgname='kind_restore_p8';
    IF observer IS NULL AND trigger_function IS NULL THEN
        RETURN;
    END IF;
    IF obj_description(observer::oid, 'pg_namespace') IS DISTINCT FROM
        'Kaname Kind fresh-cluster logical restore P8 observer'
        OR trigger_function IS DISTINCT FROM to_regprocedure('kind_restore_p8.capture_plan()')::oid THEN
        RAISE EXCEPTION 'Unexpected Kind restore P8 observer objects';
    END IF;

    DROP TRIGGER kind_restore_p8 ON kaname.binding_reconcile_work;
    DROP FUNCTION kind_restore_p8.capture_plan();
    DROP FUNCTION kind_restore_p8.store_plan(uuid,timestamptz,text,jsonb);
    DROP TABLE kind_restore_p8.plan;
    DROP SCHEMA kind_restore_p8;

    IF to_regnamespace('kind_restore_p8') IS NOT NULL OR EXISTS (
        SELECT FROM pg_catalog.pg_trigger
        WHERE tgrelid='kaname.binding_reconcile_work'::regclass AND tgname='kind_restore_p8'
    ) THEN
        RAISE EXCEPTION 'Kind restore P8 observer cleanup is incomplete';
    END IF;
END
$cleanup$;
COMMIT;
