-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
-- The first distributed consumer had no generation receipt. Its UPDATE
-- names lease_token but never lease_generation. PostgreSQL fires an UPDATE
-- OF trigger even when a takeover sets the same generation again. Stamp
-- that exact token first, then skip only incompatible claim/renew/ACKs.
-- Returning no rows is the old consumer's ordinary "no work" path.
ALTER TABLE kaname.binding_reconcile_work ADD COLUMN fenced_token uuid;
UPDATE kaname.binding_reconcile_work SET fenced_token=lease_token WHERE lease_generation IS NOT NULL;

-- +goose StatementBegin
CREATE FUNCTION kaname._binding_stamp_generation_v1() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $stamp$
BEGIN
    NEW.fenced_token:=NEW.lease_token;
    RETURN NEW;
END
$stamp$;

CREATE FUNCTION kaname._binding_check_generation_v1() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $check$
BEGIN
    IF NEW.lease_token IS DISTINCT FROM NEW.fenced_token
       OR (NEW.lease_token IS NULL AND OLD.lease_token IS NOT NULL AND OLD.lease_generation IS NULL)
       OR (NEW.lease_token IS NOT NULL AND NEW.lease_generation IS NULL) THEN
        RETURN NULL;
    END IF;
    RETURN NEW;
END
$check$;

-- An older consumer may have read an event before another pod claimed it.
-- The defer function locks the outbox row first, the same order as claim.
CREATE FUNCTION kaname._resource_guard_legacy_defer_v1() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
BEGIN
    IF EXISTS(SELECT FROM kaname.resource_reconcile_attempt
              WHERE event_id=NEW.event_id AND lease_until>clock_timestamp()) THEN
        RAISE EXCEPTION 'reconcile event is leased' USING ERRCODE='55P03';
    END IF;
    RETURN NEW;
END
$guard$;

REVOKE ALL ON FUNCTION kaname._binding_stamp_generation_v1() FROM PUBLIC;
REVOKE ALL ON FUNCTION kaname._binding_check_generation_v1() FROM PUBLIC;
REVOKE ALL ON FUNCTION kaname._resource_guard_legacy_defer_v1() FROM PUBLIC;
CREATE TRIGGER binding_01_stamp_generation BEFORE UPDATE OF lease_generation ON kaname.binding_reconcile_work
    FOR EACH ROW EXECUTE FUNCTION kaname._binding_stamp_generation_v1();
CREATE TRIGGER binding_02_check_generation BEFORE UPDATE OF lease_token,lease_until ON kaname.binding_reconcile_work
    FOR EACH ROW EXECUTE FUNCTION kaname._binding_check_generation_v1();
CREATE TRIGGER resource_guard_legacy_defer BEFORE INSERT OR UPDATE ON kaname.resource_reconcile_event_defer
    FOR EACH ROW EXECUTE FUNCTION kaname._resource_guard_legacy_defer_v1();

-- A running pass inherited from before the census migration cannot be
-- certified retroactively. Make every unwitnessed member due again. Preserve
-- claim ownership and newer work. The next ACK must cover the new boundary.
WITH resumed AS (
    UPDATE kaname.binding_reconcile_work w SET requested=w.requested+1,
        pass_result=NULL, pass_attempts=0, available_at=least(statement_timestamp(),w.available_at)
    FROM kaname.binding_reconcile_census c,kaname.binding_reconcile_schedule s
    WHERE s.kind='converge' AND s.finished_at IS NULL AND w.pass_id=s.pass_id
      AND c.pass_id=s.pass_id AND c.binding_id=w.binding_id AND c.generation IS NULL
    RETURNING w.binding_id,w.pass_id,w.requested
)
UPDATE kaname.binding_reconcile_census c SET generation=r.requested,result=NULL,
    observed_generation=NULL,finished_at=NULL
FROM resumed r WHERE c.pass_id=r.pass_id AND c.binding_id=r.binding_id;
-- +goose StatementEnd

-- +goose Down
DROP TRIGGER resource_guard_legacy_defer ON kaname.resource_reconcile_event_defer;
DROP FUNCTION kaname._resource_guard_legacy_defer_v1();
DROP TRIGGER binding_02_check_generation ON kaname.binding_reconcile_work;
DROP TRIGGER binding_01_stamp_generation ON kaname.binding_reconcile_work;
DROP FUNCTION kaname._binding_check_generation_v1();
DROP FUNCTION kaname._binding_stamp_generation_v1();
ALTER TABLE kaname.binding_reconcile_work DROP COLUMN fenced_token;
