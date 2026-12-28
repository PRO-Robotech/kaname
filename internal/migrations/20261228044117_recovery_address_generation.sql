-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
-- +kacho point-of-no-return: recovery must detect a mailbox changed away and back
SET LOCAL lock_timeout = '10s';

-- NULL means no address transition since installation. Existing users and
-- work items require no rewrite. A new generation belongs to the same
-- transaction as the change, even for SQL issued by the previous version.
ALTER TABLE kaname.users ADD COLUMN recovery_address_generation uuid;
-- +goose StatementBegin
CREATE FUNCTION kaname.change_recovery_address_generation_v1() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $change$
BEGIN
    NEW.recovery_address_generation := pg_catalog.gen_random_uuid();
    RETURN NEW;
END
$change$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.change_recovery_address_generation_v1() FROM PUBLIC;
CREATE TRIGGER change_recovery_address_generation
    BEFORE UPDATE OF email ON kaname.users
    FOR EACH ROW WHEN (OLD.email IS DISTINCT FROM NEW.email)
    EXECUTE FUNCTION kaname.change_recovery_address_generation_v1();

-- +goose Down
LOCK TABLE kaname.recovery_dispatch, kaname.users IN ACCESS EXCLUSIVE MODE NOWAIT;
-- +goose StatementBegin
DO $pending$
BEGIN
    IF EXISTS (SELECT FROM kaname.recovery_dispatch) THEN
        RAISE EXCEPTION 'drain recovery requests before removing address generations' USING ERRCODE='55000';
    END IF;
END
$pending$;
-- +goose StatementEnd
DROP TRIGGER change_recovery_address_generation ON kaname.users;
DROP FUNCTION kaname.change_recovery_address_generation_v1();
ALTER TABLE kaname.users DROP COLUMN recovery_address_generation;
