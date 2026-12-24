-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md
-- PRO-Robotech/kaname#1248, PRO-Robotech/kaname#1197

-- +goose Up
-- The existing creation trigger consumes the one-use writer proof only
-- after checking the actual row and its full ancestry. Guard precisely that
-- transition. Enrolled writers need no new rights over users or operations.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_creation_login() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    command jsonb;
    sid text;
    issuance text;
    checked_at timestamptz;
BEGIN
    IF TG_RELID <> 'kaname.operation_admissions'::regclass OR TG_OP <> 'UPDATE'
       OR TG_NAME NOT IN ('operation_creation_hold','operation_creation_finish') THEN
        RAISE EXCEPTION 'Invalid creation admission source' USING ERRCODE='42501';
    END IF;
    command := nullif(current_setting('kaname.operation_creation',true),'')::jsonb;
    sid := command->>'session';
    issuance := coalesce(command->>'issuance','');
    IF OLD.principal_type <> 'user' OR OLD.account_id IS NULL OR OLD.write_proof IS NULL
       OR (OLD.operation_id,OLD.principal_type,OLD.principal_id,OLD.target_type,OLD.write_proof)
          IS DISTINCT FROM (command->>'operation_id',command->>'principal_type',command->>'principal_id',
                            command->>'target_type',sha256(convert_to(command->>'proof','UTF8')))
       OR (NEW.operation_id,NEW.principal_type,NEW.principal_id,NEW.target_type,NEW.target_id,
           NEW.account_id,NEW.account_generation,NEW.execution_login)
          IS DISTINCT FROM (OLD.operation_id,OLD.principal_type,OLD.principal_id,OLD.target_type,OLD.target_id,
                            OLD.account_id,OLD.account_generation,OLD.execution_login)
       OR NEW.write_proof IS NOT NULL OR nullif(sid,'') IS NULL THEN
        RAISE EXCEPTION 'Missing creation login' USING ERRCODE='42501',CONSTRAINT='operation_creation_login';
    END IF;
    IF TG_NAME='operation_creation_hold' THEN
        BEGIN
            IF kaname.operation_hold_login(
                OLD.operation_id,OLD.principal_id,sid,issuance,OLD.account_id) IS NOT TRUE THEN
                RAISE EXCEPTION 'Changed creation login' USING ERRCODE='42501',CONSTRAINT='operation_creation_login';
            END IF;
        EXCEPTION WHEN lock_not_available THEN
            -- An in-flight revocation has no committed outcome yet. Abort
            -- the whole attempt so the prepared writer takes a new snapshot.
            RAISE EXCEPTION 'Concurrent creation login change' USING ERRCODE='40001';
        END;
    END IF;
    -- The hold is NOWAIT. Re-read on a new RC snapshot after acquiring it,
    -- and recheck at commit after audit, outbox and any other writer work.
    -- The statement timestamp alone cannot bound the lifetime of a login.
    checked_at := clock_timestamp();
    IF OLD.execution_login IS DISTINCT FROM kaname.operation_session_stamp(
           OLD.operation_id,OLD.principal_id,sid,issuance,OLD.account_id)
       OR NOT EXISTS (SELECT FROM ONLY kaname.human_sessions s
                      WHERE s.id=sid AND s.user_id=OLD.principal_id AND s.expires_at>checked_at)
       OR (issuance<>'' AND NOT EXISTS (SELECT FROM ONLY kaname.access_tokens t
                                         WHERE t.jti=issuance AND t.expires_at>checked_at)) THEN
        RAISE EXCEPTION 'Changed creation login' USING ERRCODE='42501',CONSTRAINT='operation_creation_login';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.operation_creation_login() FROM PUBLIC;

CREATE TRIGGER operation_creation_hold AFTER UPDATE OF target_generation ON kaname.operation_admissions
    FOR EACH ROW WHEN (OLD.proposed AND OLD.target_generation IS NULL AND NEW.target_generation IS NOT NULL
        AND OLD.execution_login IS NOT NULL AND OLD.target_type IN ('iam.project','iam.group','iam.serviceAccount'))
    EXECUTE FUNCTION kaname.operation_creation_login();
ALTER TABLE kaname.operation_admissions ENABLE ALWAYS TRIGGER operation_creation_hold;

CREATE CONSTRAINT TRIGGER operation_creation_finish AFTER UPDATE OF target_generation ON kaname.operation_admissions
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW WHEN (OLD.proposed AND OLD.target_generation IS NULL AND NEW.target_generation IS NOT NULL
        AND OLD.execution_login IS NOT NULL AND OLD.target_type IN ('iam.project','iam.group','iam.serviceAccount'))
    EXECUTE FUNCTION kaname.operation_creation_login();
ALTER TABLE kaname.operation_admissions ENABLE ALWAYS TRIGGER operation_creation_finish;

-- +goose Down
DROP TRIGGER operation_creation_finish ON kaname.operation_admissions;
DROP TRIGGER operation_creation_hold ON kaname.operation_admissions;
DROP FUNCTION kaname.operation_creation_login();
