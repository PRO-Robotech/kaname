-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка #1248, `docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md`.
-- OH-08, OH-12, OH-18.

-- +goose Up
-- Existing sessions have no evidence of an operation scope. NULL must not
-- acquire the meaning "global" either during migration or during a read.
ALTER TABLE kaname.human_sessions
    ADD COLUMN operation_scope text,
    ADD COLUMN operation_account_id text,
    ADD COLUMN operation_account_generation uuid;

-- Scope is an assertion by the session issuer. It may be withdrawn, never
-- broadened or moved to another user, account or account generation.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_bind_session() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_RELID <> 'kaname.human_sessions'::regclass THEN
        RAISE EXCEPTION 'unsupported operation session source';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        -- A session with no scope carries no operation rights. Its person
        -- is still constrained by the existing token-family foreign key.
        IF NEW.id IS DISTINCT FROM OLD.id OR
            (OLD.operation_scope IS NOT NULL AND NEW.user_id IS DISTINCT FROM OLD.user_id) THEN
            RAISE EXCEPTION 'operation session identity is immutable' USING ERRCODE = '23001';
        END IF;
        IF NEW.operation_scope IS NULL THEN
            NEW.operation_account_id := NULL;
            NEW.operation_account_generation := NULL;
            RETURN NEW;
        END IF;
        IF (NEW.operation_scope, NEW.operation_account_id, NEW.operation_account_generation)
            IS DISTINCT FROM (OLD.operation_scope, OLD.operation_account_id, OLD.operation_account_generation) THEN
            RAISE EXCEPTION 'operation session scope is immutable' USING ERRCODE = '23001';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.operation_account_generation IS NOT NULL THEN
        RAISE EXCEPTION 'server assigns the operation account generation' USING ERRCODE = '23001';
    END IF;
    IF (NEW.operation_scope IS NULL OR NEW.operation_scope = 'global') AND NEW.operation_account_id IS NULL THEN
        RETURN NEW;
    END IF;
    IF NEW.operation_scope = 'account' AND NEW.operation_account_id IS NOT NULL THEN
        SELECT g.generation INTO NEW.operation_account_generation
          FROM ONLY kaname.operation_live_instances g
          JOIN ONLY kaname.accounts a ON a.id = g.object_id
         WHERE g.object_type = 'iam.account' AND a.id = NEW.operation_account_id
           AND (a.owner_user_id = NEW.user_id OR EXISTS (
               SELECT FROM ONLY kaname.memberships m
                WHERE m.user_id = NEW.user_id AND m.account_id = a.id AND m.state = 'ACTIVE'));
        IF FOUND THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'operation session scope is unconfirmed' USING ERRCODE = '23001';
END $$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION kaname.operation_bind_session() FROM PUBLIC;
CREATE TRIGGER operation_session_insert BEFORE INSERT ON kaname.human_sessions
    FOR EACH ROW EXECUTE FUNCTION kaname.operation_bind_session();
CREATE TRIGGER operation_session_update BEFORE UPDATE OF id, user_id, operation_scope,
    operation_account_id, operation_account_generation ON kaname.human_sessions
    FOR EACH ROW EXECUTE FUNCTION kaname.operation_bind_session();
ALTER TABLE kaname.human_sessions ENABLE ALWAYS TRIGGER operation_session_insert;
ALTER TABLE kaname.human_sessions ENABLE ALWAYS TRIGGER operation_session_update;

-- Only compare the opaque evidence. No direct read grant on the instance
-- registry is needed by the service or by the login lane.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_instance_matches(kind text, target text, expected uuid)
RETURNS boolean LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM ONLY kaname.operation_live_instances g
         WHERE g.object_type = kind AND g.object_id = target AND g.generation = expected);
$$;
-- +goose StatementEnd

-- Both entry paths use this live decision. A forwarded session is checked by
-- its authenticated identity. A direct credential must also match its family.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_live_session(person text, session_record text, family text)
RETURNS TABLE (session_id text, scope_mode text, account_id text, generation uuid)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    SELECT s.id, s.operation_scope, s.operation_account_id, s.operation_account_generation
      FROM ONLY kaname.human_sessions s
      JOIN ONLY kaname.users u ON u.id = s.user_id AND u.invite_status = 'ACTIVE'
     WHERE s.user_id = person AND s.ended_at IS NULL AND s.expires_at > statement_timestamp()
       AND (session_record IS NOT NULL OR family IS NOT NULL)
       AND (session_record IS NULL OR s.id = session_record)
       AND (family IS NULL OR EXISTS (
            SELECT FROM ONLY kaname.token_families f
             WHERE f.id = family AND f.user_id = person AND f.session_id = s.id
               AND f.live AND f.revoked_at IS NULL))
       AND ((s.operation_scope = 'global' AND s.operation_account_id IS NULL
             AND s.operation_account_generation IS NULL)
         OR (s.operation_scope = 'account' AND EXISTS (
             SELECT FROM ONLY kaname.accounts a WHERE a.id = s.operation_account_id
                AND kaname.operation_instance_matches('iam.account', a.id, s.operation_account_generation)
                AND (a.owner_user_id = person OR EXISTS (
                    SELECT FROM ONLY kaname.memberships m
                     WHERE m.user_id = person AND m.account_id = a.id AND m.state = 'ACTIVE')))));
$$;
-- +goose StatementEnd

-- +goose Down
-- Dropping an active restriction would allow a later deployment to treat a
-- restricted session as an unrestricted one.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname.human_sessions
                WHERE operation_scope = 'account' AND ended_at IS NULL AND expires_at > statement_timestamp()) THEN
        RAISE EXCEPTION 'end account-bound sessions before removing their operation scopes';
    END IF;
END $$;
-- +goose StatementEnd
DROP FUNCTION kaname.operation_live_session(text, text, text);
DROP FUNCTION kaname.operation_instance_matches(text, text, uuid);
DROP TRIGGER operation_session_update ON kaname.human_sessions;
DROP TRIGGER operation_session_insert ON kaname.human_sessions;
DROP FUNCTION kaname.operation_bind_session();
ALTER TABLE kaname.human_sessions
    DROP COLUMN operation_account_generation,
    DROP COLUMN operation_account_id,
    DROP COLUMN operation_scope;
