-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md
-- PRO-Robotech/kaname#1248, PRO-Robotech/kaname#1197

-- +goose Up
SELECT kaname.authority_protocol_drain();
LOCK TABLE kaname.memberships, kaname.human_sessions IN SHARE ROW EXCLUSIVE MODE;

-- membership_mirror_id is deterministic. A fresh insertion of the same
-- (account,user) must never restore the former incarnation's authority.
-- The private schema keeps runtime table grants away from this witness.
CREATE TABLE kaname_history.membership_instances (
    account_id text NOT NULL,
    user_id text NOT NULL,
    membership_id text NOT NULL,
    generation uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),
    PRIMARY KEY (account_id,user_id),
    UNIQUE (generation)
);
-- +goose StatementBegin
DO $acl$
DECLARE grantee name;
BEGIN
    REVOKE ALL ON TABLE kaname_history.membership_instances FROM PUBLIC;
    FOR grantee IN
        SELECT DISTINCT roles.rolname
        FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) acl
        JOIN pg_catalog.pg_roles roles ON roles.oid = acl.grantee
        WHERE c.oid = 'kaname_history.membership_instances'::regclass
          AND roles.oid <> c.relowner
    LOOP
        EXECUTE pg_catalog.format('REVOKE ALL ON TABLE kaname_history.membership_instances FROM %I', grantee);
    END LOOP;
END
$acl$;
-- +goose StatementEnd

INSERT INTO kaname_history.membership_instances(account_id,user_id,membership_id)
SELECT account_id,user_id,id FROM ONLY kaname.memberships;

-- A suspension is a separate restriction, never an invitation state.
-- Absence means that the pair has never been suspended. In particular,
-- a direct grant does not require the recipient to join the account.
-- No cascading FK: a removed pair retains its revision and any restriction
-- until a new grant review for the current incarnation explicitly lifts it.
CREATE TABLE kaname_history.membership_access (
    account_id text NOT NULL,
    user_id text NOT NULL,
    membership_id text NOT NULL,
    incarnation uuid NOT NULL,
    admission uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),
    suspended boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision>0),
    reason text NOT NULL CHECK (reason=CASE WHEN suspended THEN 'ABUSE' ELSE 'ABUSE_RESOLVED' END),
    confirmed_at timestamptz NOT NULL,
    operation_id text NOT NULL CHECK (operation_id<>''),
    PRIMARY KEY (account_id,user_id),
    UNIQUE (admission)
);
-- +goose StatementBegin
DO $acl$
DECLARE grantee name;
BEGIN
    REVOKE ALL ON TABLE kaname_history.membership_access FROM PUBLIC;
    FOR grantee IN
        SELECT DISTINCT roles.rolname
        FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) acl
        JOIN pg_catalog.pg_roles roles ON roles.oid = acl.grantee
        WHERE c.oid = 'kaname_history.membership_access'::regclass
          AND roles.oid <> c.relowner
    LOOP
        EXECUTE pg_catalog.format('REVOKE ALL ON TABLE kaname_history.membership_access FROM %I', grantee);
    END LOOP;
END
$acl$;
-- +goose StatementEnd

-- The runtime can answer the narrow question about a tenant path. It
-- cannot read the reason, the operation, or the admission generation.
-- +goose StatementBegin
CREATE FUNCTION kaname.membership_access_allowed(p_account text,p_subject text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT NOT EXISTS (SELECT FROM ONLY kaname_history.membership_access s
        WHERE s.account_id=p_account AND s.user_id=p_subject AND s.suspended);
$$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION kaname.membership_access_allowed(text,text) TO PUBLIC;

-- Keep only live pairs. A later invitation gets an independent UUID.
-- Accepting a pending invitation preserves its generation.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.track_membership() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_RELID <> 'kaname.memberships'::regclass THEN
        RAISE EXCEPTION 'Invalid membership source' USING ERRCODE='42501';
    END IF;
    IF TG_OP='TRUNCATE' THEN
        DELETE FROM ONLY kaname_history.membership_instances;
        RETURN NULL;
    END IF;
    IF TG_OP='UPDATE' AND (OLD.id,OLD.account_id,OLD.user_id) IS NOT DISTINCT FROM
        (NEW.id,NEW.account_id,NEW.user_id) AND NOT (OLD.state='ACTIVE' AND NEW.state='PENDING') THEN
        RETURN NULL;
    END IF;
    IF TG_OP IN ('UPDATE','DELETE') THEN
        DELETE FROM ONLY kaname_history.membership_instances
         WHERE account_id=OLD.account_id AND user_id=OLD.user_id AND membership_id=OLD.id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Missing membership generation' USING ERRCODE='55000';
        END IF;
    END IF;
    IF TG_OP IN ('UPDATE','INSERT') THEN
        INSERT INTO kaname_history.membership_instances(account_id,user_id,membership_id)
        VALUES(NEW.account_id,NEW.user_id,NEW.id);
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname_history.track_membership() FROM PUBLIC;
CREATE TRIGGER membership_instance_changed
    AFTER INSERT OR DELETE OR UPDATE OF id,user_id,account_id,state ON kaname.memberships
    FOR EACH ROW EXECUTE FUNCTION kaname_history.track_membership();
CREATE TRIGGER membership_instances_truncated AFTER TRUNCATE ON kaname.memberships
    FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.track_membership();
ALTER TABLE kaname.memberships ENABLE ALWAYS TRIGGER membership_instance_changed;
ALTER TABLE kaname.memberships ENABLE ALWAYS TRIGGER membership_instances_truncated;

-- Account owners also have a structural admission without a membership
-- row. Record which basis the issuer could actually confirm.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.login_basis(account_key text, person text)
RETURNS uuid LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT CASE WHEN a.owner_user_id=person THEN g.generation
                WHEN s.suspended THEN NULL
                WHEN s.incarnation=i.generation THEN s.admission
                ELSE i.generation END
      FROM ONLY kaname.accounts a
      JOIN ONLY kaname.operation_live_instances g ON g.object_type='iam.account' AND g.object_id=a.id
      LEFT JOIN ONLY kaname.memberships m ON m.account_id=a.id AND m.user_id=person AND m.state='ACTIVE'
      LEFT JOIN ONLY kaname_history.membership_instances i
        ON i.account_id=m.account_id AND i.user_id=m.user_id AND i.membership_id=m.id
      LEFT JOIN ONLY kaname_history.membership_access s ON s.account_id=a.id AND s.user_id=person
     WHERE a.id=account_key;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname_history.login_basis(text,text) FROM PUBLIC;

ALTER TABLE kaname.human_sessions ADD COLUMN operation_membership_generation uuid;

-- This runs after the immutable account assignment on insert. A later
-- update may retire a scope but may never refresh the stored witness.
-- +goose StatementBegin
CREATE FUNCTION kaname.bind_membership_generation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_RELID <> 'kaname.human_sessions'::regclass THEN
        RAISE EXCEPTION 'Invalid session source' USING ERRCODE='42501';
    END IF;
    IF TG_OP='UPDATE' THEN
        IF NEW.operation_membership_generation IS DISTINCT FROM OLD.operation_membership_generation THEN
            RAISE EXCEPTION 'Session membership generation is immutable' USING ERRCODE='23001';
        END IF;
        IF NEW.operation_scope IS NULL THEN NEW.operation_membership_generation:=NULL; END IF;
        RETURN NEW;
    END IF;
    IF NEW.operation_membership_generation IS NOT NULL THEN
        RAISE EXCEPTION 'Server assigns the session membership generation' USING ERRCODE='23001';
    END IF;
    IF NEW.operation_scope='account' THEN
        NEW.operation_membership_generation:=kaname_history.login_basis(NEW.operation_account_id,NEW.user_id);
        IF NEW.operation_membership_generation IS NULL THEN
            RAISE EXCEPTION 'Missing admission basis for session' USING ERRCODE='23001';
        END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.bind_membership_generation() FROM PUBLIC;
CREATE TRIGGER operation_session_membership
    BEFORE INSERT OR UPDATE OF operation_membership_generation,operation_scope ON kaname.human_sessions
    FOR EACH ROW EXECUTE FUNCTION kaname.bind_membership_generation();
ALTER TABLE kaname.human_sessions ENABLE ALWAYS TRIGGER operation_session_membership;

-- An invoker can compare only a witness already held by the session.
-- Account suspension uses its own control path and stays independent.
-- +goose StatementBegin
CREATE FUNCTION kaname.membership_generation_matches(account_key text, person text, expected uuid)
RETURNS boolean LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT coalesce(kaname_history.login_basis(account_key,person)=expected,false);
$$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION kaname.membership_generation_matches(text,text,uuid) TO PUBLIC;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.operation_live_session(person text, session_record text, family text)
RETURNS TABLE (session_id text, scope_mode text, account_id text, generation uuid)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    SELECT s.id, s.operation_scope, s.operation_account_id, s.operation_account_generation
      FROM ONLY kaname.human_sessions s
      JOIN ONLY kaname.users u ON u.id = s.user_id AND u.invite_status = 'ACTIVE'
     WHERE s.user_id = person AND s.ended_at IS NULL AND s.expires_at > statement_timestamp()
       AND NOT EXISTS (SELECT FROM ONLY kaname.user_token_revocations cutoff
                        WHERE cutoff.user_id=s.user_id AND cutoff.revoke_before>=s.authenticated_at)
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
                AND kaname.membership_generation_matches(a.id,person,s.operation_membership_generation)
                AND kaname.operation_instance_matches('iam.account', a.id, s.operation_account_generation)
                AND (a.owner_user_id = person OR EXISTS (
                    SELECT FROM ONLY kaname.memberships m
                     WHERE m.user_id = person AND m.account_id = a.id AND m.state = 'ACTIVE')))));
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname_history.binding(kind text, target text, observer_id text)
RETURNS jsonb LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT jsonb_build_object(
        'type',kind,'id',target,'generation',t.generation,
        'account',t.account_id,'account_generation',t.account_generation,
        'project',t.project_id,'project_generation',t.project_generation,
        'subject',u.id,'subject_generation',g.generation,
        'membership',CASE WHEN a.owner_user_id IS DISTINCT FROM u.id THEN m.id END)
        || CASE WHEN a.owner_user_id IS DISTINCT FROM u.id AND i.generation IS NOT NULL
                THEN jsonb_build_object('membership_generation',kaname_history.login_basis(a.id,u.id))
                ELSE '{}'::jsonb END
      FROM kaname.operation_live_target(kind,target) t
      JOIN ONLY kaname.users u ON u.id = observer_id AND u.invite_status = 'ACTIVE'
      JOIN ONLY kaname.operation_live_instances g ON g.object_type='iam.user' AND g.object_id=u.id
      LEFT JOIN ONLY kaname.accounts a ON a.id=t.account_id
      LEFT JOIN ONLY kaname.memberships m ON m.account_id=t.account_id AND m.user_id=u.id AND m.state='ACTIVE'
      LEFT JOIN ONLY kaname_history.membership_instances i
        ON i.account_id=m.account_id AND i.user_id=m.user_id AND i.membership_id=m.id
     WHERE t.account_id IS NULL OR a.owner_user_id=u.id OR
           (i.generation IS NOT NULL AND kaname.membership_access_allowed(a.id,u.id));
$$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
LOCK TABLE kaname.memberships, kaname.human_sessions, kaname_history.grants IN SHARE ROW EXCLUSIVE MODE;
-- Never let rollback broaden a scope or revive an earlier delegation.
-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname_history.membership_access WHERE suspended) THEN
        RAISE EXCEPTION 'Cannot drop a membership restriction' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT FROM ONLY kaname.human_sessions WHERE operation_scope='account'
                    AND ended_at IS NULL AND expires_at>statement_timestamp())
       OR EXISTS (SELECT FROM ONLY kaname_history.grants WHERE revoked_at IS NULL
                    AND expires_at>statement_timestamp() AND binding->>'membership' IS NOT NULL) THEN
        RAISE EXCEPTION 'Retire scoped sessions and outstanding membership history grants before downgrade' USING ERRCODE='55000';
    END IF;
END
$guard$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname_history.binding(kind text, target text, observer_id text)
RETURNS jsonb LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT jsonb_build_object(
        'type',kind,'id',target,'generation',t.generation,
        'account',t.account_id,'account_generation',t.account_generation,
        'project',t.project_id,'project_generation',t.project_generation,
        'subject',u.id,'subject_generation',g.generation,
        'membership',CASE WHEN a.owner_user_id IS DISTINCT FROM u.id THEN m.id END)
      FROM kaname.operation_live_target(kind,target) t
      JOIN ONLY kaname.users u ON u.id = observer_id AND u.invite_status = 'ACTIVE'
      JOIN ONLY kaname.operation_live_instances g ON g.object_type='iam.user' AND g.object_id=u.id
      LEFT JOIN ONLY kaname.accounts a ON a.id=t.account_id
      LEFT JOIN ONLY kaname.memberships m ON m.account_id=t.account_id AND m.user_id=u.id AND m.state='ACTIVE'
     WHERE t.account_id IS NULL OR a.owner_user_id=u.id OR m.id IS NOT NULL;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.operation_live_session(person text, session_record text, family text)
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

DROP FUNCTION kaname.membership_generation_matches(text,text,uuid);
DROP TRIGGER operation_session_membership ON kaname.human_sessions;
DROP FUNCTION kaname.bind_membership_generation();
ALTER TABLE kaname.human_sessions DROP COLUMN operation_membership_generation;
DROP FUNCTION kaname_history.login_basis(text,text);
DROP FUNCTION kaname.membership_access_allowed(text,text);
DROP TABLE kaname_history.membership_access;
DROP TRIGGER membership_instances_truncated ON kaname.memberships;
DROP TRIGGER membership_instance_changed ON kaname.memberships;
DROP FUNCTION kaname_history.track_membership();
DROP TABLE kaname_history.membership_instances;
