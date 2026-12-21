-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Приёмка #1248, `docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md`.
-- OH-03, OH-04, OH-07, OH-08, OH-09, OH-12, OH-15, OH-17.

-- +goose Up
-- The ordinary runtime bootstrap grants DML on application tables in
-- kaname. Keep both delegation and enrollment outside that set.
CREATE SCHEMA kaname_history;
REVOKE ALL ON SCHEMA kaname_history FROM PUBLIC;

-- One named operator has one exact account generation. NULL authorizes
-- global objects only. Enrollment belongs to the schema owner.
CREATE TABLE kaname_history.operators (
    login_oid oid PRIMARY KEY,
    login_name name UNIQUE NOT NULL,
    account_id text,
    account_generation uuid,
    CHECK ((account_id IS NULL) = (account_generation IS NULL))
);
CREATE TABLE kaname_history.grants (
    grant_id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    binding jsonb NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz NOT NULL,
    issued_by name NOT NULL DEFAULT session_user,
    revoked_at timestamptz,
    revoked_by name,
    CHECK (isfinite(expires_at) AND expires_at > issued_at),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);
CREATE UNIQUE INDEX one_live_history_grant ON kaname_history.grants (binding)
    WHERE revoked_at IS NULL;
REVOKE ALL ON ALL TABLES IN SCHEMA kaname_history FROM PUBLIC;

-- The identity, its membership, the resource and its ancestors are one
-- equality key. A changed membership or generation needs a new grant.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.binding(kind text, target text, observer_id text)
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
CREATE FUNCTION kaname_history.authorize_operator(proof jsonb)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM FROM ONLY kaname_history.operators o
      JOIN pg_catalog.pg_roles r ON r.oid=o.login_oid AND r.rolname=o.login_name
     WHERE o.login_name=session_user AND r.rolcanlogin AND NOT r.rolsuper
       AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolbypassrls AND NOT r.rolreplication
       AND o.account_id IS NOT DISTINCT FROM proof->>'account'
       AND o.account_generation::text IS NOT DISTINCT FROM proof->>'account_generation'
     FOR SHARE OF o;
    IF NOT FOUND OR proof IS NULL THEN
        RAISE EXCEPTION 'history delegation denied' USING ERRCODE='42501';
    END IF;
END $$;
-- +goose StatementEnd

-- A proposal carries no authority. The issuer must repeat the exact,
-- current proof at grant time, even if a target was replaced in between.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.propose(kind text, target text, observer_id text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    proof jsonb := kaname_history.binding(kind,target,observer_id);
BEGIN
    PERFORM kaname_history.authorize_operator(proof);
    RETURN proof;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname_history.audit_change() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO kaname.audit_outbox(id, event_type, tenant_account_id, event_payload)
    VALUES ('evt_' || left(replace(gen_random_uuid()::text,'-',''),26),
        CASE TG_OP WHEN 'INSERT' THEN 'iam.operation_history.granted' ELSE 'iam.operation_history.revoked' END,
        NEW.binding->>'account',jsonb_build_object('actor', session_user,
        'grant_id', NEW.grant_id, 'subject_type','user','subject_id', NEW.binding->>'subject',
        'resource_type', NEW.binding->>'type','resource_id', NEW.binding->>'id',
        'generation', NEW.binding->>'generation','expires_at',NEW.expires_at));
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE TRIGGER history_grant_audit AFTER INSERT OR UPDATE OF revoked_at ON kaname_history.grants
   FOR EACH ROW EXECUTE FUNCTION kaname_history.audit_change();

-- +goose StatementBegin
CREATE FUNCTION kaname_history.issue(proposal jsonb, expires timestamptz) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    live jsonb;
    issued uuid;
BEGIN
    live := kaname_history.propose(proposal->>'type',proposal->>'id',proposal->>'subject');
    IF live IS DISTINCT FROM proposal OR expires IS NULL OR NOT isfinite(expires) OR expires <= clock_timestamp() THEN
        RAISE EXCEPTION 'history delegation denied' USING ERRCODE='42501';
    END IF;
    INSERT INTO kaname_history.grants(binding,expires_at) VALUES (live,expires) RETURNING grant_id INTO issued;
    RETURN issued;
END $$;
-- +goose StatementEnd

-- Withdrawal is by immutable grant ID. It remains possible after deletion.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.withdraw(issued uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    proof jsonb;
BEGIN
    SELECT binding INTO proof FROM ONLY kaname_history.grants WHERE grant_id=issued AND revoked_at IS NULL FOR UPDATE;
    PERFORM kaname_history.authorize_operator(proof);
    UPDATE ONLY kaname_history.grants SET revoked_at=clock_timestamp(),revoked_by=session_user WHERE grant_id=issued;
END $$;
-- +goose StatementEnd
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA kaname_history FROM PUBLIC;

-- The service can only ask about one currently live binding. No graph
-- wildcard, single resource verb, or service-account identity suffices.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_history_allowed(kind text, target text, observer_id text)
RETURNS boolean LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT has_table_privilege(session_user,'kaname.operation_admissions','SELECT') AND EXISTS (
        SELECT FROM ONLY kaname_history.grants g
         WHERE g.binding = kaname_history.binding(kind,target,observer_id)
           AND g.revoked_at IS NULL AND g.expires_at > statement_timestamp());
$$;
-- +goose StatementEnd

-- The old bootstrap may grant DML again after migration. Prevent direct
-- replacement of a generation even after a later bootstrap.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_guard_instances() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF current_user::regrole::oid IS DISTINCT FROM (SELECT relowner FROM pg_catalog.pg_class WHERE oid=TG_RELID) THEN
        RAISE EXCEPTION 'operation generation is server-assigned' USING ERRCODE='42501';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.operation_guard_instances() FROM PUBLIC;
CREATE TRIGGER guard_operation_instances BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
    ON kaname.operation_live_instances FOR EACH STATEMENT EXECUTE FUNCTION kaname.operation_guard_instances();
ALTER TABLE kaname.operation_live_instances ENABLE ALWAYS TRIGGER guard_operation_instances;

-- +goose Down
DROP TRIGGER guard_operation_instances ON kaname.operation_live_instances;
DROP FUNCTION kaname.operation_guard_instances();
DROP FUNCTION kaname.operation_history_allowed(text,text,text);
DROP FUNCTION kaname_history.withdraw(uuid);
DROP FUNCTION kaname_history.issue(jsonb,timestamptz);
DROP FUNCTION kaname_history.propose(text,text,text);
DROP FUNCTION kaname_history.authorize_operator(jsonb);
DROP FUNCTION kaname_history.binding(text,text,text);
DROP TABLE kaname_history.grants;
DROP FUNCTION kaname_history.audit_change();
DROP TABLE kaname_history.operators;
DROP SCHEMA kaname_history;
