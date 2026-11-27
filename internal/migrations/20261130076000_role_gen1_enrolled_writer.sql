-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();

CREATE TABLE kaname.authority_role_gen1_installation (
    singleton boolean PRIMARY KEY CHECK (singleton)
);
-- +goose StatementBegin
DO $acl$
DECLARE grantee record;
BEGIN
    FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname.authority_role_gen1_installation'::regclass AND a.grantee<>c.relowner LOOP
        EXECUTE format('REVOKE ALL ON TABLE kaname.authority_role_gen1_installation FROM %s',
            CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_role_gen1_installation_required_v1() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $required$
    SELECT EXISTS(SELECT FROM ONLY kaname.authority_role_gen1_installation WHERE singleton);
$required$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_gen1_root_guard_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE proof jsonb; program jsonb;
BEGIN
    IF session_user=current_user
      OR kaname.authority_staged_contract_validate_v3() IS FALSE
      OR NOT kaname.authority_role_gen1_installation_required_v1() THEN
        RETURN NEW;
    END IF;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'writer_contract'='1' AND proof->>'kind'='role' AND proof->>'purpose'='participant'
      AND proof->>'consumer_profile'='full' AND proof->>'consumer_finalized'='true'
      AND proof->>'invoker_oid'=session_user::regrole::oid::text
      AND kaname._authority_role_actor_login_current_v1() IS NOT NULL THEN
        -- The header checks owner custody, both table identities and the
        -- transaction nonce. Only the finite apply operation sets this mode.
        program:=kaname._authority_sequence_header_v3();
        IF program->>'family'='role' AND program#>>'{frozen,mode}'='role.gen1.executing'
          AND jsonb_typeof(program->'selected')='array' THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'Gen1 role write requires the enrolled command'
        USING ERRCODE='42501',CONSTRAINT='role_gen1_enrolled_command';
END;
$guard$;
-- +goose StatementEnd

-- Retire/revive changes only lifetime columns. They do not use Role.Update.
-- AFTER also preserves unchanged module-role upserts. An attempted INSERT
-- that reaches ON CONFLICT and performs no UPDATE has no row to guard.
CREATE TRIGGER roles_000_gen1_enrolled_command
    AFTER INSERT OR UPDATE OF id,account_id,project_id,cluster_id,is_system,owner_module,
        name,description,rules,permissions,labels,access_labels,updated_at ON kaname.roles
    FOR EACH ROW EXECUTE FUNCTION kaname._authority_role_gen1_root_guard_v1();
ALTER TABLE kaname.roles ENABLE ALWAYS TRIGGER roles_000_gen1_enrolled_command;

-- +goose StatementBegin
-- Changing the pair revokes the previous seat through the existing actor
-- lifecycle. The marker survives that revocation, so requests remain closed
-- until the owner installs the command for the replacement seat.
CREATE FUNCTION kaname.authority_role_gen1_install_v1() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE seat name; fn regprocedure; grantee record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    IF NOT coalesce(kaname.authority_staged_contract_validate_v3(),false) THEN
        RAISE EXCEPTION 'Gen1 role enrollment requires the Gen1 writer contract' USING ERRCODE='42501';
    END IF;
    SELECT s.role_name INTO seat FROM ONLY kaname.authority_role_actor_login s
        JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(s.role_oid,s.role_name)
        JOIN pg_catalog.pg_roles u ON (u.oid,u.rolname)=(s.runtime_oid,s.runtime_name)
        WHERE s.singleton AND s.role_oid<>s.runtime_oid AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
          AND kaname._authority_role_actor_ordinary_login_v1(u.oid)
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=r.oid)
          AND NOT has_table_privilege(r.oid,'kaname.authority_role_actor_login','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER');
    IF seat IS NULL THEN
        RAISE EXCEPTION 'Gen1 role enrollment requires the paired ordinary LOGINs' USING ERRCODE='42501';
    END IF;
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_role_gen1_fence_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,text,text,text,oid,text,text,integer,integer,jsonb)'::regprocedure,
        'kaname._authority_role_gen1_decision_clock_v1(jsonb,jsonb,oid,text,timestamptz,integer)'::regprocedure,
        'kaname._authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)'::regprocedure] LOOP
        IF NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole AND p.prosecdef) THEN
            RAISE EXCEPTION 'Gen1 role command facade escaped owner custody' USING ERRCODE='42501';
        END IF;
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,seat);
    END LOOP;
    INSERT INTO kaname.authority_role_gen1_installation(singleton) VALUES(true) ON CONFLICT DO NOTHING;
END;
$install$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname.authority_role_gen1_install_v1()'::regprocedure,
        'kaname._authority_role_gen1_root_guard_v1()'::regprocedure,
        'kaname.authority_role_gen1_installation_required_v1()'::regprocedure] LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
    GRANT EXECUTE ON FUNCTION kaname.authority_role_gen1_installation_required_v1() TO PUBLIC;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_role_gen1_fence_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,text,text,text,oid,text,text,integer,integer,jsonb)'::regprocedure,
        'kaname._authority_role_gen1_decision_clock_v1(jsonb,jsonb,oid,text,timestamptz,integer)'::regprocedure,
        'kaname._authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)'::regprocedure] LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

DROP TRIGGER roles_000_gen1_enrolled_command ON kaname.roles;
DROP FUNCTION kaname.authority_role_gen1_install_v1();
DROP FUNCTION kaname._authority_role_gen1_root_guard_v1();
DROP FUNCTION kaname.authority_role_gen1_installation_required_v1();
DROP TABLE kaname.authority_role_gen1_installation;
