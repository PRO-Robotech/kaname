-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1197

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
CREATE FUNCTION kaname_history.membership_writer_ports() RETURNS regprocedure[]
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT ARRAY[
        to_regprocedure('kaname.membership_access_read_pair(text,text,text,bigint,boolean)'),
        to_regprocedure('kaname.membership_access_fact_scopes(text[],text[])'),
        to_regprocedure('kaname.membership_access_session_current(text,text,text,text,text,timestamptz)'),
        to_regprocedure('kaname.membership_access_known(text,bytea)'),
        to_regprocedure('kaname.membership_access_prepare(oid,text,text,text,text,bigint,text,jsonb,jsonb,bytea,text,text)'),
        to_regprocedure('kaname.membership_access_finish(timestamptz,text,timestamptz)'),
        to_regprocedure('kaname.membership_access_ready(oid,text,text,text,text,bigint,text)')
    ];
$$;

CREATE FUNCTION kaname_history.membership_writer_storage_ready(p_runtime oid,p_seat oid) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT NOT pg_is_in_recovery()
       AND NOT has_schema_privilege(p_seat,'kaname_history','USAGE')
       AND NOT has_schema_privilege(p_runtime,'kaname_history','USAGE')
       AND EXISTS (SELECT FROM pg_proc f WHERE f.oid='kaname_history.membership_access_finish_guard()'::regprocedure
          AND f.proowner=current_user::regrole AND f.prosecdef
          AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND NOT EXISTS (SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a WHERE a.grantee<>f.proowner))
       AND NOT EXISTS (SELECT FROM (VALUES
           ('kaname_history.membership_access_events'::regclass,'membership_access_event_finish',5),
           ('kaname.operations'::regclass,'membership_access_receipt_finish',17)
       ) e(rel,trigger_name,trigger_type) WHERE NOT EXISTS (SELECT FROM pg_trigger t
          WHERE t.tgrelid=e.rel AND t.tgname=e.trigger_name AND t.tgtype=e.trigger_type
            AND t.tgfoid='kaname_history.membership_access_finish_guard()'::regprocedure
            AND t.tgdeferrable AND t.tginitdeferred AND NOT t.tgisinternal AND t.tgenabled='A'))
       AND NOT EXISTS (SELECT FROM (VALUES
           ('kaname.operations'::regclass),('kaname.operation_admissions'::regclass)
       ) e(rel) WHERE has_table_privilege(p_seat,e.rel,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
          OR has_any_column_privilege(p_seat,e.rel,'SELECT,INSERT,UPDATE,REFERENCES'))
       AND NOT EXISTS (SELECT FROM (VALUES
           ('kaname_history.membership_instances'::regclass),('kaname_history.membership_access'::regclass),
           ('kaname_history.membership_changes'::regclass),('kaname_history.membership_commands'::regclass),
           ('kaname_history.membership_access_events'::regclass)
       ) e(rel) JOIN pg_class c ON c.oid=e.rel
         WHERE c.relowner<>current_user::regrole OR c.relkind<>'r' OR c.relpersistence<>'p'
           OR c.relispartition OR c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules
           OR EXISTS (SELECT FROM pg_inherits i WHERE c.oid IN (i.inhparent,i.inhrelid))
           OR EXISTS (SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
           OR EXISTS (SELECT FROM pg_attribute att CROSS JOIN LATERAL aclexplode(att.attacl) a
                      WHERE att.attrelid=c.oid AND a.grantee<>c.relowner));
$$;

CREATE FUNCTION kaname_history.membership_writer_ports_ready(p_runtime oid,p_seat oid,p_installed boolean) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT NOT EXISTS (SELECT FROM unnest(kaname_history.membership_writer_ports()) e(fn)
       LEFT JOIN pg_proc f ON f.oid=e.fn
       WHERE f.oid IS NULL OR f.pronamespace<>'kaname'::regnamespace OR f.proowner<>current_user::regrole
         OR f.prokind<>'f' OR NOT f.prosecdef OR f.proparallel<>'u' OR f.proleakproof
         OR f.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, pg_temp']
         OR f.pronargdefaults<>0 OR f.provariadic<>0 OR f.prosupport<>0 OR f.protrftypes IS NOT NULL
         OR EXISTS (SELECT FROM pg_proc sibling WHERE sibling.pronamespace=f.pronamespace
                    AND sibling.proname=f.proname AND sibling.oid<>f.oid)
         OR (p_installed AND (NOT has_function_privilege(p_seat,f.oid,'EXECUTE')
             OR has_function_privilege(p_runtime,f.oid,'EXECUTE')
             OR NOT EXISTS (SELECT FROM aclexplode(f.proacl) a WHERE a.grantee=p_seat
                             AND a.grantor=f.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)
             OR EXISTS (SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
                        WHERE a.grantee<>f.proowner AND (a.grantee<>p_seat OR a.grantor<>f.proowner
                              OR a.privilege_type<>'EXECUTE' OR a.is_grantable)))));
$$;

-- Called inside a definer. The effective owner permits the private reads,
-- while the registered LOGIN must still be the original session_user.
CREATE FUNCTION kaname_history.membership_writer_ready() RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    seat oid;
    runtime oid;
BEGIN
    IF pg_is_in_recovery() OR pg_trigger_depth()<>0 OR current_setting('session_replication_role')<>'origin' THEN
        RETURN false;
    END IF;
    seat:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
    SELECT e.runtime_oid INTO runtime FROM ONLY kaname.authority_role_actor_login e
     WHERE e.singleton AND e.role_oid=seat AND kaname._authority_role_actor_ordinary_login_v1(e.runtime_oid);
    IF NOT FOUND THEN RETURN false; END IF;
    RETURN kaname_history.membership_writer_storage_ready(runtime,seat) IS TRUE
       AND kaname_history.membership_writer_ports_ready(runtime,seat,true) IS TRUE;
END $$;

CREATE FUNCTION kaname.membership_access_ready(p_runtime oid,p_runtime_name text,p_model text,p_catalog text,
    p_projector text,p_revision bigint,p_digest text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    RETURN kaname_history.membership_writer_ready() IS TRUE
       AND kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS TRUE
       AND kaname._authority_user_unblock_enrollment_profile_v1(p_model,p_catalog,p_projector,p_revision,p_digest) IS TRUE;
END $$;

CREATE FUNCTION kaname.membership_access_install(p_runtime regrole,p_seat regrole,p_model text,p_catalog text,
    p_projector text,p_revision bigint,p_digest text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    seat_name name;
    port regprocedure;
    recipient record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_drain();
    LOCK TABLE ONLY kaname.publication_model_revision, ONLY kaname.authority_publication_activation IN SHARE MODE;
    IF current_user IS DISTINCT FROM session_user OR current_setting('session_replication_role')<>'origin'
       OR kaname._authority_user_unblock_enrollment_profile_v1(p_model,p_catalog,p_projector,p_revision,p_digest) IS DISTINCT FROM true
       OR kaname_history.membership_writer_storage_ready(p_runtime::oid,p_seat::oid) IS DISTINCT FROM true
       OR kaname_history.membership_writer_ports_ready(p_runtime::oid,p_seat::oid,false) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Membership access installation requires its finite authority profile' USING ERRCODE='42501';
    END IF;
    SELECT e.role_name INTO seat_name FROM ONLY kaname.authority_role_actor_login e
      JOIN pg_roles r ON (r.oid,r.rolname)=(e.runtime_oid,e.runtime_name)
      JOIN pg_roles s ON (s.oid,s.rolname)=(e.role_oid,e.role_name)
      WHERE e.singleton AND (e.runtime_oid,e.role_oid)=(p_runtime::oid,p_seat::oid) AND e.runtime_oid<>e.role_oid
        AND kaname._authority_role_actor_ordinary_login_v1(e.runtime_oid)
        AND kaname._authority_role_actor_ordinary_login_v1(e.role_oid)
        AND NOT EXISTS (SELECT FROM pg_auth_members m WHERE m.roleid=e.role_oid)
        AND has_schema_privilege(e.role_oid,'kaname','USAGE')
        AND has_function_privilege(e.role_oid,'kaname.authority_role_actor_pair_ready_v1(oid,text)','EXECUTE');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Membership access installation requires the registered writer LOGIN' USING ERRCODE='42501';
    END IF;
    FOREACH port IN ARRAY kaname_history.membership_writer_ports() LOOP
        FOR recipient IN SELECT a.grantee,r.rolname FROM pg_proc f
          CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
          LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE f.oid=port AND a.grantee<>f.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',port,
                CASE WHEN recipient.grantee=0 THEN 'PUBLIC' ELSE quote_ident(recipient.rolname) END);
        END LOOP;
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',port,seat_name);
    END LOOP;
    IF kaname_history.membership_writer_ports_ready(p_runtime::oid,p_seat::oid,true) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Membership access enrollment privileges differ' USING ERRCODE='42501';
    END IF;
END $$;

DO $acl$
DECLARE recipient record;
BEGIN
    FOR recipient IN SELECT f.oid::regprocedure AS port,a.grantee,r.rolname FROM pg_proc f
      CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
      LEFT JOIN pg_roles r ON r.oid=a.grantee
      WHERE (f.oid=ANY(kaname_history.membership_writer_ports()) OR f.oid IN (
         'kaname_history.membership_writer_ports()'::regprocedure,
         'kaname_history.membership_writer_storage_ready(oid,oid)'::regprocedure,
         'kaname_history.membership_writer_ports_ready(oid,oid,boolean)'::regprocedure,
         'kaname_history.membership_writer_ready()'::regprocedure,
         'kaname.membership_access_install(regrole,regrole,text,text,text,bigint,text)'::regprocedure))
        AND a.grantee<>f.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',recipient.port,
            CASE WHEN recipient.grantee=0 THEN 'PUBLIC' ELSE quote_ident(recipient.rolname) END);
    END LOOP;
END $acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
-- +goose StatementBegin
DO $acl$
DECLARE recipient record;
BEGIN
    FOR recipient IN SELECT f.oid::regprocedure AS port,a.grantee,r.rolname FROM pg_proc f
      CROSS JOIN LATERAL aclexplode(f.proacl) a LEFT JOIN pg_roles r ON r.oid=a.grantee
      WHERE f.oid=ANY(kaname_history.membership_writer_ports()) AND a.grantee<>f.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',recipient.port,
            CASE WHEN recipient.grantee=0 THEN 'PUBLIC' ELSE quote_ident(recipient.rolname) END);
    END LOOP;
END $acl$;
-- +goose StatementEnd
DROP FUNCTION kaname.membership_access_install(regrole,regrole,text,text,text,bigint,text);
DROP FUNCTION kaname.membership_access_ready(oid,text,text,text,text,bigint,text);
DROP FUNCTION kaname_history.membership_writer_ready();
DROP FUNCTION kaname_history.membership_writer_ports_ready(oid,oid,boolean);
DROP FUNCTION kaname_history.membership_writer_storage_ready(oid,oid);
DROP FUNCTION kaname_history.membership_writer_ports();
