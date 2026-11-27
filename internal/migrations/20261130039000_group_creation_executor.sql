-- +goose Up
SELECT kaname.authority_protocol_drain();
-- The enrolled process may evaluate and execute a closed native Group.Create.
-- Its login never receives INSERT on the groups table.
CREATE TABLE kaname.authority_group_create_executor (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    runtime_oid oid NOT NULL, runtime_name name NOT NULL,
    executor_oid oid NOT NULL, executor_name name NOT NULL,
    CHECK(runtime_oid<>executor_oid)
);

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_group_create_executor_v1() RETURNS oid
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $executor$
DECLARE seat record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    SELECT e.* INTO seat FROM ONLY kaname.authority_group_create_executor e
        JOIN ONLY kaname.authority_role_actor_login p ON (p.runtime_oid,p.runtime_name,p.role_oid,p.role_name)=(e.runtime_oid,e.runtime_name,e.executor_oid,e.executor_name)
        WHERE e.singleton AND p.singleton AND e.executor_name=session_user;
    IF NOT FOUND OR current_setting('role') NOT IN ('none',session_user)
       OR kaname.authority_role_actor_pair_ready_v1(seat.runtime_oid,seat.runtime_name::text) IS DISTINCT FROM true
       OR has_any_column_privilege(seat.executor_oid,'kaname.groups','INSERT')
       OR has_table_privilege(seat.executor_oid,'kaname.groups','TRIGGER,TRUNCATE')
       OR has_table_privilege(seat.executor_oid,'kaname.authority_group_create_executor','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
       OR EXISTS(SELECT FROM pg_catalog.pg_auth_members WHERE roleid=seat.executor_oid) THEN
        RAISE EXCEPTION 'native group executor identity unavailable' USING ERRCODE='42501';
    END IF;
    RETURN seat.runtime_oid;
END;
$executor$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_group_create_business_oid_v1(proof jsonb) RETURNS oid
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $business$
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF (proof->>'invoker_oid')::oid=current_user::regrole AND session_user=current_user THEN
        RETURN current_user::regrole;
    END IF;
    IF (proof->>'invoker_oid')::oid IS DISTINCT FROM session_user::regrole THEN
        RAISE EXCEPTION 'native group command invoker mismatch' USING ERRCODE='42501';
    END IF;
    RETURN kaname._authority_group_create_executor_v1();
END;
$business$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $change$
DECLARE fn regprocedure:='kaname._authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer)'::regprocedure;
    body text; definition text;
BEGIN
    SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT body,definition FROM pg_catalog.pg_proc p
        WHERE p.oid=fn AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(body,'UTF8')),'hex')<>'da42e7370d3d94434d430d7333f79610ab0dac6e900d7ae8b7bce3a8a2fa3cb9' THEN RAISE EXCEPTION 'native group prewait predecessor differs'; END IF;
    definition:=replace(definition,$old$invoker:=(proof->>'invoker_oid')::oid;$old$,$new$invoker:=kaname._authority_group_create_business_oid_v1(proof);$new$);
    EXECUTE definition;
    IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn) IS DISTINCT FROM 'eb3880de0d03ce0a9367e3af9bfb8a649a3105fe721ff8297b84cc0bfbdf4af1' THEN
        RAISE EXCEPTION 'native group prewait replacement differs';
    END IF;
END;
$change$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_group_create_prewait_v1(p_group jsonb,p_actor_type text,p_actor_id text,p_audit text,
    p_rows integer,p_reads integer,p_runtime oid,p_runtime_name text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $entry$
BEGIN
    IF kaname._authority_group_create_executor_v1() IS DISTINCT FROM p_runtime
       OR kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group creation executor pair changed' USING ERRCODE='42501';
    END IF;
    RETURN kaname._authority_group_create_prewait_v1(p_group,p_actor_type,p_actor_id,p_audit,p_rows,p_reads);
END;
$entry$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_group_create_apply_v1(p_decision timestamptz,p_rows integer,p_reads integer,p_runtime oid,p_runtime_name text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $entry$
BEGIN
    IF kaname._authority_group_create_executor_v1() IS DISTINCT FROM p_runtime
       OR kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group creation executor pair changed' USING ERRCODE='42501';
    END IF;
    RETURN kaname._authority_group_create_apply_v1(p_decision,p_rows,p_reads);
END;
$entry$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_group_create_insert_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE header jsonb; proof jsonb;
BEGIN
    IF TG_RELID IS DISTINCT FROM 'kaname.groups'::regclass::oid OR TG_OP<>'INSERT' OR TG_WHEN<>'BEFORE' OR TG_LEVEL<>'ROW' THEN
        RAISE EXCEPTION 'invalid native group insert origin' USING ERRCODE='42501';
    END IF;
    IF EXISTS(SELECT FROM ONLY kaname.authority_writer_contract WHERE singleton AND required_contract=1)
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_group_create_executor WHERE singleton) THEN RETURN NEW;END IF;
    -- The migration-owner login may maintain its own schema. SET ROLE never
    -- turns an ordinary application session into that login.
    IF session_user=current_user AND current_setting('role') IN ('none',session_user) THEN RETURN NEW;END IF;
    PERFORM kaname._authority_group_create_executor_v1();
    proof:=kaname.authority_protocol_attestation();
    header:=kaname._authority_sequence_store_v3();
    IF proof->>'kind' IS DISTINCT FROM 'group' OR proof->>'purpose' IS DISTINCT FROM 'decision'
        OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
        OR header#>>'{frozen,kind}' IS DISTINCT FROM 'group.create' OR header->>'decision_at' IS NULL
        OR header->>'decision_at' IS DISTINCT FROM proof->>'decision_at'
        OR to_jsonb(NEW) IS DISTINCT FROM
           ((header#>'{frozen,group}')||jsonb_build_object('created_at',(proof->>'decision_at')::timestamptz)) THEN
        RAISE EXCEPTION 'native group insert requires its held command' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END;
$guard$;
-- +goose StatementEnd

CREATE TRIGGER groups_creation_command_before_insert BEFORE INSERT ON kaname.groups
    FOR EACH ROW EXECUTE FUNCTION kaname._authority_group_create_insert_v1();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_group_create_revoke_v1() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $revoke$
DECLARE grant_row record;
BEGIN
    PERFORM kaname.authority_protocol_require_drain();
    FOR grant_row IN SELECT fn.oid::regprocedure AS signature,a.grantee,r.rolname FROM pg_catalog.pg_proc fn
        CROSS JOIN LATERAL aclexplode(coalesce(fn.proacl,acldefault('f',fn.proowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE a.grantee<>fn.proowner AND fn.oid IN (
            'kaname.authority_group_create_ready_v1(oid,text)'::regprocedure,
            'kaname.authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)'::regprocedure,
            'kaname.authority_group_create_apply_v1(timestamptz,integer,integer,oid,text)'::regprocedure)
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',grant_row.signature,
            CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END);
    END LOOP;
END;
$revoke$;
-- +goose StatementEnd

-- The owner calls this entry in a fresh transaction. Readers and writers
-- see the command ACL and the registration change at the same commit.
-- +goose StatementBegin
CREATE FUNCTION kaname.authority_group_create_uninstall_v1() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $uninstall$
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_drain();
    PERFORM kaname._authority_group_create_revoke_v1();
    DELETE FROM ONLY kaname.authority_group_create_executor WHERE singleton;
END;
$uninstall$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_group_create_surface_v1(p_executor oid) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $surface$
DECLARE root oid:=current_user::regrole;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    RETURN p_executor IS NOT NULL AND p_executor<>root
        AND EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_group_create_executor'::regclass
            AND c.relkind='r' AND c.relpersistence='p' AND c.relowner=root AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
            AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
                WHERE a.grantee<>root AND (a.privilege_type<>'SELECT' OR a.is_grantable))
            AND NOT EXISTS(SELECT FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attacl IS NOT NULL)
            AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE c.oid IN(i.inhparent,i.inhrelid)))
        AND kaname._authority_full_contract_storage_v3() IS TRUE
        AND EXISTS(SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid='kaname.groups'::regclass
            AND t.tgname='groups_creation_command_before_insert'
            AND t.tgfoid='kaname._authority_group_create_insert_v1()'::regprocedure
            AND t.tgenabled='O' AND t.tgtype=7 AND NOT t.tgisinternal AND t.tgnargs=0 AND t.tgqual IS NULL)
        AND NOT EXISTS(SELECT FROM (VALUES
            ('_authority_group_create_revoke_v1()','960d8eaa86f3a5d7b28abb820cd3fe54c6e09018b7b31494dd021d50446bdab4',false,'v','void'),
            ('authority_group_create_uninstall_v1()','8338bf1866b417e50c86c628847ca85e731ec072cb02a01a59af29c7ad1ee70f',false,'v','void'),
            ('_authority_group_create_complete_v1()','fb3377385ea6f7068e9e371c54282c979185844a5dc58264fe7bbe810fdba4e5',true,'v','trigger'),
            ('_authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer)','eb3880de0d03ce0a9367e3af9bfb8a649a3105fe721ff8297b84cc0bfbdf4af1',false,'v','jsonb'),
            ('_authority_group_create_apply_v1(timestamptz,integer,integer)','4f1c0060562bf82b975f0df9e1d33cd700583ea1077050dd300fc5fababb8db2',false,'v','jsonb'),
            ('_authority_group_create_executor_v1()','6f9ba85ce9013c6bf6caec6fa15ddb024dc838569b62eb632f9928491b74facf',false,'s','oid'),
            ('_authority_group_create_business_oid_v1(jsonb)','466c99b5c053f96ccca3979fa91d229c7e6970fe808313270738384ef26107ca',false,'s','oid'),
            ('_authority_group_create_insert_v1()','a23f3a70a420eae158399caaa662ad5c97e33a91754dc1ce267e851cc71a3e40',true,'v','trigger')
        ) x(sig,hash,definer,vol,ret) WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_proc f
             WHERE f.oid=to_regprocedure('kaname.'||x.sig) AND f.proowner=root
             AND f.prosecdef=x.definer AND f.provolatile::text=x.vol AND f.prorettype=to_regtype(x.ret)
             AND f.prokind='f' AND NOT(f.proretset OR f.proisstrict OR f.proleakproof) AND f.proparallel='u'
             AND f.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
             AND f.proargmodes IS NULL AND f.proallargtypes IS NULL AND f.pronargdefaults=0 AND f.provariadic=0
             AND f.prosupport=0 AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
             AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')=x.hash
             AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc alt WHERE alt.pronamespace=f.pronamespace AND alt.proname=f.proname AND alt.oid<>f.oid)
             AND NOT EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a WHERE a.grantee<>f.proowner)));
END;
$surface$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_group_create_ready_v1(p_runtime oid,p_runtime_name text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
BEGIN
    RETURN kaname._authority_group_create_surface_v1(session_user::regrole)
        AND kaname._authority_group_create_executor_v1()=p_runtime
        AND kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name);
END;
$ready$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_group_create_install_v1(p_runtime regrole,p_executor regrole) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE p record; f regprocedure;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    SELECT e.* INTO STRICT p FROM ONLY kaname.authority_role_actor_login e
        JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(e.runtime_oid,e.runtime_name)
        JOIN pg_catalog.pg_roles s ON (s.oid,s.rolname)=(e.role_oid,e.role_name)
        WHERE e.singleton AND e.runtime_oid=p_runtime AND e.role_oid=p_executor FOR UPDATE OF e;
    IF NOT kaname._authority_role_actor_ordinary_login_v1(p_runtime::oid)
       OR NOT kaname._authority_role_actor_ordinary_login_v1(p_executor::oid)
       OR EXISTS(SELECT FROM pg_catalog.pg_auth_members WHERE roleid=p_executor::oid)
       OR has_any_column_privilege(p_executor,'kaname.groups','INSERT')
       OR NOT has_table_privilege(p_runtime,'kaname.groups','INSERT')
       OR kaname._authority_group_create_surface_v1(p_executor) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'native group executor profile invalid' USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_group_create_revoke_v1();
    FOR f IN SELECT to_regprocedure('kaname.'||s) FROM unnest(ARRAY[
        'authority_group_create_ready_v1(oid,text)',
        'authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)',
        'authority_group_create_apply_v1(timestamptz,integer,integer,oid,text)']) s LOOP
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',f,p.role_name);
    END LOOP;
    INSERT INTO kaname.authority_group_create_executor(singleton,runtime_oid,runtime_name,executor_oid,executor_name)
        VALUES (true,p.runtime_oid,p.runtime_name,p.role_oid,p.role_name)
        ON CONFLICT(singleton) DO UPDATE SET runtime_oid=EXCLUDED.runtime_oid,runtime_name=EXCLUDED.runtime_name,
             executor_oid=EXCLUDED.executor_oid,executor_name=EXCLUDED.executor_name;
END;
$install$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE f regprocedure; grantee record; t regclass:='kaname.authority_group_create_executor'::regclass; pair record;
BEGIN
    FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE c.oid=t AND a.grantee<>c.relowner LOOP
        EXECUTE format('REVOKE ALL ON TABLE %s FROM %s',t,CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
    END LOOP;
    FOR f IN SELECT to_regprocedure('kaname.'||s) FROM unnest(ARRAY[
        '_authority_group_create_insert_v1()','_authority_group_create_business_oid_v1(jsonb)','_authority_group_create_executor_v1()',
        '_authority_group_create_revoke_v1()','authority_group_create_uninstall_v1()',
        '_authority_group_create_surface_v1(oid)','authority_group_create_ready_v1(oid,text)',
        'authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)',
        'authority_group_create_apply_v1(timestamptz,integer,integer,oid,text)','authority_group_create_install_v1(regrole,regrole)']) s LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc fn
            CROSS JOIN LATERAL aclexplode(coalesce(fn.proacl,acldefault('f',fn.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE fn.oid=f AND a.grantee<>fn.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',f,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
    SELECT e.runtime_oid,e.role_oid INTO pair FROM ONLY kaname.authority_role_actor_login e WHERE e.singleton;
    IF FOUND THEN PERFORM kaname.authority_group_create_install_v1(pair.runtime_oid,pair.role_oid); END IF;
END;
$private$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
-- +goose StatementBegin
DO $inactive$
BEGIN
    IF EXISTS(SELECT FROM ONLY kaname.authority_group_create_executor) THEN
        RAISE EXCEPTION 'deactivate native group creation before downgrade' USING ERRCODE='55000';
    END IF;
END;
$inactive$;
-- +goose StatementEnd
DROP TRIGGER groups_creation_command_before_insert ON kaname.groups;
-- +goose StatementBegin
DO $change$
DECLARE fn regprocedure:='kaname._authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer)'::regprocedure;
    body text; definition text;
BEGIN
    SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT body,definition FROM pg_catalog.pg_proc p
        WHERE p.oid=fn AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(body,'UTF8')),'hex')<>'eb3880de0d03ce0a9367e3af9bfb8a649a3105fe721ff8297b84cc0bfbdf4af1' THEN RAISE EXCEPTION 'native group prewait predecessor differs'; END IF;
    definition:=replace(definition,$old$invoker:=kaname._authority_group_create_business_oid_v1(proof);$old$,$new$invoker:=(proof->>'invoker_oid')::oid;$new$);
    EXECUTE definition;
    IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn) IS DISTINCT FROM 'da42e7370d3d94434d430d7333f79610ab0dac6e900d7ae8b7bce3a8a2fa3cb9' THEN
        RAISE EXCEPTION 'native group prewait replacement differs';
    END IF;
END;
$change$;
-- +goose StatementEnd
DROP FUNCTION kaname.authority_group_create_uninstall_v1();
DROP FUNCTION kaname._authority_group_create_revoke_v1();
DROP FUNCTION kaname.authority_group_create_install_v1(regrole,regrole);
DROP FUNCTION kaname.authority_group_create_ready_v1(oid,text);
DROP FUNCTION kaname.authority_group_create_apply_v1(timestamptz,integer,integer,oid,text);
DROP FUNCTION kaname.authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text);
DROP FUNCTION kaname._authority_group_create_insert_v1();
DROP FUNCTION kaname._authority_group_create_business_oid_v1(jsonb);
DROP FUNCTION kaname._authority_group_create_executor_v1();
DROP FUNCTION kaname._authority_group_create_surface_v1(oid);
DROP TABLE kaname.authority_group_create_executor;
