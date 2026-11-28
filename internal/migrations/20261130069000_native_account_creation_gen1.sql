-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

CREATE TABLE kaname.authority_account_create_executor (
    singleton boolean PRIMARY KEY CHECK(singleton),
    runtime_oid oid NOT NULL, runtime_name name NOT NULL,
    executor_oid oid NOT NULL, executor_name name NOT NULL,
    CHECK(runtime_oid<>executor_oid)
);

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_account_create_intent_v1(p_intent jsonb) RETURNS void
LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $intent$
DECLARE descriptor jsonb;
BEGIN
    descriptor:=kaname._authority_crud_intent_v3(p_intent);
    IF descriptor->>'command' IS DISTINCT FROM 'account.create'
       OR descriptor->>'global' IS DISTINCT FROM 'true'
       OR NOT kaname.account_id_has_generator_form(p_intent#>>'{input,Account,ID}')
       OR starts_with(p_intent#>>'{input,Account,Name}','personal-cloud-')
       OR (p_intent#>>'{input,DefaultProjectID}') COLLATE "C" !~ '^prj[a-zA-Z0-9_-]{1,61}$'
       OR (p_intent#>>'{input,OwnerBindingID}') COLLATE "C" !~ '^acb[a-zA-Z0-9_-]{1,61}$'
       OR (p_intent#>>'{input,Account,OwnerUserID}') COLLATE "C" !~ '^usr[a-zA-Z0-9_-]{1,61}$' THEN
        RAISE EXCEPTION 'invalid enrolled account creation intent' USING ERRCODE='42501';
    END IF;
END;
$intent$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_account_create_pair_v1(p_runtime oid,p_runtime_name text,p_seat oid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $pair$
 SELECT EXISTS(SELECT FROM ONLY kaname.authority_role_actor_login e
   JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(e.role_oid,e.role_name)
   JOIN pg_catalog.pg_roles u ON (u.oid,u.rolname)=(e.runtime_oid,e.runtime_name)
   WHERE e.singleton AND (u.oid,u.rolname)=(p_runtime,p_runtime_name::name)
     AND u.rolname::text=p_runtime_name AND r.oid=p_seat AND r.oid<>u.oid
     AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
     AND kaname._authority_role_actor_ordinary_login_v1(u.oid)
     AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=r.oid)
     AND NOT EXISTS(SELECT FROM unnest(ARRAY['accounts','projects','access_bindings','access_binding_subjects']) t
       WHERE has_any_column_privilege(r.oid,('kaname.'||t)::regclass,'INSERT')
          OR has_table_privilege(r.oid,('kaname.'||t)::regclass,'DELETE,TRIGGER,TRUNCATE')))
$pair$;
-- +goose StatementEnd

-- Caller identity is checked by the outer entry as well as by each consumption
-- of the private command. The marker is never accepted as caller JSON.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_account_create_command_v1(p_proof jsonb,p_intent jsonb,p_phases text[]) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $marker$
DECLARE storage oid:=to_regclass('pg_temp.kaname_account_create_attempt'); held jsonb;
BEGIN
    IF storage IS NULL THEN RETURN NULL; END IF;
    IF NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=storage AND c.relnamespace=pg_my_temp_schema()
       AND c.relowner=current_user::regrole AND c.relpersistence='t' AND c.relkind='r') THEN
        RAISE EXCEPTION 'untrusted account creation storage' USING ERRCODE='42501';
    END IF;
    SELECT to_jsonb(a) INTO STRICT held FROM ONLY pg_temp.kaname_account_create_attempt a;
    IF NOT coalesce(held->>'phase'=ANY(p_phases),false)
       OR (p_intent IS NOT NULL AND held->'intent' IS DISTINCT FROM p_intent)
       OR p_proof->>'kind' IS DISTINCT FROM 'resource' OR p_proof->>'purpose' IS DISTINCT FROM 'participant'
       OR p_proof->>'mode' IS DISTINCT FROM 'global' OR p_proof->>'writer_contract' IS DISTINCT FROM '1'
       OR p_proof->>'consumer_abi' IS DISTINCT FROM '2' OR p_proof->>'consumer_profile' IS DISTINCT FROM 'resource_source_pending'
       OR (p_proof->>'backend',p_proof->>'transaction_id',p_proof->>'nonce',p_proof->>'invoker_oid')
         IS DISTINCT FROM (held->>'backend',held->>'transaction_id',held->>'nonce',held->>'executor_oid')
       OR current_setting('role')<>'none' OR held->>'executor_name' IS DISTINCT FROM session_user::text
       OR (held->>'executor_oid')::oid IS DISTINCT FROM session_user::regrole::oid
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c WHERE c.singleton AND c.required_contract=1 AND c.staged_contract=1) THEN
        RAISE EXCEPTION 'account creation admission differs' USING ERRCODE='42501';
    END IF;
    RETURN held;
END;
$marker$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_account_create_acl_v1(p_proof jsonb,p_fallback oid,p_phase text) RETURNS oid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $acl$
DECLARE held jsonb;
BEGIN
    IF p_proof->>'writer_contract' IS DISTINCT FROM '1' THEN RETURN p_fallback; END IF;
    held:=kaname._authority_account_create_command_v1(p_proof,NULL,ARRAY[p_phase]);
    RETURN coalesce((held->>'runtime_oid')::oid,p_fallback);
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_account_create_capture_v1(p_intent jsonb,p_rows integer,p_reads integer,p_runtime oid,p_runtime_name text)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $capture$
DECLARE captured jsonb; table_name text; reader oid;
BEGIN
    IF kaname.authority_account_create_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'account creation capture executor unavailable' USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_account_create_intent_v1(p_intent);
    IF current_setting('transaction_isolation')<>'repeatable read' OR current_setting('transaction_read_only')<>'on' THEN
        RAISE EXCEPTION 'account creation capture requires read-only RR' USING ERRCODE='42501';
    END IF;
    captured:=kaname._authority_crud_capture_v3(p_intent,p_rows,p_reads);
    -- Five auxiliary sources are returned only through the finite account
    -- query. Their predicates are fixed by the CRUD compiler.
    FOR table_name IN SELECT jsonb_object_keys(captured#>'{sources,tables}')
        UNION SELECT jsonb_object_keys(captured#>'{sources,authority_graph}')
        UNION SELECT jsonb_object_keys(captured#>'{sources,journal_sources}')
        UNION SELECT unnest(ARRAY['accounts','users'])
    LOOP
        reader:=CASE WHEN table_name IN ('issued_account_ids','own_ceilings','account_admission_rate_limits',
            'project_resource_quotas','identity_admission_windows') THEN p_runtime ELSE session_user::regrole::oid END;
        IF has_table_privilege(reader,to_regclass(format('kaname.%I',table_name)),'SELECT') IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'account creation source read unavailable' USING ERRCODE='42501';
        END IF;
    END LOOP;
    RETURN captured;
END;
$capture$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_account_create_enter_v1(p_intent jsonb,p_refs jsonb,p_model text,p_catalog text,
 p_projector text,p_runtime oid,p_runtime_name text) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $enter$
DECLARE entered timestamptz; proof jsonb; grant_row record;
BEGIN
    IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
       OR kaname.authority_account_create_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true
       OR to_regclass('pg_temp.kaname_account_create_attempt') IS NOT NULL
       OR to_regclass('pg_temp.kaname_authority_resource_manifest') IS NOT NULL THEN
        RAISE EXCEPTION 'fresh account creation executor required' USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_account_create_intent_v1(p_intent);
    entered:=kaname.authority_resource_source_enter_v2('global',ARRAY[]::text[],p_refs,p_model,p_catalog,p_projector);
    proof:=kaname.authority_protocol_attestation();
    CREATE TEMP TABLE pg_temp.kaname_account_create_attempt (
        singleton boolean PRIMARY KEY CHECK(singleton), backend integer NOT NULL, transaction_id xid8 NOT NULL,
        nonce uuid NOT NULL, executor_oid oid NOT NULL, executor_name name NOT NULL, runtime_oid oid NOT NULL,
        intent jsonb NOT NULL, phase text NOT NULL, decision_at timestamptz
    ) ON COMMIT DROP;
    REVOKE ALL ON TABLE pg_temp.kaname_account_create_attempt FROM PUBLIC;
    FOR grant_row IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
      JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE c.oid='pg_temp.kaname_account_create_attempt'::regclass AND r.oid<>c.relowner
    LOOP EXECUTE format('REVOKE ALL ON pg_temp.kaname_account_create_attempt FROM %I CASCADE',grant_row.rolname); END LOOP;
    INSERT INTO pg_temp.kaname_account_create_attempt VALUES(true,pg_backend_pid(),pg_current_xact_id(),
      (proof->>'nonce')::uuid,session_user::regrole::oid,session_user,p_runtime,p_intent,'entered',NULL);
    PERFORM kaname._authority_account_create_command_v1(proof,p_intent,ARRAY['entered']);
    RETURN entered;
END;
$enter$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_account_create_prewait_v1(p_envelope jsonb,p_rows integer,p_reads integer)
RETURNS TABLE(logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prewait$
DECLARE proof jsonb:=kaname.authority_protocol_attestation(); held jsonb; reserved record;
BEGIN
    held:=kaname._authority_account_create_command_v1(proof,p_envelope->'intent',ARRAY['entered']);
    IF pg_trigger_depth()<>0 OR held IS NULL OR p_envelope->'intent' IS DISTINCT FROM held->'intent'
       OR octet_length(p_envelope::text)>67108864 THEN
        RAISE EXCEPTION 'account creation requires the entered intent' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_account_create_attempt SET phase='prewait' WHERE singleton;
    SELECT * INTO STRICT reserved FROM kaname._authority_resource_crud_prepare_v3(p_envelope,p_rows,p_reads);
    UPDATE ONLY pg_temp.kaname_account_create_attempt SET phase='prepared' WHERE singleton;
    RETURN QUERY SELECT reserved.logical_rows,reserved.logical_reads;
END;
$prewait$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_account_create_clock_v1(p_intent jsonb,p_rows integer,p_reads integer)
RETURNS TABLE(decision_at timestamptz,logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $clock$
DECLARE proof jsonb:=kaname.authority_protocol_attestation(); chosen record;
BEGIN
    IF pg_trigger_depth()<>0 OR kaname._authority_account_create_command_v1(proof,p_intent,ARRAY['prepared']) IS NULL THEN
        RAISE EXCEPTION 'account creation clock unavailable' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_account_create_attempt SET phase='clock' WHERE singleton;
    SELECT * INTO STRICT chosen FROM kaname.authority_resource_finalize_v2(p_intent,p_rows,p_reads);
    UPDATE ONLY pg_temp.kaname_account_create_attempt SET phase='grant_pending',decision_at=chosen.decision_at WHERE singleton;
    RETURN QUERY SELECT chosen.decision_at,chosen.logical_rows,chosen.logical_reads;
END;
$clock$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION kaname.authority_account_create_apply_v1(p_at timestamptz) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE proof jsonb:=kaname.authority_protocol_attestation(); held jsonb; m jsonb; intent jsonb;
    stamp timestamptz; command jsonb; request jsonb; step jsonb; account_row jsonb;
    n integer:=0; kind text; rowdata jsonb; expected text[]:=ARRAY[
        'account.insert','project.insert','fga.tuple.write','reconcile','audit','fga.tuple.write',
        'binding.insert','binding.subjects','fga.tuple.write','binding.ledger','binding.audit'];
BEGIN
    held:=kaname._authority_account_create_command_v1(proof,NULL,ARRAY['grant_pending']);
    IF held IS NULL OR pg_trigger_depth()<>0 OR p_at IS NULL OR NOT isfinite(p_at)
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR p_at IS DISTINCT FROM (proof->>'decision_at')::timestamptz
       OR p_at IS DISTINCT FROM (held->>'decision_at')::timestamptz THEN
        RAISE EXCEPTION 'account creation final decision differs' USING ERRCODE='42501';
    END IF;
    intent:=held->'intent';
    m:=kaname._authority_resource_manifest_v2();
    IF m->>'state' IS DISTINCT FROM 'final' OR m->'intent' IS DISTINCT FROM intent
       OR jsonb_array_length(m#>'{registration_program,commands}') IS DISTINCT FROM 11 THEN
        RAISE EXCEPTION 'account creation program differs' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_account_create_attempt SET phase='applying' WHERE singleton;
    PERFORM kaname.authority_resource_assert_body_v2(intent);
    stamp:=(kaname.authority_resource_crud_body_values_v3()->>'transaction_at')::timestamptz;
    IF NOT EXISTS(SELECT FROM ONLY kaname.users u WHERE u.id=intent#>>'{input,Account,OwnerUserID}') THEN
        RAISE EXCEPTION 'account owner missing' USING ERRCODE='23503', CONSTRAINT='accounts_owner_fk';
    END IF;
    FOR command IN SELECT value FROM jsonb_array_elements(m#>'{registration_program,commands}') LOOP
        n:=n+1;
        kind:=command->>'kind'; request:=command->'request';
        IF kind IS DISTINCT FROM expected[n] THEN
            RAISE EXCEPTION 'account creation command order differs' USING ERRCODE='42501';
        END IF;
        step:=kaname.authority_resource_crud_step_v3(kind,request);
        CASE kind
        WHEN 'account.insert' THEN
            INSERT INTO kaname.accounts AS a(id,name,description,labels,owner_user_id,created_at)
            VALUES(request->>'ID',request->>'Name',request->>'Description',coalesce(nullif(request->'Labels','null'::jsonb),'{}'::jsonb),request->>'OwnerUserID',stamp)
            ON CONFLICT DO NOTHING RETURNING to_jsonb(a) INTO account_row;
            IF NOT FOUND THEN
                IF EXISTS(SELECT FROM ONLY kaname.accounts a WHERE a.id=request->>'ID') THEN
                    RAISE EXCEPTION 'account identifier already assigned' USING ERRCODE='23505', CONSTRAINT='accounts_pkey';
                END IF;
                RAISE EXCEPTION 'account name already assigned' USING ERRCODE='23505', CONSTRAINT='accounts_name_unique';
            END IF;
            SET CONSTRAINTS kaname.accounts_quota_count,kaname.accounts_rate_admission IMMEDIATE;
            SET CONSTRAINTS kaname.accounts_quota_count,kaname.accounts_rate_admission DEFERRED;
        WHEN 'project.insert' THEN
            INSERT INTO kaname.projects(id,account_id,name,description,labels,created_at)
            VALUES(request->>'ID',request->>'AccountID',request->>'Name',request->>'Description',request->'Labels',stamp);
        WHEN 'fga.tuple.write' THEN
            INSERT INTO kaname.fga_outbox(id,event_type,payload,created_at)
            SELECT (item->>'id')::bigint, item#>>'{row,event_type}',item#>'{row,payload}',(item#>>'{row,created_at}')::timestamptz
            FROM jsonb_array_elements(kaname._authority_crud_fga_rows_v3(request,kind,step->'ids',n,stamp)) AS entries(item)
            ORDER BY (item->>'id')::bigint;
        WHEN 'reconcile' THEN
            rowdata:=step->'row';
            INSERT INTO kaname.resource_reconcile_outbox(id,event_type,object_type,object_id,created_at,attempt_count)
            OVERRIDING SYSTEM VALUE VALUES((rowdata->>'id')::bigint,rowdata->>'event_type',rowdata->>'object_type',
                rowdata->>'object_id',(rowdata->>'created_at')::timestamptz,0);
        WHEN 'audit','binding.audit' THEN
            rowdata:=step->'row';
            INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload,status,attempts,created_at,next_attempt_at)
            VALUES(rowdata->>'id',rowdata->>'event_type',rowdata->>'tenant_account_id',rowdata->'event_payload','pending',0,
                (rowdata->>'created_at')::timestamptz,(rowdata->>'next_attempt_at')::timestamptz);
        WHEN 'binding.insert' THEN
            SELECT x->'new' INTO STRICT rowdata FROM jsonb_array_elements(m->'writes') entries(x)
              WHERE x->'command'=to_jsonb(n) AND x->>'table'='access_bindings' AND x->>'operation'='INSERT';
            INSERT INTO kaname.access_bindings(id,subject_type,subject_id,role_id,resource_type,resource_id,status,
               granted_by_user_id,created_at,scope,deletion_protection,labels,target,target_digest,granted_relation,is_system)
            VALUES(rowdata->>'id',rowdata->>'subject_type',rowdata->>'subject_id',rowdata->>'role_id',
                rowdata->>'resource_type',rowdata->>'resource_id',rowdata->>'status',rowdata->>'granted_by_user_id',stamp,
                (rowdata->>'scope')::smallint,(rowdata->>'deletion_protection')::boolean,rowdata->'labels',
                rowdata->'target',rowdata->>'target_digest',rowdata->>'granted_relation',(rowdata->>'is_system')::boolean);
        WHEN 'binding.subjects' THEN
            INSERT INTO kaname.access_binding_subjects(binding_id,subject_type,subject_id,ordinal)
            VALUES(request->>'ID',request#>>'{Subjects,0,Type}',request#>>'{Subjects,0,ID}',0);
        WHEN 'binding.ledger' THEN
            INSERT INTO kaname.access_binding_emitted_tuples(binding_id,fga_user,relation,object,source)
            SELECT request->>'ID',x->>'User',x->>'Relation',x->>'Object','binding'
            FROM jsonb_array_elements(request->'Tuples') entries(x);
        ELSE RAISE EXCEPTION 'unrecognized account creation step' USING ERRCODE='42501';
        END CASE;
    END LOOP;
    PERFORM kaname._authority_crud_require_completion_v3(kaname._authority_resource_manifest_v2());
    UPDATE ONLY pg_temp.kaname_account_create_attempt SET phase='applied' WHERE singleton;
    RETURN jsonb_build_object('account',account_row,'binding_id',intent#>>'{input,OwnerBindingID}');
END;
$apply$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_account_create_insert_guard_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE proof jsonb; manifest jsonb;
BEGIN
    IF TG_RELID<>'kaname.accounts'::regclass OR TG_OP<>'INSERT' OR TG_LEVEL<>'ROW' OR TG_WHEN<>'BEFORE' THEN
        RAISE EXCEPTION 'invalid account insertion guard context' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS(SELECT FROM ONLY kaname.authority_account_create_executor WHERE singleton)
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c CROSS JOIN ONLY kaname.authority_semantic_identity a
          WHERE c.singleton AND a.singleton AND c.required_contract=1 AND a.phase IN ('prepared','active')) THEN
        RETURN NEW;
    END IF;
    proof:=kaname.authority_protocol_attestation();
    IF kaname._authority_account_create_command_v1(proof,NULL,ARRAY['applying']) IS NULL THEN
        RAISE EXCEPTION 'account insertion requires the enrolled creation program' USING ERRCODE='42501';
    END IF;
    manifest:=kaname._authority_resource_manifest_v2();
    IF manifest->>'state' IS DISTINCT FROM 'body' OR manifest->'object_command' IS DISTINCT FROM '1'::jsonb
       OR manifest#>>'{registration_program,commands,0,kind}' IS DISTINCT FROM 'account.insert'
       OR manifest->'registration_program_claimed' IS DISTINCT FROM 'true'::jsonb
       OR NOT EXISTS(SELECT FROM jsonb_array_elements(manifest->'writes') entries(w)
          WHERE w->>'table'='accounts' AND w->>'operation'='INSERT' AND w->'command'='1'::jsonb
            AND w->'new'=to_jsonb(NEW) AND w->'old'='null'::jsonb) THEN
        RAISE EXCEPTION 'account insertion differs from the exact first step' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END;
$guard$;
-- +goose StatementEnd

CREATE TRIGGER accounts_create_command_guard BEFORE INSERT ON kaname.accounts
    FOR EACH ROW EXECUTE FUNCTION kaname._authority_account_create_insert_guard_v1();

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_account_create_install_v1(p_runtime regrole,p_executor regrole) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE seat name; runtime_name name; fn regprocedure; grant_row record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    SELECT r.rolname,u.rolname INTO STRICT seat,runtime_name FROM pg_catalog.pg_roles r,pg_catalog.pg_roles u
    WHERE r.oid=p_executor::oid AND u.oid=p_runtime::oid;
    IF NOT kaname._authority_account_create_pair_v1(p_runtime::oid,runtime_name::text,p_executor::oid) THEN
        RAISE EXCEPTION 'enrolled account creation login pair required' USING ERRCODE='42501';
    END IF;
    LOCK TABLE ONLY kaname.authority_account_create_executor IN ACCESS EXCLUSIVE MODE;
    FOR grant_row IN SELECT a.grantee, r.rolname FROM pg_catalog.pg_class c
      CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
      LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
      WHERE c.oid='kaname.authority_account_create_executor'::regclass AND a.grantee<>c.relowner
    LOOP EXECUTE format('REVOKE ALL ON TABLE kaname.authority_account_create_executor FROM %s CASCADE',
        CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END); END LOOP;
    EXECUTE format('GRANT SELECT ON TABLE kaname.authority_account_create_executor TO %I',runtime_name);
    INSERT INTO kaname.authority_account_create_executor VALUES(true,p_runtime::oid,runtime_name,p_executor::oid,seat)
    ON CONFLICT(singleton) DO UPDATE SET runtime_oid=EXCLUDED.runtime_oid,runtime_name=EXCLUDED.runtime_name,
        executor_oid=EXCLUDED.executor_oid,executor_name=EXCLUDED.executor_name;
    FOREACH fn IN ARRAY ARRAY[
        'kaname.authority_account_create_ready_v1(oid,text)'::regprocedure,
        'kaname.authority_account_create_capture_v1(jsonb,integer,integer,oid,text)'::regprocedure,
        'kaname.authority_account_create_enter_v1(jsonb,jsonb,text,text,text,oid,text)'::regprocedure,
        'kaname.authority_account_create_prewait_v1(jsonb,integer,integer)'::regprocedure,
        'kaname.authority_account_create_clock_v1(jsonb,integer,integer)'::regprocedure,
        'kaname.authority_account_create_apply_v1(timestamptz)'::regprocedure]
    LOOP
        FOR grant_row IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
          CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
          LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
            CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END); END LOOP;
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,seat);
    END LOOP;
END;
$install$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_account_create_ready_v1(p_runtime oid,p_runtime_name text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE root oid:=current_user::regrole; seat oid:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
BEGIN
    RETURN seat IS NOT NULL AND current_setting('role')='none'
       AND kaname._authority_account_create_pair_v1(p_runtime,p_runtime_name,seat) IS TRUE
       AND kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS TRUE
       AND kaname._authority_full_contract_storage_v3() IS TRUE
       AND EXISTS(SELECT FROM ONLY kaname.authority_account_create_executor e WHERE e.singleton
           AND (e.runtime_oid,e.runtime_name::text,e.executor_oid,e.executor_name::text)
             =(p_runtime,p_runtime_name,seat,session_user::text))
       AND EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_account_create_executor'::regclass
           AND c.relowner=root AND c.relkind='r' AND c.relpersistence='p' AND NOT(c.relrowsecurity OR c.relforcerowsecurity)
           AND has_table_privilege(p_runtime,c.oid,'SELECT')
           AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE c.oid IN (i.inhrelid,i.inhparent))
           AND NOT EXISTS(SELECT FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attacl IS NOT NULL)
           AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',root))) a
               WHERE a.grantee<>root AND (a.grantee<>p_runtime OR a.privilege_type<>'SELECT' OR a.is_grantable)))
       AND EXISTS(SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid='kaname.accounts'::regclass
           AND t.tgname='accounts_create_command_guard' AND NOT t.tgisinternal AND t.tgenabled='O'
           AND t.tgtype=7 AND t.tgnargs=0 AND t.tgqual IS NULL AND t.tgfoid='kaname._authority_account_create_insert_guard_v1()'::regprocedure)
       AND NOT EXISTS(SELECT FROM unnest(ARRAY['accounts','projects','access_bindings','access_binding_subjects',
           'access_binding_emitted_tuples','audit_outbox','resource_reconcile_outbox','fga_outbox','resource_journal']) n
           WHERE NOT has_table_privilege(p_runtime,('kaname.'||n)::regclass,'INSERT'))
       AND NOT EXISTS(SELECT FROM unnest(ARRAY[
           'authority_resource_source_enter_v2(text,text[],jsonb,text,text,text)',
           'authority_resource_source_enter_v3(text,text[],jsonb,text,text,text)',
           'authority_resource_prewait_v2(jsonb,integer,integer)','authority_resource_finalize_v2(jsonb,integer,integer)',
           'authority_resource_assert_body_v2(jsonb)','authority_resource_crud_step_v3(text,jsonb)']) n
           WHERE has_function_privilege(seat,to_regprocedure('kaname.'||n),'EXECUTE'))
       AND NOT EXISTS(SELECT FROM (VALUES
           ('_authority_account_create_intent_v1(jsonb)','40e03d9815aacf00d50c2040248ac75dc35ec965bb2a6ae9fcfad4837ba2a6ee','plpgsql','i',false,false),
           ('_authority_account_create_pair_v1(oid,text,oid)','ca89ab6b30e3d19f96a375516fafa1b1eba6e294b19074c7a53f289f77c428ba','sql','s',true,false),
           ('_authority_account_create_command_v1(jsonb,jsonb,text[])','870aa34c227007ebb29164730073639cf54d8d8b15e42213b51fa5d8ffc101b8','plpgsql','s',true,false),
           ('_authority_account_create_acl_v1(jsonb,oid,text)','f66be4b31e632a6209ca2a0c432ff54e745cec5dbb50f005da4282a1c1b63c3d','plpgsql','s',true,false),
           ('_authority_account_create_insert_guard_v1()','b5afe50a37ea6980be5c20642e580f31edce26a56dfcc7ee8b07e220a5d86c50','plpgsql','v',true,false),
           ('authority_account_create_install_v1(regrole,regrole)','d9c94fbc7e0846a8749a8cc71aafb952b62832baff2bc797120d8a79fdf8e872','plpgsql','v',false,false),
           ('authority_account_create_capture_v1(jsonb,integer,integer,oid,text)','39f2860c8d5b6a5d30bd49eb54e9b579662c1c3cdbcd43ba524929430c136105','plpgsql','s',true,true),
           ('authority_account_create_enter_v1(jsonb,jsonb,text,text,text,oid,text)','77ec742496480adf5aaf4d3fade4a566fd73cb7da264460b81a240eb13a50b57','plpgsql','v',true,true),
           ('authority_account_create_prewait_v1(jsonb,integer,integer)','30d1d7485cea36302f38b4537ebd10c6d5f6d5f40084bafdcc5a4bf459b9bbcd','plpgsql','v',true,true),
           ('authority_account_create_clock_v1(jsonb,integer,integer)','3676de0b2c63ec16e6b47332d5b2d2cd963f320607622b1c8bbbd84401da5b46','plpgsql','v',true,true),
           ('authority_account_create_apply_v1(timestamptz)','eb84f6f755acffa997857609e7c41c8506a22a7c14731515e3ca616a54869959','plpgsql','v',true,true)
       ) x(signature,digest,language,vol,definer,exported)
       WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_proc f JOIN pg_catalog.pg_language l ON l.oid=f.prolang
           WHERE f.oid=to_regprocedure('kaname.'||x.signature) AND f.proowner=root AND f.prokind='f'
           AND l.lanname=x.language AND f.prosecdef=x.definer AND f.provolatile::text=x.vol
           AND NOT(f.proisstrict OR f.proleakproof) AND f.proparallel='u' AND f.prosupport=0 AND f.pronargdefaults=0
           AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')=x.digest
           AND (NOT x.exported OR has_function_privilege(seat,f.oid,'EXECUTE'))
           AND NOT EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',root))) a WHERE a.grantee<>root
               AND (NOT x.exported OR a.grantee<>seat OR a.is_grantable OR a.privilege_type<>'EXECUTE'))));
END;
$ready$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE grant_row record; fn regprocedure;
BEGIN
    FOR grant_row IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_class c
      CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
      LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
      WHERE c.oid='kaname.authority_account_create_executor'::regclass AND a.grantee<>c.relowner
    LOOP EXECUTE format('REVOKE ALL ON TABLE kaname.authority_account_create_executor FROM %s CASCADE',
        CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END); END LOOP;
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_account_create_intent_v1(jsonb)'::regprocedure,
        'kaname._authority_account_create_pair_v1(oid,text,oid)'::regprocedure,
        'kaname._authority_account_create_command_v1(jsonb,jsonb,text[])'::regprocedure,
        'kaname._authority_account_create_acl_v1(jsonb,oid,text)'::regprocedure,
        'kaname._authority_account_create_insert_guard_v1()'::regprocedure,
        'kaname.authority_account_create_install_v1(regrole,regrole)'::regprocedure,
        'kaname.authority_account_create_capture_v1(jsonb,integer,integer,oid,text)'::regprocedure,
        'kaname.authority_account_create_enter_v1(jsonb,jsonb,text,text,text,oid,text)'::regprocedure,
        'kaname.authority_account_create_prewait_v1(jsonb,integer,integer)'::regprocedure,
        'kaname.authority_account_create_clock_v1(jsonb,integer,integer)'::regprocedure,
        'kaname.authority_account_create_apply_v1(timestamptz)'::regprocedure,
        'kaname.authority_account_create_ready_v1(oid,text)'::regprocedure]
    LOOP
        FOR grant_row IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc f
          CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
          LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE f.oid=fn AND a.grantee<>f.proowner
        LOOP EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
            CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END); END LOOP;
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $profile$
DECLARE
    item record; change jsonb; fn regprocedure; original text; rewritten text; definition text; marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_resource_crud_prepare_v3(jsonb,integer,integer)',
         'dd929f22c0603f1d9e669e2c37c5911c2c89f9ad6494994bb9c035d0fe9c3d7b',
         'a825fdacfbf44d7420fd98bc7ad3587a035963113f1000781219340382d03028',$changes$[
 [
  "proof->>'writer_contract' IS DISTINCT FROM '2'",
  "(proof->>'writer_contract' IS DISTINCT FROM '2' AND kaname._authority_account_create_command_v1(proof,intent,ARRAY['prewait']) IS NULL)"
 ]
]$changes$::jsonb),
        ('_authority_crud_relation_wait_v3(jsonb,jsonb,jsonb,integer)',
         '424927c26adc58d65a55a4567766054c378f1340662d0401146e5e2dac2f0bad',
         'e6cac2a3cf5577f8633e9c63e0db17337b15b71b4b02efebc54762bd69e9d31f',$changes$[
 [
  "proof->>'writer_contract' IS DISTINCT FROM '2'",
  "(proof->>'writer_contract' IS DISTINCT FROM '2' AND kaname._authority_account_create_command_v1(proof,p_intent,ARRAY['prewait']) IS NULL)"
 ]
]$changes$::jsonb),
        ('_authority_crud_tuple_wait_v3(text,jsonb,boolean,integer,integer)',
         '8ebecbc122a5558910017569ac3ea927ad37ea4066dec179a253807b4c5d9574',
         'b1278b5e09a45daf539aa405ffcb52a7a6de6e3f93dac475f10c43cf0463cfd7',$changes$[
 [
  "proof->>'writer_contract' IS DISTINCT FROM '2'",
  "(proof->>'writer_contract' IS DISTINCT FROM '2' AND kaname._authority_account_create_command_v1(proof,NULL,ARRAY['prewait']) IS NULL)"
 ],
 [
  "invoker:=(proof->>'invoker_oid')::oid;",
  "invoker:=kaname._authority_account_create_acl_v1(proof,(proof->>'invoker_oid')::oid,'prewait');"
 ]
]$changes$::jsonb),
        ('_authority_crud_unique_wait_v3(text,jsonb,integer,integer)',
         'ded94e6b1bf461dfaf9753a2e71dc73f45f474826b1d7a2f950e097c455629b0',
         '511969a6e9818902fcf3026c4f49218c7159d4fe39a48637632ae07eca705c9f',$changes$[
 [
  "proof->>'writer_contract' IS DISTINCT FROM '2'",
  "(proof->>'writer_contract' IS DISTINCT FROM '2' AND kaname._authority_account_create_command_v1(proof,NULL,ARRAY['prewait']) IS NULL)"
 ],
 [
  "invoker:=(proof->>'invoker_oid')::oid;",
  "invoker:=kaname._authority_account_create_acl_v1(proof,(proof->>'invoker_oid')::oid,'prewait');"
 ]
]$changes$::jsonb),
        ('_authority_resource_crud_store_v3(jsonb)',
         'b3c4cf46195b7a32a2454911b29c8ea51a0e37741ca98380890e911f4e765135',
         '599d4c58a9ce8cbc0df94696d6909b10ba7d764ab9849a60012165b3102427b8',$changes$[
 [
  "proof->>'writer_contract' IS DISTINCT FROM '2'",
  "(proof->>'writer_contract' IS DISTINCT FROM '2' AND kaname._authority_account_create_command_v1(proof,p_compiled->'intent',ARRAY['prewait']) IS NULL)"
 ]
]$changes$::jsonb),
        ('_authority_crud_manifest_domain_v3(jsonb)',
         '72c12f24e9c426b44fcc41b7690423a30675175589cd2ea6554beb48ad555387',
         'afbe1277600f8ec9aefc282bc668cf98b6d31a865b0c884dbce689b93d44d01e',$changes$[
 [
  "proof->>'writer_contract' IS DISTINCT FROM '2'",
  "(proof->>'writer_contract' IS DISTINCT FROM '2' AND kaname._authority_account_create_command_v1(proof,p_manifest->'intent',ARRAY['clock','applying','applied']) IS NULL)"
 ]
]$changes$::jsonb),
        ('_authority_crud_sequence_wait_v3(text,integer,integer)',
         '3b40419c3cbb8e156a2926933f7d7075a93129fa34c2294122dcd04f9cf76edf',
         'e62e488908a80ee2c3abe62f29ecaafad15958578e59354c4a3b6ea7170048e8',$changes$[
 [
  "invoker:=(proof->>'invoker_oid')::oid;",
  "invoker:=kaname._authority_account_create_acl_v1(proof,(proof->>'invoker_oid')::oid,'prewait');"
 ]
]$changes$::jsonb),
        ('_authority_resource_audit_capture_wait_v2(jsonb,integer,integer,boolean)',
         'bc9edcfae999b14acee5ab0d716592f5fb91c93d69cd92e29e0b46e39c35abb6',
         '324798bce5259ce63f82372dca95960cac95f45f724c393358ef140ea099d879',$changes$[
 [
  "invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);",
  "invoker:=kaname._authority_account_create_acl_v1(proof,kaname._authority_resource_first_registration_write_oid_v1(proof),'prewait');"
 ]
]$changes$::jsonb),
        ('_authority_resource_reconcile_wait_v2(integer,integer)',
         '993fde17ebf7d3c9658aeff21535f3a64c15c9bccc492b33bfc3df4b92487933',
         '90e774fa6c461c56e2d950dc9d37ba080f709d0e95b0d284434fd3e4e36be6ec',$changes$[
 [
  "invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);",
  "invoker:=kaname._authority_account_create_acl_v1(proof,kaname._authority_resource_first_registration_write_oid_v1(proof),'prewait');"
 ]
]$changes$::jsonb),
        ('authority_resource_fold_body_v2(text,jsonb,timestamptz)',
         'e70550da9069c94673dd8359830767f2f518f0f56a5d0cb8ea7870a44243d53c',
         'f717315804f4ea2416e6cfc80f1392c9d5e8041081e9664b18d333f6632ab2aa',$changes$[
 [
  "invoker:=(manifest->>'invoker_oid')::oid;",
  "invoker:=kaname._authority_account_create_acl_v1(kaname.authority_protocol_attestation(),(manifest->>'invoker_oid')::oid,'applying');"
 ]
]$changes$::jsonb),
        ('authority_resource_assert_body_v2(jsonb)',
         '6aeb29fc8290e51a32a03b5902b485305bd2736b80f9a328fac55cea738ac3a1',
         '5d2ac6edb324e892d092f42e12611cb3746c7a790fb43d0865e5d97722f57285',$changes$[
 [
  " IF manifest->>'state' IS DISTINCT FROM 'final' OR p_intent IS DISTINCT FROM manifest->'intent'",
  " IF to_regclass('pg_temp.kaname_account_create_attempt') IS NOT NULL AND manifest->'intent'->>'command'='account.create' THEN\n  PERFORM kaname._authority_account_create_command_v1(kaname.authority_protocol_attestation(),p_intent,ARRAY['applying']);\n END IF;\n IF manifest->>'state' IS DISTINCT FROM 'final' OR p_intent IS DISTINCT FROM manifest->'intent'"
 ]
]$changes$::jsonb),
        ('_authority_crud_storage_v3()',
         'fe014e9a4b3451d35209b249e97706e3077c593ef9762a61a9d5cb44037eec33',
         'ac973b18ccdc5dcb428405a5fc7720d7639e58e4de56989524470363eab21c51',$changes$[
 [
  "dd929f22c0603f1d9e669e2c37c5911c2c89f9ad6494994bb9c035d0fe9c3d7b",
  "a825fdacfbf44d7420fd98bc7ad3587a035963113f1000781219340382d03028"
 ],
 [
  "424927c26adc58d65a55a4567766054c378f1340662d0401146e5e2dac2f0bad",
  "e6cac2a3cf5577f8633e9c63e0db17337b15b71b4b02efebc54762bd69e9d31f"
 ],
 [
  "8ebecbc122a5558910017569ac3ea927ad37ea4066dec179a253807b4c5d9574",
  "b1278b5e09a45daf539aa405ffcb52a7a6de6e3f93dac475f10c43cf0463cfd7"
 ],
 [
  "ded94e6b1bf461dfaf9753a2e71dc73f45f474826b1d7a2f950e097c455629b0",
  "511969a6e9818902fcf3026c4f49218c7159d4fe39a48637632ae07eca705c9f"
 ],
 [
  "b3c4cf46195b7a32a2454911b29c8ea51a0e37741ca98380890e911f4e765135",
  "599d4c58a9ce8cbc0df94696d6909b10ba7d764ab9849a60012165b3102427b8"
 ],
 [
  "72c12f24e9c426b44fcc41b7690423a30675175589cd2ea6554beb48ad555387",
  "afbe1277600f8ec9aefc282bc668cf98b6d31a865b0c884dbce689b93d44d01e"
 ],
 [
  "3b40419c3cbb8e156a2926933f7d7075a93129fa34c2294122dcd04f9cf76edf",
  "e62e488908a80ee2c3abe62f29ecaafad15958578e59354c4a3b6ea7170048e8"
 ],
 [
  "bc9edcfae999b14acee5ab0d716592f5fb91c93d69cd92e29e0b46e39c35abb6",
  "324798bce5259ce63f82372dca95960cac95f45f724c393358ef140ea099d879"
 ],
 [
  "993fde17ebf7d3c9658aeff21535f3a64c15c9bccc492b33bfc3df4b92487933",
  "90e774fa6c461c56e2d950dc9d37ba080f709d0e95b0d284434fd3e4e36be6ec"
 ],
 [
  "e70550da9069c94673dd8359830767f2f518f0f56a5d0cb8ea7870a44243d53c",
  "f717315804f4ea2416e6cfc80f1392c9d5e8041081e9664b18d333f6632ab2aa"
 ],
 [
  "6aeb29fc8290e51a32a03b5902b485305bd2736b80f9a328fac55cea738ac3a1",
  "5d2ac6edb324e892d092f42e12611cb3746c7a790fb43d0865e5d97722f57285"
 ],
 [
  " ('_authority_sa_create_insert_guard_v1()','ae23dece91146d38c5b43a1bb2464ca0c9ca143bb8e7f53569cabf8065f508de',true,'v',true,'private'),",
  " ('_authority_account_create_intent_v1(jsonb)','40e03d9815aacf00d50c2040248ac75dc35ec965bb2a6ae9fcfad4837ba2a6ee',false,'i',true,'private'),\n ('_authority_account_create_pair_v1(oid,text,oid)','ca89ab6b30e3d19f96a375516fafa1b1eba6e294b19074c7a53f289f77c428ba',true,'s',true,'private'),\n ('_authority_account_create_command_v1(jsonb,jsonb,text[])','870aa34c227007ebb29164730073639cf54d8d8b15e42213b51fa5d8ffc101b8',true,'s',true,'private'),\n ('_authority_account_create_acl_v1(jsonb,oid,text)','f66be4b31e632a6209ca2a0c432ff54e745cec5dbb50f005da4282a1c1b63c3d',true,'s',true,'private'),\n ('_authority_account_create_insert_guard_v1()','b5afe50a37ea6980be5c20642e580f31edce26a56dfcc7ee8b07e220a5d86c50',true,'v',true,'private'),\n ('authority_account_create_install_v1(regrole,regrole)','d9c94fbc7e0846a8749a8cc71aafb952b62832baff2bc797120d8a79fdf8e872',false,'v',true,'private'),\n ('authority_account_create_capture_v1(jsonb,integer,integer,oid,text)','39f2860c8d5b6a5d30bd49eb54e9b579662c1c3cdbcd43ba524929430c136105',true,'s',true,'role_login'),\n ('authority_account_create_enter_v1(jsonb,jsonb,text,text,text,oid,text)','77ec742496480adf5aaf4d3fade4a566fd73cb7da264460b81a240eb13a50b57',true,'v',true,'role_login'),\n ('authority_account_create_prewait_v1(jsonb,integer,integer)','30d1d7485cea36302f38b4537ebd10c6d5f6d5f40084bafdcc5a4bf459b9bbcd',true,'v',true,'role_login'),\n ('authority_account_create_clock_v1(jsonb,integer,integer)','3676de0b2c63ec16e6b47332d5b2d2cd963f320607622b1c8bbbd84401da5b46',true,'v',true,'role_login'),\n ('authority_account_create_apply_v1(timestamptz)','eb84f6f755acffa997857609e7c41c8506a22a7c14731515e3ca616a54869959',true,'v',true,'role_login'),\n ('authority_account_create_ready_v1(oid,text)','855e5d12b9afae796b5b452b4ff9fe4afa3072a80889c2cb63074b2c3aef1bf6',true,'s',true,'role_login'),\n ('_authority_sa_create_insert_guard_v1()','ae23dece91146d38c5b43a1bb2464ca0c9ca143bb8e7f53569cabf8065f508de',true,'v',true,'private'),"
 ],
 [
  " ('accounts','accounts_resource_journal_insert_trg','resource_journal_emit()',5,1,'6163636f756e7400',false,NULL,NULL),",
  " ('accounts','accounts_create_command_guard','_authority_account_create_insert_guard_v1()',7,0,'',false,NULL,NULL),\n ('accounts','accounts_resource_journal_insert_trg','resource_journal_emit()',5,1,'6163636f756e7400',false,NULL,NULL),"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         'e77dc1a435d7a5edcc6a8e161f9a1b97fb5e18e4a93fec83fcc1be1e13da2e0f',
         'b19cd04e3d68ec8b968e09d9678fa8a115f478f4ab2d38fedafa287eafb0c89c',$changes$[
 [
  "fe014e9a4b3451d35209b249e97706e3077c593ef9762a61a9d5cb44037eec33",
  "ac973b18ccdc5dcb428405a5fc7720d7639e58e4de56989524470363eab21c51"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '85bff9c9026c13788391f210f056925b0cdd40fbd121bdbaa672b47939e80cb6',
         'ab6675a89fb1de7172c7d698afdfaf5c449138f040b16b00f7bea6dbe6c14da9',$changes$[
 [
  "fe014e9a4b3451d35209b249e97706e3077c593ef9762a61a9d5cb44037eec33",
  "ac973b18ccdc5dcb428405a5fc7720d7639e58e4de56989524470363eab21c51"
 ],
 [
  "e77dc1a435d7a5edcc6a8e161f9a1b97fb5e18e4a93fec83fcc1be1e13da2e0f",
  "b19cd04e3d68ec8b968e09d9678fa8a115f478f4ab2d38fedafa287eafb0c89c"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'd718abc421b9ff054145a11b85d166a29f54898229429443630e6dede649a320',
         '8c1773eb4ad2b0d503dcb410deebd43193028c7d6c9e5cf87e9e03ea879e92a9',$changes$[
 [
  "e77dc1a435d7a5edcc6a8e161f9a1b97fb5e18e4a93fec83fcc1be1e13da2e0f",
  "b19cd04e3d68ec8b968e09d9678fa8a115f478f4ab2d38fedafa287eafb0c89c"
 ]
]$changes$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '76a36f43cac45d7ab6947b355b28567e8a2cee6c1e4d37294ffbc26ee878e633',
         '2b14777c34708b2a68a0373cf0364d927831710a94ccbde68ce72818635d8397',$changes$[
 [
  "d718abc421b9ff054145a11b85d166a29f54898229429443630e6dede649a320",
  "8c1773eb4ad2b0d503dcb410deebd43193028c7d6c9e5cf87e9e03ea879e92a9"
 ]
]$changes$::jsonb)
    ) patch(signature,previous,installed,changes) LOOP        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.previous
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'account creation contract predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR change IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
            IF octet_length(rewritten)-octet_length(replace(rewritten,change->>0,''))<>octet_length(change->>0) THEN
                RAISE EXCEPTION 'account creation contract replacement is ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,change->>0,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'account creation contract body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(rewritten));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'account creation installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'account creation storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$profile$;
-- +goose StatementEnd


-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
-- +goose StatementBegin
DO $enrolled$
BEGIN
    IF EXISTS(SELECT FROM ONLY kaname.authority_account_create_executor) THEN
        RAISE EXCEPTION 'drain and unenroll account creation before removing its insertion guard' USING ERRCODE='55000';
    END IF;
END;
$enrolled$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $profile$
DECLARE
    item record; change jsonb; fn regprocedure; original text; rewritten text; definition text; marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '2b14777c34708b2a68a0373cf0364d927831710a94ccbde68ce72818635d8397',
         '76a36f43cac45d7ab6947b355b28567e8a2cee6c1e4d37294ffbc26ee878e633',$changes$[
 [
  "8c1773eb4ad2b0d503dcb410deebd43193028c7d6c9e5cf87e9e03ea879e92a9",
  "d718abc421b9ff054145a11b85d166a29f54898229429443630e6dede649a320"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '8c1773eb4ad2b0d503dcb410deebd43193028c7d6c9e5cf87e9e03ea879e92a9',
         'd718abc421b9ff054145a11b85d166a29f54898229429443630e6dede649a320',$changes$[
 [
  "b19cd04e3d68ec8b968e09d9678fa8a115f478f4ab2d38fedafa287eafb0c89c",
  "e77dc1a435d7a5edcc6a8e161f9a1b97fb5e18e4a93fec83fcc1be1e13da2e0f"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'ab6675a89fb1de7172c7d698afdfaf5c449138f040b16b00f7bea6dbe6c14da9',
         '85bff9c9026c13788391f210f056925b0cdd40fbd121bdbaa672b47939e80cb6',$changes$[
 [
  "b19cd04e3d68ec8b968e09d9678fa8a115f478f4ab2d38fedafa287eafb0c89c",
  "e77dc1a435d7a5edcc6a8e161f9a1b97fb5e18e4a93fec83fcc1be1e13da2e0f"
 ],
 [
  "ac973b18ccdc5dcb428405a5fc7720d7639e58e4de56989524470363eab21c51",
  "fe014e9a4b3451d35209b249e97706e3077c593ef9762a61a9d5cb44037eec33"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         'b19cd04e3d68ec8b968e09d9678fa8a115f478f4ab2d38fedafa287eafb0c89c',
         'e77dc1a435d7a5edcc6a8e161f9a1b97fb5e18e4a93fec83fcc1be1e13da2e0f',$changes$[
 [
  "ac973b18ccdc5dcb428405a5fc7720d7639e58e4de56989524470363eab21c51",
  "fe014e9a4b3451d35209b249e97706e3077c593ef9762a61a9d5cb44037eec33"
 ]
]$changes$::jsonb),
        ('_authority_crud_storage_v3()',
         'ac973b18ccdc5dcb428405a5fc7720d7639e58e4de56989524470363eab21c51',
         'fe014e9a4b3451d35209b249e97706e3077c593ef9762a61a9d5cb44037eec33',$changes$[
 [
  " ('accounts','accounts_create_command_guard','_authority_account_create_insert_guard_v1()',7,0,'',false,NULL,NULL),\n ('accounts','accounts_resource_journal_insert_trg','resource_journal_emit()',5,1,'6163636f756e7400',false,NULL,NULL),",
  " ('accounts','accounts_resource_journal_insert_trg','resource_journal_emit()',5,1,'6163636f756e7400',false,NULL,NULL),"
 ],
 [
  " ('_authority_account_create_intent_v1(jsonb)','40e03d9815aacf00d50c2040248ac75dc35ec965bb2a6ae9fcfad4837ba2a6ee',false,'i',true,'private'),\n ('_authority_account_create_pair_v1(oid,text,oid)','ca89ab6b30e3d19f96a375516fafa1b1eba6e294b19074c7a53f289f77c428ba',true,'s',true,'private'),\n ('_authority_account_create_command_v1(jsonb,jsonb,text[])','870aa34c227007ebb29164730073639cf54d8d8b15e42213b51fa5d8ffc101b8',true,'s',true,'private'),\n ('_authority_account_create_acl_v1(jsonb,oid,text)','f66be4b31e632a6209ca2a0c432ff54e745cec5dbb50f005da4282a1c1b63c3d',true,'s',true,'private'),\n ('_authority_account_create_insert_guard_v1()','b5afe50a37ea6980be5c20642e580f31edce26a56dfcc7ee8b07e220a5d86c50',true,'v',true,'private'),\n ('authority_account_create_install_v1(regrole,regrole)','d9c94fbc7e0846a8749a8cc71aafb952b62832baff2bc797120d8a79fdf8e872',false,'v',true,'private'),\n ('authority_account_create_capture_v1(jsonb,integer,integer,oid,text)','39f2860c8d5b6a5d30bd49eb54e9b579662c1c3cdbcd43ba524929430c136105',true,'s',true,'role_login'),\n ('authority_account_create_enter_v1(jsonb,jsonb,text,text,text,oid,text)','77ec742496480adf5aaf4d3fade4a566fd73cb7da264460b81a240eb13a50b57',true,'v',true,'role_login'),\n ('authority_account_create_prewait_v1(jsonb,integer,integer)','30d1d7485cea36302f38b4537ebd10c6d5f6d5f40084bafdcc5a4bf459b9bbcd',true,'v',true,'role_login'),\n ('authority_account_create_clock_v1(jsonb,integer,integer)','3676de0b2c63ec16e6b47332d5b2d2cd963f320607622b1c8bbbd84401da5b46',true,'v',true,'role_login'),\n ('authority_account_create_apply_v1(timestamptz)','eb84f6f755acffa997857609e7c41c8506a22a7c14731515e3ca616a54869959',true,'v',true,'role_login'),\n ('authority_account_create_ready_v1(oid,text)','855e5d12b9afae796b5b452b4ff9fe4afa3072a80889c2cb63074b2c3aef1bf6',true,'s',true,'role_login'),\n ('_authority_sa_create_insert_guard_v1()','ae23dece91146d38c5b43a1bb2464ca0c9ca143bb8e7f53569cabf8065f508de',true,'v',true,'private'),",
  " ('_authority_sa_create_insert_guard_v1()','ae23dece91146d38c5b43a1bb2464ca0c9ca143bb8e7f53569cabf8065f508de',true,'v',true,'private'),"
 ],
 [
  "5d2ac6edb324e892d092f42e12611cb3746c7a790fb43d0865e5d97722f57285",
  "6aeb29fc8290e51a32a03b5902b485305bd2736b80f9a328fac55cea738ac3a1"
 ],
 [
  "f717315804f4ea2416e6cfc80f1392c9d5e8041081e9664b18d333f6632ab2aa",
  "e70550da9069c94673dd8359830767f2f518f0f56a5d0cb8ea7870a44243d53c"
 ],
 [
  "90e774fa6c461c56e2d950dc9d37ba080f709d0e95b0d284434fd3e4e36be6ec",
  "993fde17ebf7d3c9658aeff21535f3a64c15c9bccc492b33bfc3df4b92487933"
 ],
 [
  "324798bce5259ce63f82372dca95960cac95f45f724c393358ef140ea099d879",
  "bc9edcfae999b14acee5ab0d716592f5fb91c93d69cd92e29e0b46e39c35abb6"
 ],
 [
  "e62e488908a80ee2c3abe62f29ecaafad15958578e59354c4a3b6ea7170048e8",
  "3b40419c3cbb8e156a2926933f7d7075a93129fa34c2294122dcd04f9cf76edf"
 ],
 [
  "afbe1277600f8ec9aefc282bc668cf98b6d31a865b0c884dbce689b93d44d01e",
  "72c12f24e9c426b44fcc41b7690423a30675175589cd2ea6554beb48ad555387"
 ],
 [
  "599d4c58a9ce8cbc0df94696d6909b10ba7d764ab9849a60012165b3102427b8",
  "b3c4cf46195b7a32a2454911b29c8ea51a0e37741ca98380890e911f4e765135"
 ],
 [
  "511969a6e9818902fcf3026c4f49218c7159d4fe39a48637632ae07eca705c9f",
  "ded94e6b1bf461dfaf9753a2e71dc73f45f474826b1d7a2f950e097c455629b0"
 ],
 [
  "b1278b5e09a45daf539aa405ffcb52a7a6de6e3f93dac475f10c43cf0463cfd7",
  "8ebecbc122a5558910017569ac3ea927ad37ea4066dec179a253807b4c5d9574"
 ],
 [
  "e6cac2a3cf5577f8633e9c63e0db17337b15b71b4b02efebc54762bd69e9d31f",
  "424927c26adc58d65a55a4567766054c378f1340662d0401146e5e2dac2f0bad"
 ],
 [
  "a825fdacfbf44d7420fd98bc7ad3587a035963113f1000781219340382d03028",
  "dd929f22c0603f1d9e669e2c37c5911c2c89f9ad6494994bb9c035d0fe9c3d7b"
 ]
]$changes$::jsonb),
        ('authority_resource_assert_body_v2(jsonb)',
         '5d2ac6edb324e892d092f42e12611cb3746c7a790fb43d0865e5d97722f57285',
         '6aeb29fc8290e51a32a03b5902b485305bd2736b80f9a328fac55cea738ac3a1',$changes$[
 [
  " IF to_regclass('pg_temp.kaname_account_create_attempt') IS NOT NULL AND manifest->'intent'->>'command'='account.create' THEN\n  PERFORM kaname._authority_account_create_command_v1(kaname.authority_protocol_attestation(),p_intent,ARRAY['applying']);\n END IF;\n IF manifest->>'state' IS DISTINCT FROM 'final' OR p_intent IS DISTINCT FROM manifest->'intent'",
  " IF manifest->>'state' IS DISTINCT FROM 'final' OR p_intent IS DISTINCT FROM manifest->'intent'"
 ]
]$changes$::jsonb),
        ('authority_resource_fold_body_v2(text,jsonb,timestamptz)',
         'f717315804f4ea2416e6cfc80f1392c9d5e8041081e9664b18d333f6632ab2aa',
         'e70550da9069c94673dd8359830767f2f518f0f56a5d0cb8ea7870a44243d53c',$changes$[
 [
  "invoker:=kaname._authority_account_create_acl_v1(kaname.authority_protocol_attestation(),(manifest->>'invoker_oid')::oid,'applying');",
  "invoker:=(manifest->>'invoker_oid')::oid;"
 ]
]$changes$::jsonb),
        ('_authority_resource_reconcile_wait_v2(integer,integer)',
         '90e774fa6c461c56e2d950dc9d37ba080f709d0e95b0d284434fd3e4e36be6ec',
         '993fde17ebf7d3c9658aeff21535f3a64c15c9bccc492b33bfc3df4b92487933',$changes$[
 [
  "invoker:=kaname._authority_account_create_acl_v1(proof,kaname._authority_resource_first_registration_write_oid_v1(proof),'prewait');",
  "invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);"
 ]
]$changes$::jsonb),
        ('_authority_resource_audit_capture_wait_v2(jsonb,integer,integer,boolean)',
         '324798bce5259ce63f82372dca95960cac95f45f724c393358ef140ea099d879',
         'bc9edcfae999b14acee5ab0d716592f5fb91c93d69cd92e29e0b46e39c35abb6',$changes$[
 [
  "invoker:=kaname._authority_account_create_acl_v1(proof,kaname._authority_resource_first_registration_write_oid_v1(proof),'prewait');",
  "invoker:=kaname._authority_resource_first_registration_write_oid_v1(proof);"
 ]
]$changes$::jsonb),
        ('_authority_crud_sequence_wait_v3(text,integer,integer)',
         'e62e488908a80ee2c3abe62f29ecaafad15958578e59354c4a3b6ea7170048e8',
         '3b40419c3cbb8e156a2926933f7d7075a93129fa34c2294122dcd04f9cf76edf',$changes$[
 [
  "invoker:=kaname._authority_account_create_acl_v1(proof,(proof->>'invoker_oid')::oid,'prewait');",
  "invoker:=(proof->>'invoker_oid')::oid;"
 ]
]$changes$::jsonb),
        ('_authority_crud_manifest_domain_v3(jsonb)',
         'afbe1277600f8ec9aefc282bc668cf98b6d31a865b0c884dbce689b93d44d01e',
         '72c12f24e9c426b44fcc41b7690423a30675175589cd2ea6554beb48ad555387',$changes$[
 [
  "(proof->>'writer_contract' IS DISTINCT FROM '2' AND kaname._authority_account_create_command_v1(proof,p_manifest->'intent',ARRAY['clock','applying','applied']) IS NULL)",
  "proof->>'writer_contract' IS DISTINCT FROM '2'"
 ]
]$changes$::jsonb),
        ('_authority_resource_crud_store_v3(jsonb)',
         '599d4c58a9ce8cbc0df94696d6909b10ba7d764ab9849a60012165b3102427b8',
         'b3c4cf46195b7a32a2454911b29c8ea51a0e37741ca98380890e911f4e765135',$changes$[
 [
  "(proof->>'writer_contract' IS DISTINCT FROM '2' AND kaname._authority_account_create_command_v1(proof,p_compiled->'intent',ARRAY['prewait']) IS NULL)",
  "proof->>'writer_contract' IS DISTINCT FROM '2'"
 ]
]$changes$::jsonb),
        ('_authority_crud_unique_wait_v3(text,jsonb,integer,integer)',
         '511969a6e9818902fcf3026c4f49218c7159d4fe39a48637632ae07eca705c9f',
         'ded94e6b1bf461dfaf9753a2e71dc73f45f474826b1d7a2f950e097c455629b0',$changes$[
 [
  "invoker:=kaname._authority_account_create_acl_v1(proof,(proof->>'invoker_oid')::oid,'prewait');",
  "invoker:=(proof->>'invoker_oid')::oid;"
 ],
 [
  "(proof->>'writer_contract' IS DISTINCT FROM '2' AND kaname._authority_account_create_command_v1(proof,NULL,ARRAY['prewait']) IS NULL)",
  "proof->>'writer_contract' IS DISTINCT FROM '2'"
 ]
]$changes$::jsonb),
        ('_authority_crud_tuple_wait_v3(text,jsonb,boolean,integer,integer)',
         'b1278b5e09a45daf539aa405ffcb52a7a6de6e3f93dac475f10c43cf0463cfd7',
         '8ebecbc122a5558910017569ac3ea927ad37ea4066dec179a253807b4c5d9574',$changes$[
 [
  "invoker:=kaname._authority_account_create_acl_v1(proof,(proof->>'invoker_oid')::oid,'prewait');",
  "invoker:=(proof->>'invoker_oid')::oid;"
 ],
 [
  "(proof->>'writer_contract' IS DISTINCT FROM '2' AND kaname._authority_account_create_command_v1(proof,NULL,ARRAY['prewait']) IS NULL)",
  "proof->>'writer_contract' IS DISTINCT FROM '2'"
 ]
]$changes$::jsonb),
        ('_authority_crud_relation_wait_v3(jsonb,jsonb,jsonb,integer)',
         'e6cac2a3cf5577f8633e9c63e0db17337b15b71b4b02efebc54762bd69e9d31f',
         '424927c26adc58d65a55a4567766054c378f1340662d0401146e5e2dac2f0bad',$changes$[
 [
  "(proof->>'writer_contract' IS DISTINCT FROM '2' AND kaname._authority_account_create_command_v1(proof,p_intent,ARRAY['prewait']) IS NULL)",
  "proof->>'writer_contract' IS DISTINCT FROM '2'"
 ]
]$changes$::jsonb),
        ('_authority_resource_crud_prepare_v3(jsonb,integer,integer)',
         'a825fdacfbf44d7420fd98bc7ad3587a035963113f1000781219340382d03028',
         'dd929f22c0603f1d9e669e2c37c5911c2c89f9ad6494994bb9c035d0fe9c3d7b',$changes$[
 [
  "(proof->>'writer_contract' IS DISTINCT FROM '2' AND kaname._authority_account_create_command_v1(proof,intent,ARRAY['prewait']) IS NULL)",
  "proof->>'writer_contract' IS DISTINCT FROM '2'"
 ]
]$changes$::jsonb)
    ) patch(signature,previous,installed,changes) LOOP        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.previous
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'account creation contract predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR change IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
            IF octet_length(rewritten)-octet_length(replace(rewritten,change->>0,''))<>octet_length(change->>0) THEN
                RAISE EXCEPTION 'account creation contract replacement is ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,change->>0,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'account creation contract body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(rewritten));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'account creation installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'account creation storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$profile$;
-- +goose StatementEnd


DROP TRIGGER accounts_create_command_guard ON kaname.accounts;
DROP FUNCTION kaname.authority_account_create_ready_v1(oid,text);
DROP FUNCTION kaname.authority_account_create_apply_v1(timestamptz);
DROP FUNCTION kaname.authority_account_create_clock_v1(jsonb,integer,integer);
DROP FUNCTION kaname.authority_account_create_prewait_v1(jsonb,integer,integer);
DROP FUNCTION kaname.authority_account_create_enter_v1(jsonb,jsonb,text,text,text,oid,text);
DROP FUNCTION kaname.authority_account_create_capture_v1(jsonb,integer,integer,oid,text);
DROP FUNCTION kaname.authority_account_create_install_v1(regrole,regrole);
DROP FUNCTION kaname._authority_account_create_insert_guard_v1();
DROP FUNCTION kaname._authority_account_create_acl_v1(jsonb,oid,text);
DROP FUNCTION kaname._authority_account_create_command_v1(jsonb,jsonb,text[]);
DROP FUNCTION kaname._authority_account_create_pair_v1(oid,text,oid);
DROP FUNCTION kaname._authority_account_create_intent_v1(jsonb);
DROP TABLE kaname.authority_account_create_executor;
