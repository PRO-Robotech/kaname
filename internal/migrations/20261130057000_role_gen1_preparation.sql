-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- Derive the owner references of the two public custom Role operations from
-- their ordinary roleSequenceInput. The effect compiler still owns rule,
-- selector, reference, mask expansion and projection semantics.
CREATE FUNCTION kaname._authority_role_gen1_refs_v1(p_actor jsonb,p_request jsonb)
RETURNS jsonb LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $refs$
DECLARE
    r jsonb:=p_request->'role';
    request_keys text[]:=ARRAY['create','rules','retier','mask','version','role'];
    role_keys text[]:=ARRAY['id','account_id','project_id','name','description','rules','permissions','labels'];
    account_id text:=nullif(r->>'account_id','');
    project_id text:=nullif(r->>'project_id','');
    refs jsonb;
BEGIN
    IF jsonb_typeof(p_actor) IS DISTINCT FROM 'object' OR NOT p_actor ?& ARRAY['type','id']
      OR p_actor-ARRAY['type','id']<>'{}' OR jsonb_typeof(p_actor->'id') IS DISTINCT FROM 'string'
      OR jsonb_typeof(p_actor->'type') IS DISTINCT FROM 'string' OR p_actor->>'type' NOT IN ('user','service_account')
      OR (p_actor->>'id') COLLATE "C" !~ '^[a-zA-Z0-9_-]{1,64}$'
      OR jsonb_typeof(p_request) IS DISTINCT FROM 'object' OR octet_length(p_request::text)>1048576
      OR NOT p_request ?& request_keys OR p_request-request_keys<>'{}'
      OR jsonb_typeof(p_request->'create') IS DISTINCT FROM 'boolean'
      OR jsonb_typeof(p_request->'rules') IS DISTINCT FROM 'boolean'
      OR jsonb_typeof(p_request->'retier') IS DISTINCT FROM 'boolean'
      OR jsonb_typeof(p_request->'mask') IS DISTINCT FROM 'array'
      OR jsonb_typeof(p_request->'version') IS DISTINCT FROM 'string'
      OR jsonb_typeof(r) IS DISTINCT FROM 'object' OR NOT r ?& role_keys OR r-role_keys<>'{}'
      OR jsonb_typeof(r->'id') IS DISTINCT FROM 'string' OR (r->>'id') COLLATE "C" !~ '^rol[a-zA-Z0-9_-]{1,61}$'
      OR jsonb_typeof(r->'account_id') IS DISTINCT FROM 'string' OR jsonb_typeof(r->'project_id') IS DISTINCT FROM 'string'
      OR num_nonnulls(account_id,project_id)<>1 OR account_id COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
      OR project_id COLLATE "C" !~ '^prj[a-zA-Z0-9_-]{1,61}$'
      OR jsonb_typeof(r->'name') IS DISTINCT FROM 'string' OR jsonb_typeof(r->'description') IS DISTINCT FROM 'string'
      OR jsonb_typeof(r->'permissions') IS DISTINCT FROM 'array' OR jsonb_typeof(r->'rules') IS DISTINCT FROM 'array'
      OR jsonb_typeof(r->'labels') IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'invalid Gen1 role request' USING ERRCODE='22023';
    END IF;
    refs:=jsonb_build_array(jsonb_build_object('kind',CASE WHEN account_id IS NULL THEN 'project' ELSE 'account' END,
        'id',coalesce(account_id,project_id)));
    IF p_request->'create'='true' THEN
        IF p_request->'rules'<>'true' OR p_request->'retier'<>'false' OR p_request->'mask'<>'[]'
          OR p_request->>'version'<>'' THEN
            RAISE EXCEPTION 'invalid Gen1 role creation' USING ERRCODE='22023';
        END IF;
        RETURN refs;
    END IF;
    IF (p_request->>'version') COLLATE "C" !~ '^[0-9]{1,10}$' OR (p_request->'retier'='true' AND p_request->'rules'='false')
      OR EXISTS(SELECT FROM jsonb_array_elements(p_request->'mask') m(field)
        WHERE jsonb_typeof(m.field)<>'string' OR m.field#>>'{}' NOT IN ('name','description','rules','permissions','labels')) THEN
        RAISE EXCEPTION 'invalid Gen1 role update' USING ERRCODE='22023';
    END IF;
    RETURN jsonb_build_array(jsonb_build_object('kind','role','id',r->>'id'))||refs;
END;
$refs$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Only the owner of a future closed executor can call this entry. The signed
-- participant remains the source of the clock, population and session proof.
-- This extra row records the role intent, which the generic entry does not
-- retain. It is independent of the once-per-transaction effect reservation.
CREATE FUNCTION kaname._authority_role_gen1_prepare_v1(p_actor jsonb,p_request jsonb,p_expected jsonb,
    p_model text,p_catalog text,p_projector text,p_population jsonb,p_runtime_oid oid,p_runtime_name text)
RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE
    seat jsonb; refs jsonb; proof jsonb; at_entry timestamptz; observed jsonb; r jsonb:=p_request->'role'; grantee record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    seat:=kaname._authority_role_actor_login_current_v1();
    IF seat IS NULL OR kaname.authority_role_actor_pair_ready_v1(p_runtime_oid,p_runtime_name) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Gen1 role requires the enrolled LOGIN pair' USING ERRCODE='42501';
    END IF;
    refs:=kaname._authority_role_gen1_refs_v1(p_actor,p_request);
    IF (p_request->'create'='true' AND p_expected IS NOT NULL) OR
      (p_request->'create'='false' AND (jsonb_typeof(p_expected) IS DISTINCT FROM 'array' OR octet_length(p_expected::text)>1048576)) THEN
        RAISE EXCEPTION 'invalid Gen1 role OLD input' USING ERRCODE='22023';
    END IF;
    IF to_regclass('pg_temp.kaname_role_gen1_preparation') IS NOT NULL THEN
        RAISE EXCEPTION 'Gen1 role preparation already exists' USING ERRCODE='42501';
    END IF;
    at_entry:=kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],refs,'role',
        p_model,p_catalog,p_projector,'participant',p_population);
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'writer_contract' IS DISTINCT FROM '1' OR proof->>'mode' IS DISTINCT FROM 'global'
      OR proof->>'kind' IS DISTINCT FROM 'role' OR proof->>'purpose' IS DISTINCT FROM 'participant'
      OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
      OR proof->>'consumer_finalized' IS DISTINCT FROM 'false' OR proof->>'invoker_oid' IS DISTINCT FROM seat->>'invoker_oid'
      OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM at_entry
      OR kaname.authority_role_actor_pair_ready_v1(p_runtime_oid,p_runtime_name) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'unexpected Gen1 role participant' USING ERRCODE='42501';
    END IF;
    -- Global signed admission precedes this RC read. An Update additionally
    -- holds its physical OLD. An absent Create ID is a preparation observation
    -- and still requires an insertion-slot reservation by the command writer.
    SELECT jsonb_build_array(b.xmin::text,b.ctid::text,to_jsonb(b)) INTO observed
        FROM ONLY kaname.roles b WHERE b.id=r->>'id' FOR UPDATE OF b;
    IF observed IS DISTINCT FROM p_expected OR (p_request->'create'='false' AND (
        observed IS NULL OR observed->2->>'account_id' IS DISTINCT FROM nullif(r->>'account_id','')
        OR observed->2->>'project_id' IS DISTINCT FROM nullif(r->>'project_id','') OR observed->2->>'cluster_id' IS NOT NULL
        OR observed->2->'live' IS DISTINCT FROM 'true'::jsonb OR observed->2->'is_system' IS DISTINCT FROM 'false'::jsonb)) THEN
        RAISE EXCEPTION 'Gen1 role OLD changed' USING ERRCODE='40001';
    END IF;
    CREATE TEMP TABLE pg_temp.kaname_role_gen1_preparation(
        singleton boolean PRIMARY KEY CHECK(singleton), proof jsonb NOT NULL, population jsonb NOT NULL,
        actor jsonb NOT NULL, request jsonb NOT NULL, physical jsonb, runtime_oid oid NOT NULL,runtime_name text NOT NULL
    ) ON COMMIT DROP;
    REVOKE ALL ON pg_temp.kaname_role_gen1_preparation FROM PUBLIC;
    FOR grantee IN SELECT DISTINCT login.rolname FROM pg_catalog.pg_class c
      CROSS JOIN LATERAL aclexplode(c.relacl) a JOIN pg_catalog.pg_roles login ON login.oid=a.grantee
      WHERE c.oid='pg_temp.kaname_role_gen1_preparation'::regclass AND a.grantee<>c.relowner LOOP
        EXECUTE format('REVOKE ALL ON pg_temp.kaname_role_gen1_preparation FROM %I',grantee.rolname);
    END LOOP;
    INSERT INTO pg_temp.kaname_role_gen1_preparation VALUES(true,proof,p_population,p_actor,p_request,observed,p_runtime_oid,p_runtime_name);
    RETURN at_entry;
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Consume only during pre-wait preparation. Finalized profiles have a
-- different proof and cannot use this receipt as an authorization decision.
CREATE FUNCTION kaname._authority_role_gen1_receipt_v1(p_actor jsonb,p_request jsonb,p_runtime_oid oid,p_runtime_name text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $receipt$
DECLARE storage oid; v_proof jsonb; receipt jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    storage:=to_regclass('pg_temp.kaname_role_gen1_preparation');
    IF NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=storage AND c.relowner=current_user::regrole
        AND c.relpersistence='t' AND c.relkind='r' AND c.relnamespace=pg_my_temp_schema()
        AND NOT EXISTS(SELECT FROM aclexplode(c.relacl) a WHERE a.grantee<>c.relowner))
      OR kaname.authority_role_actor_pair_ready_v1(p_runtime_oid,p_runtime_name) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'enrolled Gen1 role preparation required' USING ERRCODE='42501';
    END IF;
    v_proof:=kaname.authority_protocol_attestation();
    SELECT jsonb_build_object('proof',s.proof,'population',s.population,'physical',s.physical) INTO receipt
      FROM ONLY pg_temp.kaname_role_gen1_preparation s JOIN ONLY pg_temp.kaname_authority_consumer c
        ON c.singleton AND c.nonce=(v_proof->>'nonce')::uuid AND c.population=s.population
      WHERE s.singleton AND s.proof=v_proof AND v_proof->>'consumer_finalized'='false'
        AND c.transaction_id=pg_current_xact_id_if_assigned() AND c.backend=pg_backend_pid() AND c.invoker_oid=(v_proof->>'invoker_oid')::oid
        AND s.runtime_oid=p_runtime_oid AND s.runtime_name COLLATE "C"=p_runtime_name AND s.actor=p_actor AND s.request=p_request;
    IF receipt IS NULL THEN RAISE EXCEPTION 'Gen1 role preparation mismatch' USING ERRCODE='42501'; END IF;
    RETURN receipt;
END;
$receipt$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_role_gen1_refs_v1(jsonb,jsonb)'::regprocedure,
        'kaname._authority_role_gen1_prepare_v1(jsonb,jsonb,jsonb,text,text,text,jsonb,oid,text)'::regprocedure,
        'kaname._authority_role_gen1_receipt_v1(jsonb,jsonb,oid,text)'::regprocedure] LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
          CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
          LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
        END LOOP;
        IF NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole
            AND NOT p.prosecdef AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                WHERE a.grantee<>p.proowner)) THEN
            RAISE EXCEPTION 'Gen1 role preparation must remain owner-private' USING ERRCODE='42501';
        END IF;
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Pure fixture for the ordinary Go request ABI. It takes no participant seat
-- and never enters the authority protocol.
DO $probes$
DECLARE
    actor jsonb:='{"type":"user","id":"u_test"}';
    creation jsonb:='{"create":true,"rules":true,"retier":false,"mask":[],"version":"",
        "role":{"id":"rol_test","account_id":"acc_test","project_id":"","name":"reader","description":"",
        "rules":[{"module":"iam","resources":["role"],"verbs":["get"],"match_labels":{"team":"blue"}}],
        "permissions":["iam.role.get"],"labels":{"team":"blue"}}}';
    edit jsonb; bad jsonb;
BEGIN
    IF kaname._authority_role_gen1_refs_v1(actor,creation) IS DISTINCT FROM '[{"kind":"account","id":"acc_test"}]'::jsonb THEN
        RAISE EXCEPTION 'Gen1 Role.Create owner references changed';
    END IF;
    edit:=jsonb_set(jsonb_set(creation,'{role,account_id}','""'),'{role,project_id}','"prj_test"')||
        '{"create":false,"retier":true,"mask":["rules","labels"],"version":"42"}'::jsonb;
    IF kaname._authority_role_gen1_refs_v1('{"type":"service_account","id":"sva_test"}',edit) IS DISTINCT FROM
        '[{"kind":"role","id":"rol_test"},{"kind":"project","id":"prj_test"}]'::jsonb THEN
        RAISE EXCEPTION 'Gen1 Role.Update owner references changed';
    END IF;
    FOREACH bad IN ARRAY ARRAY[
        creation-'rules',creation||'{"purpose":"decision"}'::jsonb,creation||'{"rules":"true"}'::jsonb,
        jsonb_set(creation,'{role,project_id}','"prj_other"'),jsonb_set(creation,'{role,id}','null'),
        edit||'{"version":""}'::jsonb,edit||'{"rules":false}'::jsonb,edit||'{"mask":[null]}'::jsonb] LOOP
        BEGIN
            PERFORM kaname._authority_role_gen1_refs_v1(actor,bad);
            RAISE EXCEPTION 'Gen1 accepted an invalid role request';
        EXCEPTION WHEN invalid_parameter_value THEN NULL;
        END;
    END LOOP;
    BEGIN
        PERFORM kaname._authority_role_gen1_refs_v1(actor||'{"id":"*"}'::jsonb,creation);
        RAISE EXCEPTION 'Gen1 accepted a non-concrete actor';
    EXCEPTION WHEN invalid_parameter_value THEN NULL;
    END;
END;
$probes$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
DROP FUNCTION kaname._authority_role_gen1_receipt_v1(jsonb,jsonb,oid,text);
DROP FUNCTION kaname._authority_role_gen1_prepare_v1(jsonb,jsonb,jsonb,text,text,text,jsonb,oid,text);
DROP FUNCTION kaname._authority_role_gen1_refs_v1(jsonb,jsonb);
