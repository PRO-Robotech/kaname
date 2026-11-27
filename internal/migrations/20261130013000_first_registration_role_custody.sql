-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Owner-side custody of first registration role sources before the decision clock.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_role_hold_v1(
 p_sources jsonb,p_rows integer,p_reads integer
) RETURNS TABLE(logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $custody$
DECLARE
 proof jsonb; manifest jsonb; cert jsonb; authority jsonb; census jsonb; topology jsonb; holders jsonb; issuer jsonb;
 scope_ids jsonb; objects text[]; ledger_count integer; observed integer; binding_ids text[]; role_ids text[];
 bindings jsonb[]:=ARRAY[]::jsonb[]; roles jsonb[]:=ARRAY[]::jsonb[]; group_sources jsonb; expected jsonb; check_result jsonb; receipt jsonb;
 kinds constant integer[]:=ARRAY[12,13,14,16,17,37];
 child_tables constant regclass[]:=ARRAY['kaname.roles'::regclass,'kaname.role_rule_selectors'::regclass,
  'kaname.role_verb'::regclass,'kaname.role_create_binding_rule'::regclass,'kaname.role_bind_role_rule'::regclass,
  'kaname.role_selector_verbs_pending'::regclass];
 pos integer; axis integer; n integer; row_limit integer; readback record; root jsonb; active boolean; catalog_readable boolean:=false; status text;
 identifier text; axis_rows integer; invoker oid; guarded regclass;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 logical_rows:=96;logical_reads:=24;
 IF p_rows IS NULL OR p_rows NOT BETWEEN logical_rows AND 100000
  OR p_reads IS NULL OR p_reads NOT BETWEEN logical_reads AND 4096
  OR octet_length(p_sources::text)>67108864 THEN
  RAISE EXCEPTION 'first registration role custody budget exceeded' USING ERRCODE='54000';END IF;
 IF jsonb_typeof(p_sources) IS DISTINCT FROM 'object' OR p_sources-ARRAY['bindings','roles']<>'{}'::jsonb
  OR jsonb_typeof(p_sources->'bindings') IS DISTINCT FROM 'array' OR jsonb_typeof(p_sources->'roles') IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION 'first registration role inventory malformed' USING ERRCODE='42501';END IF;

 proof:=kaname._authority_access_label_generation_latch_require_v1(false);
 manifest:=kaname._authority_resource_manifest_v2();cert:=manifest->'registration_certificate';
 authority:=manifest->'registration_authority';census:=authority#>'{initial_label_hold,census}';
 topology:=authority->'initial_topology_hold';holders:=authority->'initial_holder_generations';issuer:=authority->'initial_issuer_population';
 scope_ids:=census->'scope_binding_ids';
 IF proof->>'mode' IS DISTINCT FROM 'global' OR manifest->>'state' IS DISTINCT FROM 'prepared'
  OR manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb OR authority ? 'initial_role_custody'
  OR jsonb_typeof(cert->'initial_access_labels') IS DISTINCT FROM 'object' OR cert->'initial_access_labels'='{}'::jsonb
  OR cert->'initial_access_labels' IS DISTINCT FROM manifest#>'{intent,InitialAccessLabels}'
  OR cert->'initial_access_labels' IS DISTINCT FROM authority#>'{initial_label_hold,access_labels}'
  OR jsonb_typeof(scope_ids) IS DISTINCT FROM 'array' OR jsonb_typeof(holders) IS DISTINCT FROM 'array'
  OR jsonb_array_length(holders)<>5 OR jsonb_typeof(issuer->'population') IS DISTINCT FROM 'object'
  OR (issuer->'nonce',issuer->'backend',issuer->'transaction_id') IS DISTINCT FROM (proof->'nonce',proof->'backend',proof->'transaction_id')
  OR (issuer->'actor',issuer->'service',issuer->'object_type',issuer->'object_id')
     IS DISTINCT FROM (cert->'actor',cert->'service',cert->'object_type',cert->'object_id')
  OR (census->'nonce',census->'backend',census->'transaction_id') IS DISTINCT FROM (proof->'nonce',proof->'backend',proof->'transaction_id')
  OR topology->'project_id' IS DISTINCT FROM cert#>'{command,parent_project_id}'
  OR topology->'account_id' IS DISTINCT FROM cert#>'{command,parent_account_id}'
  OR topology->>'cluster_id' IS DISTINCT FROM 'cluster_root' THEN
  RAISE EXCEPTION 'first registration role custody requires held owner sources' USING ERRCODE='42501';END IF;

 -- The two signed GLOBAL admission roots exclude signed policy writers and the unsigned
 -- compatibility BEFORE STATEMENT guard. Schema migrations enter the same GLOBAL drain.
 -- Validate the actual guarded heap and unconditional statement trigger for every public
 -- relation used by the role checkpoint, including its bound-role/project and catalog joins.
 invoker:=(proof->>'invoker_oid')::oid;
 FOREACH guarded IN ARRAY child_tables||ARRAY['kaname.access_bindings'::regclass,'kaname.projects'::regclass,
  'kaname.catalog_module'::regclass,'kaname.catalog_resource'::regclass,'kaname.catalog_verb'::regclass,
  'kaname.access_binding_emitted_tuples'::regclass] LOOP
  IF NOT EXISTS(SELECT FROM pg_class c JOIN pg_trigger t ON t.tgrelid=c.oid
   WHERE c.oid=guarded AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
    AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules)
    AND NOT EXISTS(SELECT FROM pg_inherits h WHERE h.inhrelid=c.oid OR h.inhparent=c.oid)
    AND t.tgname='authority_protocol_statement'
    AND t.tgfoid='kaname.authority_protocol_statement_guard()'::regprocedure AND t.tgtype=62 AND t.tgenabled='O'
    AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0 AND t.tgattr=''::int2vector) THEN
   RAISE EXCEPTION 'first registration role source storage or reader differs' USING ERRCODE='42501';END IF;
 END LOOP;
 IF NOT has_table_privilege(invoker,'kaname.access_binding_emitted_tuples','SELECT')
  OR kaname._authority_initial_apply_storage_v1() IS DISTINCT FROM true
  OR EXISTS(SELECT FROM pg_inherits WHERE inhrelid='kaname.authority_role_access_label_rule'::regclass)
  OR NOT EXISTS(SELECT FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='relation'
   AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())
   AND l.relation='kaname.access_binding_emitted_tuples'::regclass AND l.mode='ExclusiveLock') THEN
  RAISE EXCEPTION 'first registration role writer or ledger custody differs' USING ERRCODE='42501';END IF;

 -- The 11000 receipt records exact physical counts and this transaction still holds
 -- EXCLUSIVE on the ledger. Recover IDs only from those same three owner predicates.
 objects:=ARRAY['project:'||(topology->>'project_id'),'account:'||(topology->>'account_id'),'cluster:cluster_root'];
 ledger_count:=0;
 FOR pos IN 1..3 LOOP
  expected:=holders->(pos-1);
  IF expected->>'kind' IS DISTINCT FROM '35' OR ((expected->>'type')||':'||(expected->>'id')) IS DISTINCT FROM objects[pos]
   OR jsonb_typeof(expected->'count') IS DISTINCT FROM 'number' THEN
   RAISE EXCEPTION 'first registration role ledger coordinates differ' USING ERRCODE='42501';END IF;
  ledger_count:=ledger_count+(expected->>'count')::integer;
 END LOOP;
 logical_rows:=logical_rows+jsonb_array_length(scope_ids)+ledger_count;
 IF logical_rows>p_rows THEN RAISE EXCEPTION 'first registration role census too large' USING ERRCODE='54000';END IF;
 WITH ledger AS MATERIALIZED (SELECT e.binding_id FROM ONLY kaname.access_binding_emitted_tuples e
  WHERE e.object=ANY(objects) LIMIT (ledger_count+1)),
 ids(id) AS (SELECT jsonb_array_elements_text(scope_ids) COLLATE "C" UNION SELECT binding_id COLLATE "C" FROM ledger)
 SELECT (SELECT count(*) FROM ledger),ARRAY(SELECT id FROM ids ORDER BY id COLLATE "C") INTO observed,binding_ids;
 IF observed<>ledger_count THEN RAISE EXCEPTION 'first registration role ledger changed' USING ERRCODE='P1034';END IF;
 IF cardinality(binding_ids)<>jsonb_array_length(p_sources->'bindings') THEN
  RAISE EXCEPTION 'first registration binding inventory incomplete' USING ERRCODE='42501';END IF;
 IF cardinality(binding_ids)>0 AND NOT has_table_privilege(invoker,'kaname.access_bindings','SELECT') THEN
  RAISE EXCEPTION 'first registration binding SELECT required' USING ERRCODE='42501';END IF;
 FOR pos IN 1..cardinality(binding_ids) LOOP
  identifier:=binding_ids[pos];expected:=p_sources->'bindings'->(pos-1);
  IF expected-'states' IS DISTINCT FROM jsonb_build_object('kind',8,'type','binding','id',identifier,'projection','')
   OR jsonb_typeof(expected->'states') IS DISTINCT FROM 'array' OR jsonb_array_length(expected->'states')<>1
   OR jsonb_typeof(expected#>'{states,0}') IS DISTINCT FROM 'string' THEN
   RAISE EXCEPTION 'first registration binding passport differs' USING ERRCODE='42501';END IF;
  IF logical_rows+2>p_rows OR logical_reads+2>p_reads THEN
   RAISE EXCEPTION 'first registration binding passport budget exceeded' USING ERRCODE='54000';END IF;
  PERFORM 1 FROM ONLY kaname.access_bindings b WHERE b.id=identifier FOR SHARE OF b NOWAIT;
  SELECT * INTO STRICT readback FROM kaname._authority_resource_source_wait_v2(expected,false,1,1);
  root:=readback.held_rows->0;
  IF readback.logical_rows IS DISTINCT FROM 1 OR readback.logical_reads IS DISTINCT FROM 1
   OR root#>>'{data,id}' IS DISTINCT FROM identifier THEN
   RAISE EXCEPTION 'first registration binding passport changed' USING ERRCODE='P1034';END IF;
  bindings:=array_append(bindings,jsonb_build_object('id',identifier,'role_id',root#>'{data,role_id}',
   'resource_type',root#>'{data,resource_type}','resource_id',root#>'{data,resource_id}',
   'xmin',root->'xmin','tid',root->'tid'));
  logical_rows:=logical_rows+2;logical_reads:=logical_reads+2;
 END LOOP;
 SELECT ARRAY(SELECT DISTINCT (b->>'role_id') COLLATE "C" FROM unnest(bindings) b
  WHERE b->>'role_id' IS NOT NULL ORDER BY 1) INTO role_ids;
 IF cardinality(role_ids)<>jsonb_array_length(p_sources->'roles') THEN
  RAISE EXCEPTION 'first registration role inventory incomplete' USING ERRCODE='42501';END IF;

 FOR pos IN 1..cardinality(role_ids) LOOP
  identifier:=role_ids[pos];group_sources:=p_sources->'roles'->(pos-1);axis_rows:=0;active:=false;
  IF jsonb_typeof(group_sources) IS DISTINCT FROM 'array' OR jsonb_array_length(group_sources) NOT IN (1,6) THEN
   RAISE EXCEPTION 'first registration role predicate inventory malformed' USING ERRCODE='42501';END IF;
  FOR axis IN 1..jsonb_array_length(group_sources) LOOP
   expected:=group_sources->(axis-1);
   IF expected-'states' IS DISTINCT FROM jsonb_build_object('kind',kinds[axis],'type','role','id',identifier,'projection','')
    OR jsonb_typeof(expected->'states') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'first registration role predicate coordinates differ' USING ERRCODE='42501';END IF;
   n:=jsonb_array_length(expected->'states');axis_rows:=axis_rows+n;
   IF axis=1 AND n<>1 THEN RAISE EXCEPTION 'first registration role passport required' USING ERRCODE='42501';END IF;
   IF axis_rows>4096 OR logical_rows+2*n>p_rows OR logical_reads+2>p_reads THEN
    RAISE EXCEPTION 'first registration role predicate budget exceeded' USING ERRCODE='54000';END IF;
   IF EXISTS(SELECT FROM (SELECT v,lag(v) OVER (ORDER BY ord) AS prev
    FROM jsonb_array_elements(expected->'states') WITH ORDINALITY AS input(v,ord)) s
    WHERE jsonb_typeof(v)<>'string' OR (prev#>>'{}') COLLATE "C">=(v#>>'{}') COLLATE "C") THEN
    RAISE EXCEPTION 'first registration role generations malformed or duplicated' USING ERRCODE='42501';END IF;
   IF NOT has_table_privilege(invoker,child_tables[axis],'SELECT') THEN
    RAISE EXCEPTION 'first registration role source SELECT required' USING ERRCODE='42501';END IF;
   -- An independent SELECT FOR UPDATE need not enter the business writer protocol.
   -- Probe the same closed predicate with NOWAIT before the canonical source wait.
   EXECUTE format('SELECT count(*) FROM (SELECT 1 FROM ONLY %s r WHERE r.%I=$1 LIMIT $2 FOR SHARE OF r NOWAIT) q',
    child_tables[axis],CASE WHEN axis=1 THEN 'id' ELSE 'role_id' END) INTO observed USING identifier,n+1;
   IF observed<>n THEN RAISE EXCEPTION 'first registration role predicate cardinality changed' USING ERRCODE='P1034';END IF;
   SELECT * INTO STRICT readback FROM kaname._authority_resource_source_wait_v2(expected,false,n,1);
   IF readback.logical_rows IS DISTINCT FROM n OR readback.logical_reads IS DISTINCT FROM 1 THEN
    RAISE EXCEPTION 'first registration role predicate cost differs' USING ERRCODE='42501';END IF;
   IF axis=1 THEN
    root:=readback.held_rows->0;
    IF root#>>'{data,id}' IS DISTINCT FROM identifier OR jsonb_typeof(root#>'{data,live}') IS DISTINCT FROM 'boolean' THEN
     RAISE EXCEPTION 'first registration role passport changed' USING ERRCODE='P1034';END IF;
    active:=(root#>>'{data,live}')::boolean;
    IF jsonb_array_length(group_sources)<>(CASE WHEN active THEN 6 ELSE 1 END) THEN
     RAISE EXCEPTION 'first registration role lifecycle predicates differ' USING ERRCODE='42501';END IF;
   END IF;
   logical_rows:=logical_rows+2*n;logical_reads:=logical_reads+2;
  END LOOP;
  status:='withdrawn';
  IF active THEN
   IF NOT catalog_readable THEN
    IF EXISTS(SELECT FROM unnest(ARRAY['kaname.projects'::regclass,'kaname.catalog_module'::regclass,
      'kaname.catalog_resource'::regclass,'kaname.catalog_verb'::regclass]) c WHERE NOT has_table_privilege(invoker,c,'SELECT')) THEN
     RAISE EXCEPTION 'first registration role catalog SELECT required' USING ERRCODE='42501';END IF;
    catalog_readable:=true;
   END IF;
   row_limit:=least(4096-axis_rows,p_rows-logical_rows);
   IF row_limit<1 OR logical_reads+2>p_reads THEN
    RAISE EXCEPTION 'first registration private role checkpoint budget exceeded' USING ERRCODE='54000';END IF;
   -- Both installed private writers first take FOR UPDATE on this same role.
   -- The role SHARE is held; this separate RC statement sees the private set after waits.
   check_result:=kaname.authority_access_label_role_projection_matches_v1(identifier,row_limit);
   IF jsonb_typeof(check_result->'matches') IS DISTINCT FROM 'boolean' OR (check_result->>'reads')::integer IS DISTINCT FROM 2
    OR coalesce((check_result->>'rows')::integer,0) NOT BETWEEN 1 AND row_limit THEN
    RAISE EXCEPTION 'first registration private role checkpoint malformed' USING ERRCODE='42501';END IF;
   status:=CASE WHEN (check_result->>'matches')::boolean THEN 'apply_matches' ELSE 'apply_mismatch' END;
   logical_rows:=logical_rows+(check_result->>'rows')::integer;logical_reads:=logical_reads+2;
  END IF;
  roles:=array_append(roles,jsonb_build_object('id',identifier,'xmin',root->'xmin','tid',root->'tid',
   'status',status,'visible_sources_sha256',encode(sha256(convert_to(group_sources::text,'UTF8')),'hex')));
 END LOOP;
 receipt:=jsonb_build_object('bindings',bindings,'roles',roles,'logical_rows',logical_rows,'logical_reads',logical_reads,
  'nonce',proof->'nonce','backend',proof->'backend',
  'transaction_id',proof->'transaction_id','actor',cert->'actor','service',cert->'service',
  'object_type',cert->'object_type','object_id',cert->'object_id');
 IF octet_length(receipt::text)>67108864 THEN RAISE EXCEPTION 'first registration role receipt too large' USING ERRCODE='54000';END IF;
 UPDATE pg_temp.kaname_authority_resource_manifest m SET registration_authority=m.registration_authority||
  jsonb_build_object('initial_role_custody',receipt)
 WHERE m.state='prepared' AND m.nonce=manifest->>'nonce' AND m.intent=manifest->'intent'
  AND m.registration_certificate=cert AND m.registration_authority=authority;
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration role custody already consumed' USING ERRCODE='42501';END IF;
 RETURN NEXT;
EXCEPTION WHEN lock_not_available THEN
 RAISE EXCEPTION 'first registration role source is busy' USING ERRCODE='40001';
END;
$custody$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE r record; fn regprocedure:='kaname._authority_resource_first_registration_role_hold_v1(jsonb,integer,integer)'::regprocedure;
BEGIN
 EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',fn);
 FOR r IN SELECT DISTINCT u.rolname FROM pg_catalog.pg_proc p CROSS JOIN LATERAL
  aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a JOIN pg_catalog.pg_roles u ON u.oid=a.grantee
  WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',fn,r.rolname);
 END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_crud_storage_v3()','5b52bfbb35953f26c7d9fa131825433ec39a3555dc9e7e71aaab25cb58f86feb','4c8096daf77b174aa44a9d8c7168c929ebea9432878c964ceba9236376257e2e',$edits$[[" ('_authority_resource_first_registration_holder_generations_v1(jsonb,integer,integer)','8f12b9437c2057701a14b93c4108aa023d6edc719714692dbb3bf6d9f07518f1',false,'v',true,'private'),"," ('_authority_resource_first_registration_role_hold_v1(jsonb,integer,integer)','d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f',false,'v',true,'private'),\n ('_authority_resource_first_registration_holder_generations_v1(jsonb,integer,integer)','8f12b9437c2057701a14b93c4108aa023d6edc719714692dbb3bf6d9f07518f1',false,'v',true,'private'),"]]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','5e031c8d0e39606ae21c923cbd97ff2532a91d0efd725b6350f1562083896d6b','a39811fecf49f15270e43fe5c35801b7dc37fb1f5c953e53d4d70c048d51895b',$edits$[["5b52bfbb35953f26c7d9fa131825433ec39a3555dc9e7e71aaab25cb58f86feb","4c8096daf77b174aa44a9d8c7168c929ebea9432878c964ceba9236376257e2e"]]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','b5f0fe135f8a9667254e3869d9bdb12cabf2ad6cd4d74fc467a38b6deddc3443','b6d873d5f139f72f266bd4eb91ddc09a5f52878609b79ef0352db8c52cf0d9db',$edits$[["5b52bfbb35953f26c7d9fa131825433ec39a3555dc9e7e71aaab25cb58f86feb","4c8096daf77b174aa44a9d8c7168c929ebea9432878c964ceba9236376257e2e"],["5e031c8d0e39606ae21c923cbd97ff2532a91d0efd725b6350f1562083896d6b","a39811fecf49f15270e43fe5c35801b7dc37fb1f5c953e53d4d70c048d51895b"]]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','d4f16c81b51685d06b3a1eb02f834d46b54d1c04ddb6ff9954b5f4b5f16c55b1','60fd15558ed5033294ccdd48e63eacc1278c52091f1d2e5151857e0c30d7efef',$edits$[["5e031c8d0e39606ae21c923cbd97ff2532a91d0efd725b6350f1562083896d6b","a39811fecf49f15270e43fe5c35801b7dc37fb1f5c953e53d4d70c048d51895b"]]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','2848d5589a920a9fc0ff46ba2663b55128f1b2460d7bdc7bfcb03da68b7c26e5','1ec71fd22a271d676aa9af54800a1be28c1f02a84b74ea7c6964f8227ee32b3a',$edits$[["d4f16c81b51685d06b3a1eb02f834d46b54d1c04ddb6ff9954b5f4b5f16c55b1","60fd15558ed5033294ccdd48e63eacc1278c52091f1d2e5151857e0c30d7efef"]]$edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration role custody predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration role custody replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration role custody body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration role custody installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration role custody storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','1ec71fd22a271d676aa9af54800a1be28c1f02a84b74ea7c6964f8227ee32b3a','2848d5589a920a9fc0ff46ba2663b55128f1b2460d7bdc7bfcb03da68b7c26e5',$edits$[["60fd15558ed5033294ccdd48e63eacc1278c52091f1d2e5151857e0c30d7efef","d4f16c81b51685d06b3a1eb02f834d46b54d1c04ddb6ff9954b5f4b5f16c55b1"]]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','60fd15558ed5033294ccdd48e63eacc1278c52091f1d2e5151857e0c30d7efef','d4f16c81b51685d06b3a1eb02f834d46b54d1c04ddb6ff9954b5f4b5f16c55b1',$edits$[["a39811fecf49f15270e43fe5c35801b7dc37fb1f5c953e53d4d70c048d51895b","5e031c8d0e39606ae21c923cbd97ff2532a91d0efd725b6350f1562083896d6b"]]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','b6d873d5f139f72f266bd4eb91ddc09a5f52878609b79ef0352db8c52cf0d9db','b5f0fe135f8a9667254e3869d9bdb12cabf2ad6cd4d74fc467a38b6deddc3443',$edits$[["a39811fecf49f15270e43fe5c35801b7dc37fb1f5c953e53d4d70c048d51895b","5e031c8d0e39606ae21c923cbd97ff2532a91d0efd725b6350f1562083896d6b"],["4c8096daf77b174aa44a9d8c7168c929ebea9432878c964ceba9236376257e2e","5b52bfbb35953f26c7d9fa131825433ec39a3555dc9e7e71aaab25cb58f86feb"]]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','a39811fecf49f15270e43fe5c35801b7dc37fb1f5c953e53d4d70c048d51895b','5e031c8d0e39606ae21c923cbd97ff2532a91d0efd725b6350f1562083896d6b',$edits$[["4c8096daf77b174aa44a9d8c7168c929ebea9432878c964ceba9236376257e2e","5b52bfbb35953f26c7d9fa131825433ec39a3555dc9e7e71aaab25cb58f86feb"]]$edits$::jsonb),
        ('_authority_crud_storage_v3()','4c8096daf77b174aa44a9d8c7168c929ebea9432878c964ceba9236376257e2e','5b52bfbb35953f26c7d9fa131825433ec39a3555dc9e7e71aaab25cb58f86feb',$edits$[[" ('_authority_resource_first_registration_role_hold_v1(jsonb,integer,integer)','d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f',false,'v',true,'private'),\n ('_authority_resource_first_registration_holder_generations_v1(jsonb,integer,integer)','8f12b9437c2057701a14b93c4108aa023d6edc719714692dbb3bf6d9f07518f1',false,'v',true,'private'),"," ('_authority_resource_first_registration_holder_generations_v1(jsonb,integer,integer)','8f12b9437c2057701a14b93c4108aa023d6edc719714692dbb3bf6d9f07518f1',false,'v',true,'private'),"]]$edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration role custody predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration role custody replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration role custody body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration role custody installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration role custody storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_resource_first_registration_role_hold_v1(jsonb,integer,integer);
