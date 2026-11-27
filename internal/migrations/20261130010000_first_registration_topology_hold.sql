-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Физические основания трёх предков первой регистрации до выбора часов.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_topology_hold_v1(
 p_sources jsonb,p_rows integer,p_reads integer
) RETURNS TABLE(logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $topology$
DECLARE
 proof jsonb; manifest jsonb; cert jsonb; label_hold jsonb; v_project_id text; v_account_id text;
 v_cluster_id constant text:='cluster_root'; q record; expected jsonb; n integer; checked record;
 physical jsonb; edge jsonb; states jsonb; paths jsonb:='{}';
 project_cluster_fact boolean:=false; project_account_fact boolean:=false;
 project_cluster_edge boolean:=false; project_account_edge boolean:=false; account_cluster_edge boolean:=false;
BEGIN
 proof:=kaname._authority_access_label_generation_latch_require_v1(false);
 manifest:=kaname._authority_resource_manifest_v2();
 cert:=manifest->'registration_certificate';label_hold:=manifest#>'{registration_authority,initial_label_hold}';
 v_project_id:=cert#>>'{command,parent_project_id}';v_account_id:=cert#>>'{command,parent_account_id}';
 IF manifest->>'state' IS DISTINCT FROM 'prepared' OR manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb
  OR jsonb_typeof(label_hold) IS DISTINCT FROM 'object' OR manifest->'registration_authority' ? 'initial_topology_hold'
  OR cert->'initial_access_labels' IS DISTINCT FROM manifest#>'{intent,InitialAccessLabels}'
  OR label_hold->'access_labels' IS DISTINCT FROM cert->'initial_access_labels'
  OR v_project_id IS NULL OR v_account_id IS NULL
  OR label_hold#>>'{census,project_id}' IS DISTINCT FROM v_project_id
  OR label_hold#>>'{census,account_id}' IS DISTINCT FROM v_account_id
  OR label_hold#>>'{census,object_type}' IS DISTINCT FROM cert->>'object_type'
  OR label_hold#>>'{census,object_id}' IS DISTINCT FROM cert->>'object_id'
  OR label_hold#>>'{census,nonce}' IS DISTINCT FROM proof->>'nonce'
  OR label_hold#>>'{census,backend}' IS DISTINCT FROM proof->>'backend'
  OR label_hold#>>'{census,transaction_id}' IS DISTINCT FROM proof->>'transaction_id' THEN
  RAISE EXCEPTION 'first registration topology requires the held label intent' USING ERRCODE='42501';
 END IF;
 IF jsonb_typeof(p_sources) IS DISTINCT FROM 'array' OR jsonb_array_length(p_sources)<>11 THEN
  RAISE EXCEPTION 'first registration topology inventory incomplete' USING ERRCODE='42501';END IF;
 -- Fixed cost covers the manifest read/update, six relation ACL/custody checks,
 -- view and singleton constraint validation, table locks and two native row holds.
 logical_rows:=64;logical_reads:=32;
 IF p_rows IS NULL OR p_rows NOT BETWEEN logical_rows AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN logical_reads+11 AND 4096
  OR octet_length(p_sources::text)>67108864 THEN
  RAISE EXCEPTION 'first registration topology budget exhausted' USING ERRCODE='54000';END IF;

 -- EXCLUSIVE исключает чужие RowShare (включая SELECT FOR UPDATE) и RowExclusive,
 -- но позволяет обычные чтения и собственную подготовленную запись без upgrade.
 -- Отрицательные результаты защищает именно конфликт с записью в таблицу.
 LOCK TABLE ONLY kaname.accounts, ONLY kaname.projects IN ROW SHARE MODE NOWAIT;
 LOCK TABLE ONLY kaname.clusters IN SHARE MODE NOWAIT;
 LOCK TABLE ONLY kaname.relation_fact, ONLY kaname.resource_parent_edge IN EXCLUSIVE MODE NOWAIT;
 LOCK TABLE kaname.resource_scope_edge IN ACCESS SHARE MODE NOWAIT;
 IF EXISTS(SELECT FROM unnest(ARRAY['kaname.accounts'::regclass,'kaname.clusters'::regclass,
  'kaname.projects'::regclass,'kaname.relation_fact'::regclass,'kaname.resource_parent_edge'::regclass,
  'kaname.resource_scope_edge'::regclass]) rel(oid)
  WHERE has_table_privilege((proof->>'invoker_oid')::oid,rel.oid,'SELECT') IS DISTINCT FROM true) THEN
  RAISE EXCEPTION 'first registration topology SELECT required' USING ERRCODE='42501';END IF;
 IF kaname._authority_metadata_access_label_frontier_storage_v1() IS DISTINCT FROM true
  OR EXISTS(SELECT FROM (VALUES
   ('kaname.accounts'::regclass,ARRAY['id']),('kaname.clusters'::regclass,ARRAY['id']),
   ('kaname.projects'::regclass,ARRAY['id']),
   ('kaname.relation_fact'::regclass,ARRAY['object_type','object_id','relation','subject']),
   ('kaname.resource_parent_edge'::regclass,ARRAY['object_type','object_id','depth'])
  ) keys(rel,cols) WHERE NOT EXISTS(
   SELECT FROM pg_class c JOIN pg_index i ON i.indrelid=c.oid JOIN pg_class idx ON idx.oid=i.indexrelid
    JOIN pg_am am ON am.oid=idx.relam WHERE c.oid=keys.rel AND c.relowner=current_user::regrole
    AND c.relkind='r' AND c.relpersistence='p' AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules)
    AND NOT EXISTS(SELECT FROM pg_inherits h WHERE h.inhrelid=c.oid OR h.inhparent=c.oid)
    AND i.indisprimary AND i.indimmediate AND i.indisvalid AND i.indisready AND i.indislive AND am.amname='btree'
    AND (SELECT array_agg(a.attname::text ORDER BY k.pos) FROM unnest(i.indkey::smallint[]) WITH ORDINALITY k(num,pos)
     JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=k.num WHERE k.pos<=i.indnkeyatts)=keys.cols))
  OR NOT EXISTS(SELECT FROM pg_class v WHERE v.oid='kaname.resource_scope_edge'::regclass AND v.relowner=current_user::regrole
   AND v.reloptions IS NULL) THEN
  RAISE EXCEPTION 'first registration topology storage differs' USING ERRCODE='42501';END IF;
 -- Предикаты native здесь обязаны иметь ровно одну строку. Share-lock этих
 -- строк и физические PK покрывают их значения и замену до конца транзакции.
 PERFORM 1 FROM ONLY kaname.accounts a WHERE a.id=v_account_id FOR SHARE OF a NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration account disappeared' USING ERRCODE='P1034';END IF;
 PERFORM 1 FROM ONLY kaname.projects p WHERE p.id=v_project_id AND p.account_id=v_account_id FOR SHARE OF p NOWAIT;
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration project changed' USING ERRCODE='P1034';END IF;

 FOR q IN SELECT * FROM (VALUES
  (0,1,'project',v_project_id),(1,30,'iam.account',v_account_id),(2,52,'cluster',v_cluster_id),
  (3,6,'project',v_project_id),(4,6,'account',v_account_id),
  (5,3,'project',v_project_id),(6,3,'account',v_account_id),(7,3,'cluster',v_cluster_id),
  (8,51,'project',v_project_id),(9,51,'account',v_account_id),(10,51,'cluster',v_cluster_id)
 ) axes(pos,kind,typ,id) ORDER BY pos LOOP
  expected:=p_sources->q.pos;
  IF expected-'states' IS DISTINCT FROM jsonb_build_object('kind',q.kind,'type',q.typ,'id',q.id,'projection','')
   OR jsonb_typeof(expected->'states') IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'first registration topology predicate differs' USING ERRCODE='42501';END IF;
  n:=jsonb_array_length(expected->'states');
  IF n>p_rows-logical_rows OR (q.kind IN (3,51) AND n>4) THEN
   RAISE EXCEPTION 'first registration topology source exceeds budget' USING ERRCODE='54000';END IF;
  IF q.kind IN (1,30,52) AND n<>1 THEN
   RAISE EXCEPTION 'first registration native topology source missing' USING ERRCODE='P1034';END IF;
  IF q.kind=52 THEN
   SELECT jsonb_build_array(jsonb_build_array(c.xmin::text,c.ctid::text,to_jsonb(c))::text)
    INTO states FROM ONLY kaname.clusters c WHERE c.id=v_cluster_id;
   IF states IS DISTINCT FROM expected->'states' THEN
    RAISE EXCEPTION 'first registration cluster generation changed' USING ERRCODE='P1034';END IF;
  ELSIF q.kind=51 THEN
   SELECT coalesce(jsonb_agg(s.state ORDER BY s.state COLLATE "C"),'[]'::jsonb) INTO states FROM (
    SELECT to_jsonb(e)::text AS state FROM kaname.resource_scope_edge e WHERE e.object_type=q.typ AND e.object_id=q.id LIMIT 5
   ) s;
   IF states IS DISTINCT FROM expected->'states' THEN
    RAISE EXCEPTION 'first registration serving frontier changed' USING ERRCODE='P1034';END IF;
   FOR edge IN SELECT value::jsonb FROM jsonb_array_elements_text(states) LOOP
    IF (edge->>'depth')::integer NOT BETWEEN 1 AND 4 THEN
     RAISE EXCEPTION 'first registration topology depth invalid' USING ERRCODE='42501';END IF;
    IF q.typ='project' AND edge->>'parent_type'='account' AND edge->>'parent_id'=v_account_id AND NOT project_account_edge THEN
     project_account_edge:=true;
    ELSIF q.typ='project' AND edge->>'parent_type'='cluster' AND edge->>'parent_id'=v_cluster_id AND NOT project_cluster_edge THEN
     project_cluster_edge:=true;
    ELSIF q.typ='account' AND edge->>'parent_type'='cluster' AND edge->>'parent_id'=v_cluster_id AND NOT account_cluster_edge THEN
     account_cluster_edge:=true;
    ELSE RAISE EXCEPTION 'first registration unexpected or duplicate parent' USING ERRCODE='42501';END IF;
   END LOOP;
   paths:=paths||jsonb_build_object(q.typ,states);
  ELSE
   IF EXISTS(SELECT FROM jsonb_array_elements(expected->'states') v WHERE jsonb_typeof(v)<>'string') THEN
    RAISE EXCEPTION 'first registration physical topology witness malformed' USING ERRCODE='42501';END IF;
   BEGIN
    -- The closed reader gets exactly the validated RR cardinality. One extra
    -- current row is a changed predicate, including the zero-to-one case.
    SELECT * INTO STRICT checked FROM kaname._authority_resource_source_wait_v2(expected,false,n,1);
   EXCEPTION WHEN program_limit_exceeded THEN
    RAISE EXCEPTION 'first registration physical topology cardinality changed' USING ERRCODE='P1034';
   END;
   IF checked.logical_rows IS DISTINCT FROM n OR checked.logical_reads IS DISTINCT FROM 1 THEN
    RAISE EXCEPTION 'first registration physical topology cost differs' USING ERRCODE='42501';END IF;
   IF q.kind=6 THEN
    FOR physical IN SELECT value->'data' FROM jsonb_array_elements(checked.held_rows) LOOP
     IF (q.typ='project' AND physical->>'relation'='account') OR physical->>'relation'='cluster' THEN
      IF physical->>'condition_name' IS DISTINCT FROM '' OR physical->'condition_params' IS DISTINCT FROM '{}'::jsonb
       OR physical->>'subject' IS DISTINCT FROM (CASE WHEN physical->>'relation'='cluster' THEN 'cluster:'||v_cluster_id ELSE 'account:'||v_account_id END) THEN
       RAISE EXCEPTION 'first registration folded topology pointer differs' USING ERRCODE='42501';END IF;
      IF q.typ='project' AND physical->>'relation'='account' THEN project_account_fact:=true;
      ELSIF q.typ='project' THEN project_cluster_fact:=true;END IF;
     END IF;
    END LOOP;
   END IF;
  END IF;
  logical_rows:=logical_rows+n;logical_reads:=logical_reads+1;
 END LOOP;
 IF NOT project_account_fact OR NOT project_account_edge OR NOT account_cluster_edge OR (project_cluster_fact AND NOT project_cluster_edge) THEN
  RAISE EXCEPTION 'first registration reachable topology incomplete' USING ERRCODE='42501';END IF;
 UPDATE pg_temp.kaname_authority_resource_manifest m SET registration_authority=m.registration_authority||
  jsonb_build_object('initial_topology_hold',jsonb_build_object('project_id',v_project_id,'account_id',v_account_id,
   'cluster_id',v_cluster_id,'frontiers',paths,'sources_sha256',encode(sha256(convert_to(p_sources::text,'UTF8')),'hex')))
 WHERE m.state='prepared' AND m.nonce=manifest->>'nonce' AND m.intent=manifest->'intent'
  AND m.registration_certificate=cert AND m.registration_authority=manifest->'registration_authority';
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration topology receipt changed' USING ERRCODE='42501';END IF;
 RETURN NEXT;
EXCEPTION WHEN lock_not_available THEN
 RAISE EXCEPTION 'first registration topology is busy' USING ERRCODE='40001';
END;
$topology$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE r record; fn regprocedure:='kaname._authority_resource_first_registration_topology_hold_v1(jsonb,integer,integer)'::regprocedure;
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
        ('_authority_crud_storage_v3()','4f31b74a29d889e863af9d67e391cf3aee7715231e0f6f9c650e261dffd808a2','8dc774c0e173819bb681fd4f95893846c11f5c53f635846a42e4e5402b71a6ff',$edits$[[" ('_authority_resource_first_registration_label_hold_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','f708b191607506d62ffb02b2eab31254b38163dfe936a1f7b81889db46661826',false,'v',true,'private'),"," ('_authority_resource_first_registration_topology_hold_v1(jsonb,integer,integer)','57732699157d74d0c0522381d2f88624bff8031690c67390a3926244d6949043',false,'v',true,'private'),\n ('_authority_metadata_access_label_frontier_storage_v1()','624a4fde07d4cbdcdf9178390332c4ce4ddd44e00b2784c0d475ede8e1aad898',false,'s',true,'private'),\n ('_authority_resource_first_registration_label_hold_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','f708b191607506d62ffb02b2eab31254b38163dfe936a1f7b81889db46661826',false,'v',true,'private'),"]]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','c307c8b14a14a487981e64af04e8a51d97bb56b9715aace9cba1bbc5780b9142','008c7e177c5bd9862b35647060472a9fe0c82c1286b956ae2e092d6d2d87535e',$edits$[["4f31b74a29d889e863af9d67e391cf3aee7715231e0f6f9c650e261dffd808a2","8dc774c0e173819bb681fd4f95893846c11f5c53f635846a42e4e5402b71a6ff"]]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','be56cde149236406147eb5fe51362b1021962df9858f3d46fbbb86d0c48279ec','3c40e26525ac38a0444e6d6dd5a4dd0f016d31f6b7ac5fdbbd50cf501b72bb6d',$edits$[["4f31b74a29d889e863af9d67e391cf3aee7715231e0f6f9c650e261dffd808a2","8dc774c0e173819bb681fd4f95893846c11f5c53f635846a42e4e5402b71a6ff"],["c307c8b14a14a487981e64af04e8a51d97bb56b9715aace9cba1bbc5780b9142","008c7e177c5bd9862b35647060472a9fe0c82c1286b956ae2e092d6d2d87535e"]]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','54ed218d290cf898777181be22a48c15b830ff347c7e6b849cf473855d9550f3','8a579a4b7f47da21c2a293df31821f1a6de73e75f9320bb83759996ee50c0a0e',$edits$[["c307c8b14a14a487981e64af04e8a51d97bb56b9715aace9cba1bbc5780b9142","008c7e177c5bd9862b35647060472a9fe0c82c1286b956ae2e092d6d2d87535e"]]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','d8581751ad7c5a84027ffd7df63e73f1a873f39690054e5eb917ac76dce6d1f8','97b8a46c46c8bef0111b7e7df4fcd2d39b694df0f48a93a09505df068601bd22',$edits$[["54ed218d290cf898777181be22a48c15b830ff347c7e6b849cf473855d9550f3","8a579a4b7f47da21c2a293df31821f1a6de73e75f9320bb83759996ee50c0a0e"]]$edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration topology predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration topology replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration topology body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration topology installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration topology storage graph differs' USING ERRCODE='55000';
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
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','97b8a46c46c8bef0111b7e7df4fcd2d39b694df0f48a93a09505df068601bd22','d8581751ad7c5a84027ffd7df63e73f1a873f39690054e5eb917ac76dce6d1f8',$edits$[["8a579a4b7f47da21c2a293df31821f1a6de73e75f9320bb83759996ee50c0a0e","54ed218d290cf898777181be22a48c15b830ff347c7e6b849cf473855d9550f3"]]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','8a579a4b7f47da21c2a293df31821f1a6de73e75f9320bb83759996ee50c0a0e','54ed218d290cf898777181be22a48c15b830ff347c7e6b849cf473855d9550f3',$edits$[["008c7e177c5bd9862b35647060472a9fe0c82c1286b956ae2e092d6d2d87535e","c307c8b14a14a487981e64af04e8a51d97bb56b9715aace9cba1bbc5780b9142"]]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','3c40e26525ac38a0444e6d6dd5a4dd0f016d31f6b7ac5fdbbd50cf501b72bb6d','be56cde149236406147eb5fe51362b1021962df9858f3d46fbbb86d0c48279ec',$edits$[["008c7e177c5bd9862b35647060472a9fe0c82c1286b956ae2e092d6d2d87535e","c307c8b14a14a487981e64af04e8a51d97bb56b9715aace9cba1bbc5780b9142"],["8dc774c0e173819bb681fd4f95893846c11f5c53f635846a42e4e5402b71a6ff","4f31b74a29d889e863af9d67e391cf3aee7715231e0f6f9c650e261dffd808a2"]]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','008c7e177c5bd9862b35647060472a9fe0c82c1286b956ae2e092d6d2d87535e','c307c8b14a14a487981e64af04e8a51d97bb56b9715aace9cba1bbc5780b9142',$edits$[["8dc774c0e173819bb681fd4f95893846c11f5c53f635846a42e4e5402b71a6ff","4f31b74a29d889e863af9d67e391cf3aee7715231e0f6f9c650e261dffd808a2"]]$edits$::jsonb),
        ('_authority_crud_storage_v3()','8dc774c0e173819bb681fd4f95893846c11f5c53f635846a42e4e5402b71a6ff','4f31b74a29d889e863af9d67e391cf3aee7715231e0f6f9c650e261dffd808a2',$edits$[[" ('_authority_resource_first_registration_topology_hold_v1(jsonb,integer,integer)','57732699157d74d0c0522381d2f88624bff8031690c67390a3926244d6949043',false,'v',true,'private'),\n ('_authority_metadata_access_label_frontier_storage_v1()','624a4fde07d4cbdcdf9178390332c4ce4ddd44e00b2784c0d475ede8e1aad898',false,'s',true,'private'),\n ('_authority_resource_first_registration_label_hold_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','f708b191607506d62ffb02b2eab31254b38163dfe936a1f7b81889db46661826',false,'v',true,'private'),"," ('_authority_resource_first_registration_label_hold_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','f708b191607506d62ffb02b2eab31254b38163dfe936a1f7b81889db46661826',false,'v',true,'private'),"]]$edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration topology predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration topology replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration topology body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration topology installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration topology storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd
DROP FUNCTION kaname._authority_resource_first_registration_topology_hold_v1(jsonb,integer,integer);
