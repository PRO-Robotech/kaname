-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Физические поколения всех держателей на трёх предках первой регистрации.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_holder_generations_v1(
 p_sources jsonb,p_rows integer,p_reads integer
) RETURNS TABLE(logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $holders$
DECLARE
 proof jsonb; manifest jsonb; cert jsonb; topology jsonb; labels jsonb;
 v_project text; v_account text; v_cluster constant text:='cluster_root';
 axis record; expected jsonb; n integer; checked record; generations jsonb:='[]'::jsonb;
BEGIN
 proof:=kaname._authority_access_label_generation_latch_require_v1(false);
 manifest:=kaname._authority_resource_manifest_v2();
 cert:=manifest->'registration_certificate';
 labels:=manifest#>'{registration_authority,initial_label_hold}';
 topology:=manifest#>'{registration_authority,initial_topology_hold}';
 v_project:=cert#>>'{command,parent_project_id}';v_account:=cert#>>'{command,parent_account_id}';
 IF manifest->>'state' IS DISTINCT FROM 'prepared' OR manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb
  OR jsonb_typeof(topology) IS DISTINCT FROM 'object' OR jsonb_typeof(labels) IS DISTINCT FROM 'object'
  OR manifest->'registration_authority' ? 'initial_holder_generations'
  OR cert->'initial_access_labels' IS DISTINCT FROM manifest#>'{intent,InitialAccessLabels}'
  OR labels->'access_labels' IS DISTINCT FROM cert->'initial_access_labels'
  OR labels#>>'{census,nonce}' IS DISTINCT FROM proof->>'nonce'
  OR labels#>>'{census,backend}' IS DISTINCT FROM proof->>'backend'
  OR labels#>>'{census,transaction_id}' IS DISTINCT FROM proof->>'transaction_id'
  OR v_project IS NULL OR v_account IS NULL OR topology->>'project_id' IS DISTINCT FROM v_project
  OR topology->>'account_id' IS DISTINCT FROM v_account OR topology->>'cluster_id' IS DISTINCT FROM v_cluster THEN
  RAISE EXCEPTION 'first registration holders require prepared label and topology receipts' USING ERRCODE='42501';END IF;
 IF jsonb_typeof(p_sources) IS DISTINCT FROM 'array' OR jsonb_array_length(p_sources)<>5 THEN
  RAISE EXCEPTION 'first registration holder inventory incomplete' USING ERRCODE='42501';END IF;
 -- Fixed costs include the manifest, lock witness, ACLs, physical tables and
 -- index keys, two relation holds and five receipt entries. Every physical row
 -- (including each independent carrier for the same tuple) is charged below.
 logical_rows:=32;logical_reads:=16;
 IF p_rows IS NULL OR p_rows NOT BETWEEN logical_rows AND 100000
  OR p_reads IS NULL OR p_reads NOT BETWEEN logical_reads+5 AND 4096
  OR octet_length(p_sources::text)>67108864 THEN
  RAISE EXCEPTION 'first registration holder budget exhausted' USING ERRCODE='54000';END IF;
 -- The topology helper has already excluded all writers to relation_fact.
 -- Verify this backend's physical transaction hold before reusing it.
 IF NOT EXISTS(SELECT FROM pg_catalog.pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted
  AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND l.locktype='relation'
  AND l.relation='kaname.relation_fact'::regclass AND l.mode='ExclusiveLock') THEN
  RAISE EXCEPTION 'first registration topology fact lock missing' USING ERRCODE='42501';END IF;
 -- EXCLUSIVE conflicts with ordinary and signed RowExclusive writers and
 -- RowShare tuple lockers. Empty axes remain protected through this transaction.
 LOCK TABLE ONLY kaname.access_binding_emitted_tuples, ONLY kaname.cluster_admin_grants IN EXCLUSIVE MODE NOWAIT;
 IF EXISTS(SELECT FROM (VALUES
  ('kaname.access_binding_emitted_tuples'::regclass,'kaname.access_binding_emitted_fact_capture_v2_idx'::regclass,ARRAY['object','binding_id']),
  ('kaname.cluster_admin_grants'::regclass,'kaname.cluster_admin_grants_cluster_idx'::regclass,ARRAY['cluster_id'])
 ) keys(rel,idx,cols) WHERE NOT EXISTS(
  SELECT FROM pg_class c JOIN pg_index i ON i.indrelid=c.oid JOIN pg_class ix ON ix.oid=i.indexrelid
   JOIN pg_am am ON am.oid=ix.relam
  WHERE c.oid=keys.rel AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
   AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules)
   AND NOT EXISTS(SELECT FROM pg_inherits h WHERE h.inhrelid=c.oid OR h.inhparent=c.oid)
   AND has_table_privilege((proof->>'invoker_oid')::oid,c.oid,'SELECT')
   AND ix.oid=keys.idx AND ix.relkind='i' AND ix.relowner=c.relowner AND am.amname='btree'
   AND i.indisvalid AND i.indisready AND i.indislive AND i.indpred IS NULL AND i.indexprs IS NULL
   AND (SELECT array_agg(a.attname::text ORDER BY k.pos) FROM unnest(i.indkey::smallint[]) WITH ORDINALITY k(num,pos)
    JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=k.num WHERE k.pos<=i.indnkeyatts)=keys.cols)) THEN
  RAISE EXCEPTION 'first registration holder storage or reader privilege differs' USING ERRCODE='42501';END IF;
 FOR axis IN SELECT * FROM (VALUES
  (0,35,'project',v_project),(1,35,'account',v_account),(2,35,'cluster',v_cluster),
  (3,6,'cluster',v_cluster),(4,36,'cluster',v_cluster)
 ) a(pos,kind,typ,id) ORDER BY pos LOOP
  expected:=p_sources->axis.pos;
  IF expected-'states' IS DISTINCT FROM jsonb_build_object('kind',axis.kind,'type',axis.typ,'id',axis.id,'projection','')
   OR jsonb_typeof(expected->'states') IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'first registration holder predicate differs' USING ERRCODE='42501';END IF;
  n:=jsonb_array_length(expected->'states');
  IF n>p_rows-logical_rows THEN
   RAISE EXCEPTION 'first registration holder rows exceed remaining budget' USING ERRCODE='54000';END IF;
  IF EXISTS(SELECT FROM (SELECT v,lag(v) OVER (ORDER BY ord) AS prev FROM
   jsonb_array_elements(expected->'states') WITH ORDINALITY AS input(v,ord)) s
   WHERE jsonb_typeof(v)<>'string' OR (prev#>>'{}') COLLATE "C">=(v#>>'{}') COLLATE "C") THEN
   RAISE EXCEPTION 'first registration holder generations malformed or duplicated' USING ERRCODE='42501';END IF;
  BEGIN
   SELECT * INTO STRICT checked FROM kaname._authority_resource_source_wait_v2(expected,false,n,1);
  EXCEPTION WHEN program_limit_exceeded THEN
   -- All arguments and budgets were checked above. An additional physical
   -- row exceeds the RR count even if the caller witnessed the empty set.
   RAISE EXCEPTION 'first registration holder cardinality changed' USING ERRCODE='P1034';
  END;
  IF checked.logical_rows IS DISTINCT FROM n OR checked.logical_reads IS DISTINCT FROM 1 THEN
   RAISE EXCEPTION 'first registration holder physical cost differs' USING ERRCODE='42501';END IF;
  generations:=generations||jsonb_build_array((expected-'states')||jsonb_build_object(
   'count',n,'states_sha256',encode(sha256(convert_to((expected->'states')::text,'UTF8')),'hex')));
  logical_rows:=logical_rows+n;logical_reads:=logical_reads+1;
 END LOOP;
 UPDATE pg_temp.kaname_authority_resource_manifest m SET registration_authority=m.registration_authority||
  jsonb_build_object('initial_holder_generations',generations)
 WHERE m.state='prepared' AND m.nonce=manifest->>'nonce' AND m.intent=manifest->'intent'
  AND m.registration_certificate=cert AND m.registration_authority=manifest->'registration_authority';
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration holder receipt changed' USING ERRCODE='42501';END IF;
 RETURN NEXT;
EXCEPTION WHEN lock_not_available THEN
 RAISE EXCEPTION 'first registration physical holders are busy' USING ERRCODE='40001';
END;
$holders$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE r record; fn regprocedure:='kaname._authority_resource_first_registration_holder_generations_v1(jsonb,integer,integer)'::regprocedure;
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
        ('_authority_crud_storage_v3()','8dc774c0e173819bb681fd4f95893846c11f5c53f635846a42e4e5402b71a6ff','c495373b06c4ab114b56116fa1b36156ece4950e0900087d33359ba67ae32822',$edits$[[" ('_authority_resource_first_registration_topology_hold_v1(jsonb,integer,integer)','57732699157d74d0c0522381d2f88624bff8031690c67390a3926244d6949043',false,'v',true,'private'),"," ('_authority_resource_first_registration_holder_generations_v1(jsonb,integer,integer)','8f12b9437c2057701a14b93c4108aa023d6edc719714692dbb3bf6d9f07518f1',false,'v',true,'private'),\n ('_authority_resource_first_registration_topology_hold_v1(jsonb,integer,integer)','57732699157d74d0c0522381d2f88624bff8031690c67390a3926244d6949043',false,'v',true,'private'),"]]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','008c7e177c5bd9862b35647060472a9fe0c82c1286b956ae2e092d6d2d87535e','de3a8d3d6fdc96ab843159376dfeb6886a15bf877bbe228729fa80458ea7555f',$edits$[["8dc774c0e173819bb681fd4f95893846c11f5c53f635846a42e4e5402b71a6ff","c495373b06c4ab114b56116fa1b36156ece4950e0900087d33359ba67ae32822"]]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','3c40e26525ac38a0444e6d6dd5a4dd0f016d31f6b7ac5fdbbd50cf501b72bb6d','07881ee11237e155cf8513ddf4868a6331a3a92ce6e38e6ebee6d45e5e41eebb',$edits$[["8dc774c0e173819bb681fd4f95893846c11f5c53f635846a42e4e5402b71a6ff","c495373b06c4ab114b56116fa1b36156ece4950e0900087d33359ba67ae32822"],["008c7e177c5bd9862b35647060472a9fe0c82c1286b956ae2e092d6d2d87535e","de3a8d3d6fdc96ab843159376dfeb6886a15bf877bbe228729fa80458ea7555f"]]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','8a579a4b7f47da21c2a293df31821f1a6de73e75f9320bb83759996ee50c0a0e','ea0c4bd4e715483f3954dd695efb994a135a36d519da09aebd9b40e2ce3eb101',$edits$[["008c7e177c5bd9862b35647060472a9fe0c82c1286b956ae2e092d6d2d87535e","de3a8d3d6fdc96ab843159376dfeb6886a15bf877bbe228729fa80458ea7555f"]]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','97b8a46c46c8bef0111b7e7df4fcd2d39b694df0f48a93a09505df068601bd22','21842ef73011fc9d8136f153bc639143659f3f0aaccdca60f2f29a0b3d86a48d',$edits$[["8a579a4b7f47da21c2a293df31821f1a6de73e75f9320bb83759996ee50c0a0e","ea0c4bd4e715483f3954dd695efb994a135a36d519da09aebd9b40e2ce3eb101"]]$edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration holder generations predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration holder generations replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration holder generations body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration holder generations installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration holder generations storage graph differs' USING ERRCODE='55000';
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
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','21842ef73011fc9d8136f153bc639143659f3f0aaccdca60f2f29a0b3d86a48d','97b8a46c46c8bef0111b7e7df4fcd2d39b694df0f48a93a09505df068601bd22',$edits$[["ea0c4bd4e715483f3954dd695efb994a135a36d519da09aebd9b40e2ce3eb101","8a579a4b7f47da21c2a293df31821f1a6de73e75f9320bb83759996ee50c0a0e"]]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','ea0c4bd4e715483f3954dd695efb994a135a36d519da09aebd9b40e2ce3eb101','8a579a4b7f47da21c2a293df31821f1a6de73e75f9320bb83759996ee50c0a0e',$edits$[["de3a8d3d6fdc96ab843159376dfeb6886a15bf877bbe228729fa80458ea7555f","008c7e177c5bd9862b35647060472a9fe0c82c1286b956ae2e092d6d2d87535e"]]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','07881ee11237e155cf8513ddf4868a6331a3a92ce6e38e6ebee6d45e5e41eebb','3c40e26525ac38a0444e6d6dd5a4dd0f016d31f6b7ac5fdbbd50cf501b72bb6d',$edits$[["de3a8d3d6fdc96ab843159376dfeb6886a15bf877bbe228729fa80458ea7555f","008c7e177c5bd9862b35647060472a9fe0c82c1286b956ae2e092d6d2d87535e"],["c495373b06c4ab114b56116fa1b36156ece4950e0900087d33359ba67ae32822","8dc774c0e173819bb681fd4f95893846c11f5c53f635846a42e4e5402b71a6ff"]]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','de3a8d3d6fdc96ab843159376dfeb6886a15bf877bbe228729fa80458ea7555f','008c7e177c5bd9862b35647060472a9fe0c82c1286b956ae2e092d6d2d87535e',$edits$[["c495373b06c4ab114b56116fa1b36156ece4950e0900087d33359ba67ae32822","8dc774c0e173819bb681fd4f95893846c11f5c53f635846a42e4e5402b71a6ff"]]$edits$::jsonb),
        ('_authority_crud_storage_v3()','c495373b06c4ab114b56116fa1b36156ece4950e0900087d33359ba67ae32822','8dc774c0e173819bb681fd4f95893846c11f5c53f635846a42e4e5402b71a6ff',$edits$[[" ('_authority_resource_first_registration_holder_generations_v1(jsonb,integer,integer)','8f12b9437c2057701a14b93c4108aa023d6edc719714692dbb3bf6d9f07518f1',false,'v',true,'private'),\n ('_authority_resource_first_registration_topology_hold_v1(jsonb,integer,integer)','57732699157d74d0c0522381d2f88624bff8031690c67390a3926244d6949043',false,'v',true,'private'),"," ('_authority_resource_first_registration_topology_hold_v1(jsonb,integer,integer)','57732699157d74d0c0522381d2f88624bff8031690c67390a3926244d6949043',false,'v',true,'private'),"]]$edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration holder generations predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration holder generations replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration holder generations body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration holder generations installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration holder generations storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd
DROP FUNCTION kaname._authority_resource_first_registration_holder_generations_v1(jsonb,integer,integer);
