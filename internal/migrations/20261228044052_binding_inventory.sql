-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- Point predicates in the direct IAM inventory can share a physical read when
-- they use the same table and key. The predicate list and every versioned row
-- are still compared with the independent owner reads in the same RR snapshot.
CREATE FUNCTION kaname._authority_binding_stage_inventory_v1(p_index jsonb,p_invoker oid,p_rows integer,p_reads integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $inventory$
DECLARE
    batch record;
    source_table text;
    key_column text;
    identifiers text[];
    row_count integer;
    matches boolean;
    used_rows integer := 0;
    used_reads integer := 0;
BEGIN
    IF current_setting('transaction_isolation')<>'repeatable read'
       OR p_rows IS NULL OR p_rows NOT BETWEEN 0 AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN 0 AND 4096
       OR jsonb_typeof(p_index) IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'invalid binding RR inventory' USING ERRCODE='42501';
    END IF;
    FOR batch IN
        SELECT s.value#>>'{source,kind}' AS kind,s.value#>>'{source,type}' AS typ,
               jsonb_object_agg(s.value#>>'{source,id}',s.value->'states') AS expected
        FROM jsonb_each(p_index) s
        WHERE s.value#>>'{source,kind}' IN ('1','8','9','10','11','12','13','30','31')
        GROUP BY 1,2 ORDER BY 1,2
    LOOP
        key_column:='id';
        CASE batch.kind
        WHEN '1' THEN
            source_table:=CASE WHEN batch.typ='project' THEN 'projects' END;
        WHEN '8' THEN
            source_table:=CASE WHEN batch.typ='binding' THEN 'access_bindings' END;
        WHEN '9' THEN
            source_table:=CASE WHEN batch.typ='binding' THEN 'access_binding_subjects' END;
            key_column:='binding_id';
        WHEN '10' THEN
            source_table:=CASE WHEN batch.typ='binding' THEN 'access_binding_target_members' END;
            key_column:='binding_id';
        WHEN '11' THEN
            source_table:=CASE WHEN batch.typ='binding' THEN 'access_binding_emitted_tuples' END;
            key_column:='binding_id';
        WHEN '12' THEN
            source_table:=CASE WHEN batch.typ='role' THEN 'roles' END;
        WHEN '13' THEN
            source_table:=CASE WHEN batch.typ='role' THEN 'role_rule_selectors' END;
            key_column:='role_id';
        WHEN '30' THEN
            source_table:=CASE batch.typ WHEN 'iam.account' THEN 'accounts' WHEN 'iam.project' THEN 'projects'
                WHEN 'iam.role' THEN 'roles' WHEN 'iam.group' THEN 'groups' WHEN 'iam.serviceAccount' THEN 'service_accounts'
                WHEN 'iam.accessBinding' THEN 'access_bindings' WHEN 'iam.user' THEN 'users' END;
        WHEN '31' THEN
            source_table:=CASE WHEN batch.typ='iam.user' THEN 'memberships' END;
            key_column:='user_id';
        END CASE;
        IF source_table IS NULL OR NOT coalesce(has_table_privilege(p_invoker,to_regclass('kaname.'||source_table),'SELECT'),false) THEN
            RAISE EXCEPTION 'binding RR source requires original SELECT' USING ERRCODE='42501';
        END IF;
        used_reads:=used_reads+1;
        IF used_reads>p_reads THEN
            RAISE EXCEPTION 'binding source reads exceeded' USING ERRCODE='54000';
        END IF;
        SELECT array_agg(id) INTO identifiers FROM jsonb_object_keys(batch.expected) id;
        EXECUTE format($read$
            WITH actual AS MATERIALIZED (
                SELECT r.%1$I::text COLLATE "C" AS id,jsonb_build_array(r.xmin::text,r.ctid::text,to_jsonb(r)) AS state
                FROM kaname.%2$I r WHERE r.%1$I=ANY($1) LIMIT $2
            ), grouped AS (
                SELECT id,jsonb_agg(state ORDER BY state::text COLLATE "C") AS states FROM actual GROUP BY id
            )
            SELECT (SELECT count(*)::integer FROM actual),NOT EXISTS (
                SELECT FROM jsonb_each($3) proposed
                FULL JOIN grouped a ON a.id=proposed.key COLLATE "C"
                WHERE proposed.key IS NULL OR coalesce(a.states,'[]'::jsonb) IS DISTINCT FROM (
                    SELECT coalesce(jsonb_agg(v ORDER BY v::text COLLATE "C"),'[]'::jsonb)
                    FROM jsonb_array_elements(proposed.value) v
                )
            )
        $read$,key_column,source_table)
        INTO STRICT row_count,matches
        USING identifiers,p_rows-used_rows+1,batch.expected;
        used_rows:=used_rows+row_count;
        IF used_rows>p_rows THEN
            RAISE EXCEPTION 'binding RR source budget exceeded' USING ERRCODE='54000';
        END IF;
        IF NOT matches THEN
            RAISE EXCEPTION 'binding RR source witness differs from canonical rows' USING ERRCODE='42501';
        END IF;
    END LOOP;
    RETURN jsonb_build_object('rows',used_rows,'reads',used_reads);
END;
$inventory$;
-- The RR compiler proves the canonical catalog and role once before calling
-- its private coordinate verifier. All per-object branches, omissions, member
-- states and tuples are checked by the regular proof code.
DO $certificates$
DECLARE
    helper record;
    signature regprocedure;
    arguments text;
    body text;
    needle text;
    edit jsonb;
    grantee name;
BEGIN
    FOR helper IN SELECT * FROM (VALUES
        ('kaname._authority_resource_special_member_core_v2(jsonb,jsonb,text,jsonb,jsonb,jsonb)'::regprocedure,'_authority_binding_stage_special_member_v1','boolean'::regtype,
         '01136a2459e0e7d64fc3eb529967de9cebbbb50fc9497cbd96f73283e1d6ca60','58bc17b7195b6218053019bd4aa0a31294f4f398b8920ecb26d8fdfaf32b7645',jsonb_build_array(
                jsonb_build_array($old$ validation_type text; expected_fp$old$,$new$ expected_fp$new$,1),
                jsonb_build_array($old$ -- Каталог проверяется на реально присутствующем Live типе. Root mapping
 -- нужен не всем ветвям: container действие адресует родителя напрямую.
 -- Ни retired строка, ни подставной Live root сюда не добавляются.
 SELECT (r->>'Module')||'.'||(r->>'Resource') INTO validation_type
 FROM jsonb_array_elements(p_catalog#>'{Live,Resources}') r LIMIT 1;
 IF validation_type IS NULL THEN RAISE EXCEPTION 'special catalog has no live validation type' USING ERRCODE='42501';END IF;
 PERFORM kaname._authority_resource_tuple_relations_v2(p_catalog,role_row,validation_type,'[]','object');
$old$,$new$ -- The signed binding compiler validates this catalog and role before entering the coordinate loop.
$new$,1))),
        ('kaname._authority_resource_coordinate_certificate_v2(jsonb,jsonb,text,jsonb,jsonb)'::regprocedure,'_authority_binding_stage_coordinate_certificate_v1','jsonb'::regtype,
         'c24b6686e9bd21247289b6efcbd2277902da2cb951134cc770bdbeab4af12fe5','04bb941afd9aa5e2fe7d7f80491fc04d6cc532bb6f1773e3974014990f7f16cd',jsonb_build_array(
                jsonb_build_array($old$kaname._authority_resource_special_member_core_v2($old$,$new$kaname._authority_binding_stage_special_member_v1($new$,3),
                jsonb_build_array($old$octet_length(p_index::text)>67108864 OR octet_length(p_catalog::text)>8388608
    OR $old$,$new$$new$,2),
                jsonb_build_array($old$octet_length(p_index::text)>67108864 OR octet_length(p_catalog::text)>8388608
   OR $old$,$new$$new$,1)))
    ) AS helpers(origin,name,result_type,old_digest,new_digest,edits)
    LOOP
        SELECT p.prosrc,pg_get_function_arguments(p.oid) INTO STRICT body,arguments
        FROM pg_proc p WHERE p.oid=helper.origin AND p.proowner=current_user::regrole
          AND p.prokind='f' AND p.prosecdef AND p.provolatile='i' AND NOT p.proretset
          AND p.prorettype=helper.result_type AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM helper.old_digest THEN
            RAISE EXCEPTION 'binding certificate predecessor differs: %',helper.origin USING ERRCODE='55000';
        END IF;
        FOR edit IN SELECT value FROM jsonb_array_elements(helper.edits) LOOP
            needle:=edit->>0;
            IF length(body)-length(replace(body,needle,''))<>length(needle)*(edit->>2)::integer THEN
                RAISE EXCEPTION 'binding certificate patch is ambiguous: %',helper.origin USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM helper.new_digest THEN
            RAISE EXCEPTION 'binding certificate patch differs: %',helper.origin USING ERRCODE='55000';
        END IF;
        EXECUTE format('CREATE FUNCTION kaname.%I(%s) RETURNS %s LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS %L',
                       helper.name,arguments,helper.result_type,body);
    END LOOP;
    FOREACH signature IN ARRAY ARRAY[
        'kaname._authority_binding_stage_inventory_v1(jsonb,oid,integer,integer)'::regprocedure,
        'kaname._authority_binding_stage_special_member_v1(jsonb,jsonb,text,jsonb,jsonb,jsonb)'::regprocedure,
        'kaname._authority_binding_stage_coordinate_certificate_v1(jsonb,jsonb,text,jsonb,jsonb)'::regprocedure
    ] LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',signature);
        FOR grantee IN
            SELECT r.rolname FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
            JOIN pg_roles r ON r.oid=a.grantee WHERE p.oid=signature AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',signature,grantee);
        END LOOP;
    END LOOP;
END;
$certificates$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $patch$
DECLARE
    upgrade constant boolean := true;
    change record;
    edit jsonb;
    signature regprocedure;
    source text;
    definition text;
    body text;
    needle text;
    replacement text;
    delimiter text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding inventory predecessor closure differs' USING ERRCODE='55000';
    END IF;
    FOR change IN SELECT * FROM (VALUES
        (1,'kaname.authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)','995cf5d3e2dd30a4851d6b6c3bd26cfa1b4f6b2404e5219daeedaadb6bc09778','d2fc9a65325a3c540c83333dafd9065120d668cf10b908b2e8e68f718437c2ee',jsonb_build_array(
                jsonb_build_array($old$ catalog jsonb;coordinate jsonb;$old$,$new$ catalog jsonb;certificate_index jsonb;batch_inventory boolean;inventory_cost jsonb;validation_type text;catalog_validated boolean:=false;coordinate jsonb;$new$),
                jsonb_build_array($old$ FOR entry IN SELECT source_entry.* FROM jsonb_each(source_index) source_entry ORDER BY source_entry.key COLLATE "C" LOOP$old$,$new$ -- The proposed carrier selects the read plan. Each plan proves the same
 -- complete set of source predicates, including the carrier itself.
 binding:=kaname._authority_resource_require_capture_v2(source_index,8,'binding',p_input->>'binding');
 batch_inventory:=coalesce(binding->'states'->0->2->>'resource_type' IN ('cluster','project'),false);
 IF batch_inventory THEN
  inventory_cost:=kaname._authority_binding_stage_inventory_v1(source_index,invoker,p_rows,p_reads);
  used_rows:=(inventory_cost->>'rows')::integer;used_reads:=(inventory_cost->>'reads')::integer;
 END IF;
 FOR entry IN SELECT source_entry.* FROM jsonb_each(source_index) source_entry
  WHERE NOT batch_inventory OR source_entry.value#>>'{source,kind}' NOT IN ('1','8','9','10','11','12','13','30','31')
  ORDER BY source_entry.key COLLATE "C" LOOP$new$),
                jsonb_build_array($old$ END LOOP;
 binding:=kaname._authority_resource_require_capture_v2(source_index,8,'binding',p_input->>'binding');
 IF jsonb_array_length(binding->'states')<>1$old$,$new$ END LOOP;
 IF jsonb_array_length(binding->'states')<>1$new$),
                jsonb_build_array($old$ -- КОНЕЦ разбиения coordinate$old$,$new$ -- КОНЕЦ разбиения coordinate
 certificate_index:=source_index;
 IF batch_inventory THEN
  -- The bound on the complete index is checked once. The certificate needs
  -- carrier, subjects, role and selectors. Its input graph already contains
  -- the owner-derived object and ancestor projections from the complete index.
  IF octet_length(source_index::text)>67108864 THEN
   RAISE EXCEPTION 'special member input byte budget exceeded' USING ERRCODE='54000';END IF;
  SELECT jsonb_object_agg(s.key,s.value) INTO certificate_index
  FROM jsonb_each(source_index) s WHERE s.key IN (
   jsonb_build_array(8,'binding',binding->>'id','')::text,
   jsonb_build_array(9,'binding',binding->>'id','')::text,
   jsonb_build_array(12,'role',binding->>'role_id','')::text,
   jsonb_build_array(13,'role',binding->>'role_id','')::text);
  IF role_capture->'states'->0->2->>'live'='true' AND jsonb_array_length(p_input->'coordinates')>0 THEN
   SELECT (r->>'Module')||'.'||(r->>'Resource') INTO validation_type
   FROM jsonb_array_elements(catalog#>'{Live,Resources}') r LIMIT 1;
   IF validation_type IS NULL THEN RAISE EXCEPTION 'special catalog has no live validation type' USING ERRCODE='42501';END IF;
   -- Use the regular validation with the exact catalog and role used by each coordinate.
   PERFORM kaname._authority_resource_tuple_relations_v2(catalog,role_capture->'states'->0->2,validation_type,'[]','object');
   catalog_validated:=true;
  END IF;
 END IF;$new$),
                jsonb_build_array($old$  certificate:=kaname._authority_resource_coordinate_certificate_v2(source_index,catalog,binding->>'id',graph,coordinate->'desired');$old$,$new$  IF catalog_validated THEN
   certificate:=kaname._authority_binding_stage_coordinate_certificate_v1(certificate_index,catalog,binding->>'id',graph,coordinate->'desired');
  ELSE
   certificate:=kaname._authority_resource_coordinate_certificate_v2(certificate_index,catalog,binding->>'id',graph,coordinate->'desired');
  END IF;$new$))),
        (2,'kaname._authority_crud_storage_v3()','83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc','797709c13c01aee6abf8e83adb776b3f3cbe218c713f43d26dde74fd39c0cb33',jsonb_build_array(
                jsonb_build_array($old$995cf5d3e2dd30a4851d6b6c3bd26cfa1b4f6b2404e5219daeedaadb6bc09778$old$,$new$d2fc9a65325a3c540c83333dafd9065120d668cf10b908b2e8e68f718437c2ee$new$),
                jsonb_build_array($old$ ('_authority_binding_stage_source_v3(jsonb,oid,integer)','e3bd8688c1e38e2124e21c9f15bcbab1c2aad809352aa0002835d3e888d5088d',true,'v',true,'private'),$old$,$new$ ('_authority_binding_stage_inventory_v1(jsonb,oid,integer,integer)','c94347db64277d5e748204af82d6112210ec445dc495ef6ee098b18c823cf47a',false,'v',true,'private'),
 ('_authority_binding_stage_special_member_v1(jsonb,jsonb,text,jsonb,jsonb,jsonb)','58bc17b7195b6218053019bd4aa0a31294f4f398b8920ecb26d8fdfaf32b7645',false,'i',true,'private'),
 ('_authority_binding_stage_coordinate_certificate_v1(jsonb,jsonb,text,jsonb,jsonb)','04bb941afd9aa5e2fe7d7f80491fc04d6cc532bb6f1773e3974014990f7f16cd',false,'i',true,'private'),
 ('_authority_binding_stage_source_v3(jsonb,oid,integer)','e3bd8688c1e38e2124e21c9f15bcbab1c2aad809352aa0002835d3e888d5088d',true,'v',true,'private'),$new$),
                jsonb_build_array($old$  ('_authority_role_move_nested_positions_v1(text,integer,integer)','jsonb',3,ARRAY['p_binding_id','p_rows','p_reads']),$old$,$new$  ('_authority_binding_stage_inventory_v1(jsonb,oid,integer,integer)','jsonb',4,ARRAY['p_index','p_invoker','p_rows','p_reads']),
  ('_authority_binding_stage_special_member_v1(jsonb,jsonb,text,jsonb,jsonb,jsonb)','boolean',6,ARRAY['p_index','p_catalog','p_binding_id','p_desired','p_graph','p_verified_members']),
  ('_authority_binding_stage_coordinate_certificate_v1(jsonb,jsonb,text,jsonb,jsonb)','jsonb',5,ARRAY['p_index','p_catalog','p_binding_id','p_graph','p_desired']),
  ('_authority_role_move_nested_positions_v1(text,integer,integer)','jsonb',3,ARRAY['p_binding_id','p_rows','p_reads']),$new$))),
        (3,'kaname._authority_full_contract_storage_v3()','5d38c87bc10eae534423227b68550e0995936b544b4877754763c7117b88befd','16fbfe6c7177b58f4b857c6e3501030d84f71765459f0c54351ead04f6e2f33c',jsonb_build_array(
                jsonb_build_array($old$83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc$old$,$new$797709c13c01aee6abf8e83adb776b3f3cbe218c713f43d26dde74fd39c0cb33$new$))),
        (4,'kaname._authority_metadata_user_exports_v1(oid,boolean)','50cdae2ec11590fe3c226ae6772b39028a0604f063042d6afb4ffff455c29f0d','801d2e4c29a97e97d93abd90f27ad7ea96f5fd86edd77d2e3c30a419afafe00b',jsonb_build_array(
                jsonb_build_array($old$5d38c87bc10eae534423227b68550e0995936b544b4877754763c7117b88befd$old$,$new$16fbfe6c7177b58f4b857c6e3501030d84f71765459f0c54351ead04f6e2f33c$new$))),
        (5,'kaname.authority_metadata_service_account_access_label_ready_v1()','db9cd20cd53482a750036d5a01f3738fc2d4f33b006ec86930318b358ee713f3','48adc7ce1ba13e1678f4239e2a4d1cfb3e9989bcd0a67b2b6808f2235759689f',jsonb_build_array(
                jsonb_build_array($old$83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc$old$,$new$797709c13c01aee6abf8e83adb776b3f3cbe218c713f43d26dde74fd39c0cb33$new$),
                jsonb_build_array($old$5d38c87bc10eae534423227b68550e0995936b544b4877754763c7117b88befd$old$,$new$16fbfe6c7177b58f4b857c6e3501030d84f71765459f0c54351ead04f6e2f33c$new$))),
        (6,'kaname.authority_metadata_user_install_v1(regrole,regrole,boolean)','dbf45eb76aa0538ded3e21808a3aa846dbd6fab76e2c111684a073323c843bbc','6ca299112fe34fb6a9f482de35b51555002aa359e10fd9a536aa7acae04ba8de',jsonb_build_array(
                jsonb_build_array($old$50cdae2ec11590fe3c226ae6772b39028a0604f063042d6afb4ffff455c29f0d$old$,$new$801d2e4c29a97e97d93abd90f27ad7ea96f5fd86edd77d2e3c30a419afafe00b$new$)))
    ) AS changes(step,signature,old_digest,new_digest,edits) ORDER BY step
    LOOP
        signature:=change.signature::regprocedure;
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT source,definition
        FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE p.oid=signature AND p.proowner=n.nspowner AND n.nspowner=current_user::regrole
          AND p.prokind='f' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
        IF encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM
           (CASE WHEN upgrade THEN change.old_digest ELSE change.new_digest END) THEN
            RAISE EXCEPTION 'binding inventory predecessor differs: %',signature USING ERRCODE='55000';
        END IF;
        body:=source;
        FOR edit IN SELECT value FROM jsonb_array_elements(change.edits) LOOP
            needle:=edit->>(CASE WHEN upgrade THEN 0 ELSE 1 END);
            replacement:=edit->>(CASE WHEN upgrade THEN 1 ELSE 0 END);
            IF length(body)-length(replace(body,needle,''))<>length(needle) THEN
                RAISE EXCEPTION 'binding inventory patch is ambiguous: %',signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,replacement);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,source)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||source||delimiter)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM
           (CASE WHEN upgrade THEN change.new_digest ELSE change.old_digest END) THEN
            RAISE EXCEPTION 'binding inventory patch differs: %',signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||source||delimiter,quote_literal(body));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding inventory installed closure differs' USING ERRCODE='55000';
    END IF;
END;
$patch$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $patch$
DECLARE
    upgrade constant boolean := false;
    change record;
    edit jsonb;
    signature regprocedure;
    source text;
    definition text;
    body text;
    needle text;
    replacement text;
    delimiter text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding inventory predecessor closure differs' USING ERRCODE='55000';
    END IF;
    FOR change IN SELECT * FROM (VALUES
        (1,'kaname.authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)','995cf5d3e2dd30a4851d6b6c3bd26cfa1b4f6b2404e5219daeedaadb6bc09778','d2fc9a65325a3c540c83333dafd9065120d668cf10b908b2e8e68f718437c2ee',jsonb_build_array(
                jsonb_build_array($old$ catalog jsonb;coordinate jsonb;$old$,$new$ catalog jsonb;certificate_index jsonb;batch_inventory boolean;inventory_cost jsonb;validation_type text;catalog_validated boolean:=false;coordinate jsonb;$new$),
                jsonb_build_array($old$ FOR entry IN SELECT source_entry.* FROM jsonb_each(source_index) source_entry ORDER BY source_entry.key COLLATE "C" LOOP$old$,$new$ -- The proposed carrier selects the read plan. Each plan proves the same
 -- complete set of source predicates, including the carrier itself.
 binding:=kaname._authority_resource_require_capture_v2(source_index,8,'binding',p_input->>'binding');
 batch_inventory:=coalesce(binding->'states'->0->2->>'resource_type' IN ('cluster','project'),false);
 IF batch_inventory THEN
  inventory_cost:=kaname._authority_binding_stage_inventory_v1(source_index,invoker,p_rows,p_reads);
  used_rows:=(inventory_cost->>'rows')::integer;used_reads:=(inventory_cost->>'reads')::integer;
 END IF;
 FOR entry IN SELECT source_entry.* FROM jsonb_each(source_index) source_entry
  WHERE NOT batch_inventory OR source_entry.value#>>'{source,kind}' NOT IN ('1','8','9','10','11','12','13','30','31')
  ORDER BY source_entry.key COLLATE "C" LOOP$new$),
                jsonb_build_array($old$ END LOOP;
 binding:=kaname._authority_resource_require_capture_v2(source_index,8,'binding',p_input->>'binding');
 IF jsonb_array_length(binding->'states')<>1$old$,$new$ END LOOP;
 IF jsonb_array_length(binding->'states')<>1$new$),
                jsonb_build_array($old$ -- КОНЕЦ разбиения coordinate$old$,$new$ -- КОНЕЦ разбиения coordinate
 certificate_index:=source_index;
 IF batch_inventory THEN
  -- The bound on the complete index is checked once. The certificate needs
  -- carrier, subjects, role and selectors. Its input graph already contains
  -- the owner-derived object and ancestor projections from the complete index.
  IF octet_length(source_index::text)>67108864 THEN
   RAISE EXCEPTION 'special member input byte budget exceeded' USING ERRCODE='54000';END IF;
  SELECT jsonb_object_agg(s.key,s.value) INTO certificate_index
  FROM jsonb_each(source_index) s WHERE s.key IN (
   jsonb_build_array(8,'binding',binding->>'id','')::text,
   jsonb_build_array(9,'binding',binding->>'id','')::text,
   jsonb_build_array(12,'role',binding->>'role_id','')::text,
   jsonb_build_array(13,'role',binding->>'role_id','')::text);
  IF role_capture->'states'->0->2->>'live'='true' AND jsonb_array_length(p_input->'coordinates')>0 THEN
   SELECT (r->>'Module')||'.'||(r->>'Resource') INTO validation_type
   FROM jsonb_array_elements(catalog#>'{Live,Resources}') r LIMIT 1;
   IF validation_type IS NULL THEN RAISE EXCEPTION 'special catalog has no live validation type' USING ERRCODE='42501';END IF;
   -- Use the regular validation with the exact catalog and role used by each coordinate.
   PERFORM kaname._authority_resource_tuple_relations_v2(catalog,role_capture->'states'->0->2,validation_type,'[]','object');
   catalog_validated:=true;
  END IF;
 END IF;$new$),
                jsonb_build_array($old$  certificate:=kaname._authority_resource_coordinate_certificate_v2(source_index,catalog,binding->>'id',graph,coordinate->'desired');$old$,$new$  IF catalog_validated THEN
   certificate:=kaname._authority_binding_stage_coordinate_certificate_v1(certificate_index,catalog,binding->>'id',graph,coordinate->'desired');
  ELSE
   certificate:=kaname._authority_resource_coordinate_certificate_v2(certificate_index,catalog,binding->>'id',graph,coordinate->'desired');
  END IF;$new$))),
        (2,'kaname._authority_crud_storage_v3()','83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc','797709c13c01aee6abf8e83adb776b3f3cbe218c713f43d26dde74fd39c0cb33',jsonb_build_array(
                jsonb_build_array($old$995cf5d3e2dd30a4851d6b6c3bd26cfa1b4f6b2404e5219daeedaadb6bc09778$old$,$new$d2fc9a65325a3c540c83333dafd9065120d668cf10b908b2e8e68f718437c2ee$new$),
                jsonb_build_array($old$ ('_authority_binding_stage_source_v3(jsonb,oid,integer)','e3bd8688c1e38e2124e21c9f15bcbab1c2aad809352aa0002835d3e888d5088d',true,'v',true,'private'),$old$,$new$ ('_authority_binding_stage_inventory_v1(jsonb,oid,integer,integer)','c94347db64277d5e748204af82d6112210ec445dc495ef6ee098b18c823cf47a',false,'v',true,'private'),
 ('_authority_binding_stage_special_member_v1(jsonb,jsonb,text,jsonb,jsonb,jsonb)','58bc17b7195b6218053019bd4aa0a31294f4f398b8920ecb26d8fdfaf32b7645',false,'i',true,'private'),
 ('_authority_binding_stage_coordinate_certificate_v1(jsonb,jsonb,text,jsonb,jsonb)','04bb941afd9aa5e2fe7d7f80491fc04d6cc532bb6f1773e3974014990f7f16cd',false,'i',true,'private'),
 ('_authority_binding_stage_source_v3(jsonb,oid,integer)','e3bd8688c1e38e2124e21c9f15bcbab1c2aad809352aa0002835d3e888d5088d',true,'v',true,'private'),$new$),
                jsonb_build_array($old$  ('_authority_role_move_nested_positions_v1(text,integer,integer)','jsonb',3,ARRAY['p_binding_id','p_rows','p_reads']),$old$,$new$  ('_authority_binding_stage_inventory_v1(jsonb,oid,integer,integer)','jsonb',4,ARRAY['p_index','p_invoker','p_rows','p_reads']),
  ('_authority_binding_stage_special_member_v1(jsonb,jsonb,text,jsonb,jsonb,jsonb)','boolean',6,ARRAY['p_index','p_catalog','p_binding_id','p_desired','p_graph','p_verified_members']),
  ('_authority_binding_stage_coordinate_certificate_v1(jsonb,jsonb,text,jsonb,jsonb)','jsonb',5,ARRAY['p_index','p_catalog','p_binding_id','p_graph','p_desired']),
  ('_authority_role_move_nested_positions_v1(text,integer,integer)','jsonb',3,ARRAY['p_binding_id','p_rows','p_reads']),$new$))),
        (3,'kaname._authority_full_contract_storage_v3()','5d38c87bc10eae534423227b68550e0995936b544b4877754763c7117b88befd','16fbfe6c7177b58f4b857c6e3501030d84f71765459f0c54351ead04f6e2f33c',jsonb_build_array(
                jsonb_build_array($old$83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc$old$,$new$797709c13c01aee6abf8e83adb776b3f3cbe218c713f43d26dde74fd39c0cb33$new$))),
        (4,'kaname._authority_metadata_user_exports_v1(oid,boolean)','50cdae2ec11590fe3c226ae6772b39028a0604f063042d6afb4ffff455c29f0d','801d2e4c29a97e97d93abd90f27ad7ea96f5fd86edd77d2e3c30a419afafe00b',jsonb_build_array(
                jsonb_build_array($old$5d38c87bc10eae534423227b68550e0995936b544b4877754763c7117b88befd$old$,$new$16fbfe6c7177b58f4b857c6e3501030d84f71765459f0c54351ead04f6e2f33c$new$))),
        (5,'kaname.authority_metadata_service_account_access_label_ready_v1()','db9cd20cd53482a750036d5a01f3738fc2d4f33b006ec86930318b358ee713f3','48adc7ce1ba13e1678f4239e2a4d1cfb3e9989bcd0a67b2b6808f2235759689f',jsonb_build_array(
                jsonb_build_array($old$83ee3b6576e46d84ea12b81cd28db7da3ad257b38bbfa82bc2b1ff44b99c6cbc$old$,$new$797709c13c01aee6abf8e83adb776b3f3cbe218c713f43d26dde74fd39c0cb33$new$),
                jsonb_build_array($old$5d38c87bc10eae534423227b68550e0995936b544b4877754763c7117b88befd$old$,$new$16fbfe6c7177b58f4b857c6e3501030d84f71765459f0c54351ead04f6e2f33c$new$))),
        (6,'kaname.authority_metadata_user_install_v1(regrole,regrole,boolean)','dbf45eb76aa0538ded3e21808a3aa846dbd6fab76e2c111684a073323c843bbc','6ca299112fe34fb6a9f482de35b51555002aa359e10fd9a536aa7acae04ba8de',jsonb_build_array(
                jsonb_build_array($old$50cdae2ec11590fe3c226ae6772b39028a0604f063042d6afb4ffff455c29f0d$old$,$new$801d2e4c29a97e97d93abd90f27ad7ea96f5fd86edd77d2e3c30a419afafe00b$new$)))
    ) AS changes(step,signature,old_digest,new_digest,edits) ORDER BY step
    LOOP
        signature:=change.signature::regprocedure;
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT source,definition
        FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE p.oid=signature AND p.proowner=n.nspowner AND n.nspowner=current_user::regrole
          AND p.prokind='f' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
        IF encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM
           (CASE WHEN upgrade THEN change.old_digest ELSE change.new_digest END) THEN
            RAISE EXCEPTION 'binding inventory predecessor differs: %',signature USING ERRCODE='55000';
        END IF;
        body:=source;
        FOR edit IN SELECT value FROM jsonb_array_elements(change.edits) LOOP
            needle:=edit->>(CASE WHEN upgrade THEN 0 ELSE 1 END);
            replacement:=edit->>(CASE WHEN upgrade THEN 1 ELSE 0 END);
            IF length(body)-length(replace(body,needle,''))<>length(needle) THEN
                RAISE EXCEPTION 'binding inventory patch is ambiguous: %',signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,replacement);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,source)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||source||delimiter)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM
           (CASE WHEN upgrade THEN change.new_digest ELSE change.old_digest END) THEN
            RAISE EXCEPTION 'binding inventory patch differs: %',signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||source||delimiter,quote_literal(body));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding inventory installed closure differs' USING ERRCODE='55000';
    END IF;
END;
$patch$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_binding_stage_coordinate_certificate_v1(jsonb,jsonb,text,jsonb,jsonb);
DROP FUNCTION kaname._authority_binding_stage_special_member_v1(jsonb,jsonb,text,jsonb,jsonb,jsonb);
DROP FUNCTION kaname._authority_binding_stage_inventory_v1(jsonb,oid,integer,integer);
