-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Подготовка первой регистрации с access_labels. Координаты определения,
-- принципал и карта происходят из программы этого писателя.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_label_hold_v1(
 p_index jsonb,p_absence jsonb,p_scopes jsonb,p_named jsonb,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $hold$
DECLARE
 census jsonb; manifest jsonb; cert jsonb; labels jsonb; actor text; module_name text; resource_name text;
 declared record; pair record; requirements jsonb:='[]'::jsonb; sources jsonb; receipt jsonb;
 used_rows integer:=4; used_reads integer:=4; named_rows integer; named_reads integer; label_count integer;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows+1 AND 100000
  OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads+25 AND 4096 THEN
  RAISE EXCEPTION 'first registration label source budget exhausted' USING ERRCODE='54000';END IF;

 census:=kaname._authority_resource_first_registration_named_bindings_v1(
  p_index,p_absence,p_scopes,p_named,p_rows-used_rows,p_reads-used_reads);
 named_rows:=(census->>'logical_rows')::integer;named_reads:=(census->>'logical_reads')::integer;
 manifest:=kaname._authority_resource_manifest_v2();cert:=manifest->'registration_certificate';
 labels:=cert->'initial_access_labels';actor:=cert->>'actor';
 module_name:=cert#>>'{catalog,module}';resource_name:=cert#>>'{catalog,resource}';
 IF manifest->>'state' IS DISTINCT FROM 'prepared' OR manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb
  OR manifest#>'{intent,InitialAccessLabels}' IS DISTINCT FROM labels
  OR kaname.access_labels_valid_v1(labels) IS DISTINCT FROM true OR labels='{}'::jsonb
  OR manifest#>>'{registration_authority,actor}' IS DISTINCT FROM actor
  OR cert->>'actor' IS DISTINCT FROM census->>'actor'
  OR cert->>'object_type' IS DISTINCT FROM (module_name||'.'||resource_name)
  OR cert->>'object_type' IS DISTINCT FROM census->>'object_type' OR cert->>'object_id' IS DISTINCT FROM census->>'object_id'
  OR cert#>>'{command,parent_account_id}' IS DISTINCT FROM census->>'account_id'
  OR cert#>>'{command,parent_project_id}' IS DISTINCT FROM census->>'project_id'
  OR census->>'backend' IS DISTINCT FROM manifest->>'backend'
  OR census->>'transaction_id' IS DISTINCT FROM manifest->>'transaction_id'
  OR census->>'nonce' IS DISTINCT FROM manifest->>'nonce'
  OR manifest->'registration_authority' ? 'initial_label_hold' THEN
  RAISE EXCEPTION 'first registration label source manifest differs' USING ERRCODE='42501';
 END IF;
 -- Учтены одна строка manifest, две строки каталога таблиц, одна запись receipt.
 -- SHARE защищает отсутствие перекрывающегося определения и поколения значений.
 PERFORM kaname._authority_role_move_copy_registry_hold_v1();
 SELECT count(*)::integer INTO label_count FROM jsonb_object_keys(labels);
 used_rows:=used_rows+label_count;
 FOR pair IN SELECT key,value FROM jsonb_each_text(labels) ORDER BY key COLLATE "C" LOOP
  used_rows:=used_rows+5;used_reads:=used_reads+3;
  IF used_rows>p_rows-named_rows OR used_reads>p_reads-named_reads THEN
   RAISE EXCEPTION 'first registration definition budget exhausted' USING ERRCODE='54000';END IF;
  BEGIN
   SELECT d.id,d.scope_kind,d.scope_id,d.revision,d.xmin::text AS row_xmin,d.ctid::text AS row_ctid INTO STRICT declared
   FROM (VALUES ('cluster','cluster_root'),('account',census->>'account_id'),('project',census->>'project_id')) s(kind,id)
   JOIN ONLY kaname.authority_access_label_definition d ON (d.scope_kind,d.scope_id)=(s.kind,s.id)
   WHERE d.module=module_name AND d.resource=resource_name AND d.label_key=pair.key LIMIT 2;
  EXCEPTION WHEN no_data_found OR too_many_rows THEN
   RAISE EXCEPTION 'first registration requires one applicable label definition'
    USING ERRCODE='42501',CONSTRAINT='resource_registration_initial_label_definition';
  END;
  IF kaname.authority_access_label_definition_hold_v1(declared.scope_kind,declared.scope_id,module_name,resource_name,
   pair.key,declared.id,declared.revision,declared.row_xmin,declared.row_ctid,pair.value) IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'first registration label value or definition changed'
    USING ERRCODE='42501',CONSTRAINT='resource_registration_initial_label_value';
  END IF;
  requirements:=requirements||jsonb_build_array(jsonb_build_object('key',pair.key,'old_value',NULL,'new_value',pair.value,
   'definition_id',declared.id,'scope_kind',declared.scope_kind,'scope_id',declared.scope_id,'revision',declared.revision,
   'row_xmin',declared.row_xmin,'row_ctid',declared.row_ctid));
 END LOOP;
 sources:=kaname._authority_resource_access_label_sources_hold_v1('service_account',actor,requirements,
  p_rows-named_rows-used_rows,p_reads-named_reads-used_reads);
 used_rows:=used_rows+(sources->>'rows')::integer;used_reads:=used_reads+(sources->>'reads')::integer;
 IF used_rows IS NULL OR used_rows>p_rows-named_rows OR used_reads IS NULL OR used_reads>p_reads-named_reads
  OR sources->'actor' IS DISTINCT FROM jsonb_build_object('type','service_account','id',actor) THEN
  RAISE EXCEPTION 'first registration label source receipt differs' USING ERRCODE='42501';END IF;
 receipt:=jsonb_build_object('census',census,'access_labels',labels,'requirements',requirements,'authority',sources);
 IF octet_length(receipt::text)>67108864 THEN
  RAISE EXCEPTION 'first registration label receipt too large' USING ERRCODE='54000';END IF;
 UPDATE pg_temp.kaname_authority_resource_manifest m
 SET registration_authority=m.registration_authority||jsonb_build_object('initial_label_hold',receipt)
 WHERE m.state='prepared' AND m.nonce=manifest->>'nonce' AND m.intent=manifest->'intent'
  AND m.registration_certificate=cert AND m.registration_authority=manifest->'registration_authority';
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration label receipt already consumed' USING ERRCODE='42501';END IF;
 RETURN jsonb_build_object('named',census,'hold',jsonb_build_object(
  'definitions',label_count,'source_count',sources->'source_count',
  'source_rows',sources->'rows','source_reads',sources->'reads','rows',used_rows,'reads',used_reads));
EXCEPTION WHEN lock_not_available THEN
 RAISE EXCEPTION 'first registration label sources busy' USING ERRCODE='40001';
END;
$hold$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE r record; fn regprocedure:='kaname._authority_resource_first_registration_label_hold_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)'::regprocedure;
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
        ('_authority_crud_storage_v3()','c8a3e06e48fab99448066279f1bf1b2ce352ea2e4aeb03b5ff27152d1fdebcf3','ff6d3e8935ab1c82c09292ae9a712e581d80a60b422824f52f30a6e6eae12fc6',$edits$[[" ('_authority_resource_first_registration_named_bindings_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','e7382c25b3dfaf0b8c15a2a6ede2cd8425723374320a3e7a17b1ee7996a5285f',false,'v',true,'private'),"," ('_authority_resource_first_registration_label_hold_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','74d0b56907eb49c4451d918dc76341f147f4421ac14ae83f1e780572535a4824',false,'v',true,'private'),\n ('_authority_resource_first_registration_absence_v1(jsonb,jsonb,jsonb,integer,integer)','6b09eb7688be381b4f6947b713ea6c762da86216cc7fd3278b4d04f5e08ff082',false,'v',true,'private'),\n ('_authority_resource_first_registration_scope_bindings_v1(jsonb,jsonb,jsonb,integer,integer)','0c0cec11ce21f1ac3c6ed256fb816cba3714919a83c2273cee6fdedde6b1a461',false,'v',true,'private'),\n ('_authority_resource_access_label_sources_hold_v1(text,text,jsonb,integer,integer)','6c5d4260df16a17e56fe6c12b3490282fb182f8f3985d44411f9f6be02b82e56',false,'v',true,'private'),\n ('_authority_resource_first_registration_named_bindings_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','e7382c25b3dfaf0b8c15a2a6ede2cd8425723374320a3e7a17b1ee7996a5285f',false,'v',true,'private'),"]]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','236ab9a0d4f409e37ca9c1292ff8f18ca53e2c8308eabdc128af6c6eb749cdc3','979974cd4bbaeb51824b684816c90fac127f52dff920fdee0c8029dfb460281b',$edits$[["c8a3e06e48fab99448066279f1bf1b2ce352ea2e4aeb03b5ff27152d1fdebcf3","ff6d3e8935ab1c82c09292ae9a712e581d80a60b422824f52f30a6e6eae12fc6"]]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','7ab5cb7bc720dc7a7176f3929ddee0415dcbd808ed8a9ee7d6cb0d6b12256f90','000ada8e7e6e4e542bb3eeed5a1ba0e50a3a6842dbc9c3342af3b48a6d95c99a',$edits$[["c8a3e06e48fab99448066279f1bf1b2ce352ea2e4aeb03b5ff27152d1fdebcf3","ff6d3e8935ab1c82c09292ae9a712e581d80a60b422824f52f30a6e6eae12fc6"],["236ab9a0d4f409e37ca9c1292ff8f18ca53e2c8308eabdc128af6c6eb749cdc3","979974cd4bbaeb51824b684816c90fac127f52dff920fdee0c8029dfb460281b"]]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','3c12160e70d5f4ef04ec6866400c726e4b2d6cd2afa2cd2f27480429872b8e97','1a893a41ccef076678aab5e9aefcefc22110e3e7a86467525db0464c5cb18ef5',$edits$[["236ab9a0d4f409e37ca9c1292ff8f18ca53e2c8308eabdc128af6c6eb749cdc3","979974cd4bbaeb51824b684816c90fac127f52dff920fdee0c8029dfb460281b"]]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','b7506cc4c81327980fb146d245dde8adcf6be44591ef7a56392f1cb25c3fa4ba','b49d79000f74724b6cc94ea350b4bb751dbd2a1779ad92f05b86646684424645',$edits$[["3c12160e70d5f4ef04ec6866400c726e4b2d6cd2afa2cd2f27480429872b8e97","1a893a41ccef076678aab5e9aefcefc22110e3e7a86467525db0464c5cb18ef5"]]$edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'registration label source hold predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'registration label source hold replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'registration label source hold body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'registration label source hold installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'registration label source hold storage graph differs' USING ERRCODE='55000';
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
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','b49d79000f74724b6cc94ea350b4bb751dbd2a1779ad92f05b86646684424645','b7506cc4c81327980fb146d245dde8adcf6be44591ef7a56392f1cb25c3fa4ba',$edits$[["1a893a41ccef076678aab5e9aefcefc22110e3e7a86467525db0464c5cb18ef5","3c12160e70d5f4ef04ec6866400c726e4b2d6cd2afa2cd2f27480429872b8e97"]]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','1a893a41ccef076678aab5e9aefcefc22110e3e7a86467525db0464c5cb18ef5','3c12160e70d5f4ef04ec6866400c726e4b2d6cd2afa2cd2f27480429872b8e97',$edits$[["979974cd4bbaeb51824b684816c90fac127f52dff920fdee0c8029dfb460281b","236ab9a0d4f409e37ca9c1292ff8f18ca53e2c8308eabdc128af6c6eb749cdc3"]]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','000ada8e7e6e4e542bb3eeed5a1ba0e50a3a6842dbc9c3342af3b48a6d95c99a','7ab5cb7bc720dc7a7176f3929ddee0415dcbd808ed8a9ee7d6cb0d6b12256f90',$edits$[["979974cd4bbaeb51824b684816c90fac127f52dff920fdee0c8029dfb460281b","236ab9a0d4f409e37ca9c1292ff8f18ca53e2c8308eabdc128af6c6eb749cdc3"],["ff6d3e8935ab1c82c09292ae9a712e581d80a60b422824f52f30a6e6eae12fc6","c8a3e06e48fab99448066279f1bf1b2ce352ea2e4aeb03b5ff27152d1fdebcf3"]]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','979974cd4bbaeb51824b684816c90fac127f52dff920fdee0c8029dfb460281b','236ab9a0d4f409e37ca9c1292ff8f18ca53e2c8308eabdc128af6c6eb749cdc3',$edits$[["ff6d3e8935ab1c82c09292ae9a712e581d80a60b422824f52f30a6e6eae12fc6","c8a3e06e48fab99448066279f1bf1b2ce352ea2e4aeb03b5ff27152d1fdebcf3"]]$edits$::jsonb),
        ('_authority_crud_storage_v3()','ff6d3e8935ab1c82c09292ae9a712e581d80a60b422824f52f30a6e6eae12fc6','c8a3e06e48fab99448066279f1bf1b2ce352ea2e4aeb03b5ff27152d1fdebcf3',$edits$[[" ('_authority_resource_first_registration_label_hold_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','74d0b56907eb49c4451d918dc76341f147f4421ac14ae83f1e780572535a4824',false,'v',true,'private'),\n ('_authority_resource_first_registration_absence_v1(jsonb,jsonb,jsonb,integer,integer)','6b09eb7688be381b4f6947b713ea6c762da86216cc7fd3278b4d04f5e08ff082',false,'v',true,'private'),\n ('_authority_resource_first_registration_scope_bindings_v1(jsonb,jsonb,jsonb,integer,integer)','0c0cec11ce21f1ac3c6ed256fb816cba3714919a83c2273cee6fdedde6b1a461',false,'v',true,'private'),\n ('_authority_resource_access_label_sources_hold_v1(text,text,jsonb,integer,integer)','6c5d4260df16a17e56fe6c12b3490282fb182f8f3985d44411f9f6be02b82e56',false,'v',true,'private'),\n ('_authority_resource_first_registration_named_bindings_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','e7382c25b3dfaf0b8c15a2a6ede2cd8425723374320a3e7a17b1ee7996a5285f',false,'v',true,'private'),"," ('_authority_resource_first_registration_named_bindings_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','e7382c25b3dfaf0b8c15a2a6ede2cd8425723374320a3e7a17b1ee7996a5285f',false,'v',true,'private'),"]]$edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'registration label source hold predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'registration label source hold replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'registration label source hold body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'registration label source hold installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'registration label source hold storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd
DROP FUNCTION kaname._authority_resource_first_registration_label_hold_v1(jsonb,jsonb,jsonb,jsonb,integer,integer);
