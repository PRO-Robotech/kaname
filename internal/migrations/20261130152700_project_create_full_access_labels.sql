-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The signed FULL Project.Create program holds Apply before the Grant clock.
-- Its protected INSERT claims the first CRUD step and consumes one exact NEW.

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_project_create_full_insert_origin_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $origin$
DECLARE manifest jsonb; expected jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    manifest:=kaname._authority_resource_manifest_v2();
    expected:=manifest#>'{registration_body,project_create_insert_image}';
    IF manifest->>'state' IS DISTINCT FROM 'body'
       OR manifest#>>'{intent,command}' IS DISTINCT FROM 'project.create'
       OR manifest->>'registration_program_claimed' IS DISTINCT FROM 'true'
       OR manifest->'object_command' IS DISTINCT FROM '1'::jsonb
       OR manifest#>>'{registration_program,commands,0,kind}' IS DISTINCT FROM 'project.insert'
       OR jsonb_typeof(expected) IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'protected FULL project insert origin missing' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_authority_resource_manifest
       SET registration_body=registration_body-'project_create_insert_image'
       WHERE state='body' AND object_command=1 AND registration_body->'project_create_insert_image'=expected;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'protected FULL project insert origin already consumed' USING ERRCODE='42501';
    END IF;
    RETURN expected;
END;
$origin$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_project_create_protected_insert_v1(p_request jsonb,p_rows integer,p_reads integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $insert$
DECLARE manifest jsonb; proof jsonb; apply_state jsonb; actor jsonb; applied jsonb;
    entry jsonb; expected jsonb; actual kaname.projects; at_time timestamptz;
    command_rows CONSTANT integer:=4; command_reads CONSTANT integer:=8;
BEGIN
    manifest:=kaname._authority_resource_manifest_v2();
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_source_pending'
       OR manifest->>'state' IS DISTINCT FROM 'body'
       OR manifest#>>'{intent,command}' IS DISTINCT FROM 'project.create'
       OR manifest#>'{intent,input}' IS DISTINCT FROM p_request
       OR manifest->>'registration_program_claimed' IS DISTINCT FROM 'true'
       OR manifest->'object_command' IS DISTINCT FROM '0'::jsonb
       OR manifest#>>'{registration_program,commands,0,kind}' IS DISTINCT FROM 'project.insert'
       OR manifest#>'{registration_program,commands,0,request}' IS DISTINCT FROM p_request
       OR jsonb_typeof(p_request->'AccessLabels') IS DISTINCT FROM 'object' OR p_request->'AccessLabels'='{}'::jsonb
       OR manifest#>>'{registration_sources,parent,row,id}' IS DISTINCT FROM p_request->>'AccountID' THEN
        RAISE EXCEPTION 'protected FULL project insert requires exact signed command' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN command_rows+1 AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN command_reads+1 AND 4096 THEN
        RAISE EXCEPTION 'protected FULL project insert budget exhausted' USING ERRCODE='54000';
    END IF;
    at_time:=(manifest->>'decision_at')::timestamptz;
    entry:=manifest#>'{registration_physical,images,0}';
    expected:=entry->'new';
    IF at_time IS NULL OR NOT isfinite(at_time)
       OR entry->'command' IS DISTINCT FROM '1'::jsonb OR entry->>'table' IS DISTINCT FROM 'projects'
       OR entry->>'operation' IS DISTINCT FROM 'INSERT' OR entry->'required' IS DISTINCT FROM 'true'::jsonb
       OR expected->>'id' IS DISTINCT FROM p_request->>'ID'
       OR expected->>'account_id' IS DISTINCT FROM p_request->>'AccountID'
       OR expected->'access_labels' IS DISTINCT FROM p_request->'AccessLabels' THEN
        RAISE EXCEPTION 'protected FULL project insert image differs' USING ERRCODE='42501';
    END IF;

    apply_state:=manifest#>'{registration_certificate,project_create_apply}';
    actor:=jsonb_build_object('type',split_part(manifest#>>'{intent,actor}',':',1),
        'id',split_part(manifest#>>'{intent,actor}',':',2));
    IF apply_state#>'{receipt,actor}' IS DISTINCT FROM actor
       OR jsonb_typeof(apply_state->'requirements') IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION 'project access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='project_create_apply';
    END IF;
    BEGIN
        applied:=kaname._authority_resource_access_label_sources_require_v1(
            apply_state->'receipt',apply_state->'requirements',at_time,p_rows-command_rows,p_reads-command_reads);
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE EXCEPTION 'project access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='project_create_apply';
    END;
    PERFORM kaname.authority_resource_crud_step_v3('project.insert',p_request);
    UPDATE ONLY pg_temp.kaname_authority_resource_manifest
       SET registration_body=registration_body||jsonb_build_object('project_create_insert_image',expected)
       WHERE state='body' AND object_command=1 AND NOT (registration_body ? 'project_create_insert_image');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'protected FULL project insert origin already opened' USING ERRCODE='42501';
    END IF;
    INSERT INTO kaname.projects AS p (id,account_id,name,description,labels,access_labels,created_at)
    VALUES (expected->>'id',expected->>'account_id',expected->>'name',expected->>'description',
        expected->'labels',expected->'access_labels',(expected->>'created_at')::timestamptz)
    RETURNING p.* INTO STRICT actual;
    IF to_jsonb(actual) IS DISTINCT FROM expected
       OR EXISTS(SELECT FROM ONLY pg_temp.kaname_authority_resource_manifest WHERE registration_body ? 'project_create_insert_image') THEN
        RAISE EXCEPTION 'protected FULL project insert differs from consumed image' USING ERRCODE='42501';
    END IF;
    RETURN jsonb_build_object('project',to_jsonb(actual),'decision_at',at_time,
        'rows',command_rows+(applied->>'rows')::integer,'reads',command_reads+(applied->>'reads')::integer);
END;
$insert$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_project_create_full_insert_origin_v1()'::regprocedure,
        'kaname.authority_project_create_protected_insert_v1(jsonb,integer,integer)'::regprocedure
    ] LOOP
        FOR grantee IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
    FOR grantee IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(p.proacl) a
        JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid='kaname.authority_protocol_enter_full_v3(text,text[],jsonb,text,text,text,text,text,jsonb)'::regprocedure
          AND a.grantee<>p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable
    LOOP
        EXECUTE format('GRANT EXECUTE ON FUNCTION kaname.authority_project_create_protected_insert_v1(jsonb,integer,integer) TO %I',
            grantee.rolname);
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $repin$
DECLARE item record; change jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'protected FULL project predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_crud_intent_v3(jsonb)',
         '7990d1ff3d4c15a3192a703b5a95ff8d21d55e431a6e8723a7436ad4667d762a',
         'd028e9343ba2c732a8005633c836cd596e64912c1e43ee9f55cc05fd6a546bfb',
         $edits$[
  [
    "  owner_account:=input->>'AccountID';\n WHEN 'service_account.create' THEN",
    "  owner_account:=input->>'AccountID';\n  IF input ? 'AccessLabels' AND (kaname.access_labels_valid_v1(input->'AccessLabels') IS DISTINCT FROM true\n   OR input->'AccessLabels'='{}'::jsonb) THEN\n   RAISE EXCEPTION 'invalid CRUD initial project access labels' USING ERRCODE='42501';END IF;\n WHEN 'service_account.create' THEN"
  ],
  [
    "WHEN 'project.create' THEN ARRAY['ID','AccountID','Name','Description','Labels','CreatedAt']",
    "WHEN 'project.create' THEN ARRAY['ID','AccountID','Name','Description','Labels','CreatedAt','AccessLabels']"
  ]
]$edits$::jsonb),
        ('_authority_crud_domain_images_v3(jsonb,jsonb,jsonb,timestamptz)',
         '092aea9c77c443b16de6c595ee2aeca2d22984fdbaf54831faad5b38659ce11d',
         '5f5e36d11dc664586c82aa25a5fcefcaca0c7b36a299d5922a6d722ae9b3e5c1',
         $edits$[
  [
    "'labels',coalesce(nullif(request->'Labels','null'::jsonb),'{}'::jsonb),'access_labels','{}'::jsonb,'created_at',p_at);",
    "'labels',coalesce(nullif(request->'Labels','null'::jsonb),'{}'::jsonb),\n    'access_labels',CASE WHEN descriptor->>'command'='project.create' AND kind='project.insert'\n     THEN coalesce(request->'AccessLabels','{}'::jsonb) ELSE '{}'::jsonb END,'created_at',p_at);"
  ]
]$edits$::jsonb),
        ('_authority_crud_command_plan_v3(jsonb,jsonb)',
         'ea252acb7bcebc7c96da591416609deb3b606d01eeda6a3a32e911a0e77af3d1',
         'd7dedde0209d0f3013cc3ecae8b3c44b32c3fde286beea4a07c02e3cca315bc7',
         $edits$[
  [
    " IF command='account.create' THEN payload:=payload||jsonb_build_object('id_source',input->>'IDSource');END IF;",
    " IF command='project.create' AND input ? 'AccessLabels' THEN\n  payload:=payload||jsonb_build_object('access_labels',input->'AccessLabels');\n END IF;\n IF command='account.create' THEN payload:=payload||jsonb_build_object('id_source',input->>'IDSource');END IF;"
  ]
]$edits$::jsonb),
        ('_authority_resource_crud_prepare_v3(jsonb,integer,integer)',
         'a825fdacfbf44d7420fd98bc7ad3587a035963113f1000781219340382d03028',
         '4938d63e632d4019284a7c64801517a669e156986931bc1deb29b2d743d6eba4',
         $edits$[
  [
    "BEGIN\n proof:=kaname.authority_protocol_attestation();intent:=p_envelope->'intent';descriptor:=kaname._authority_crud_intent_v3(intent);",
    " label_requirements jsonb; apply_receipt jsonb; actor_type text; actor_id text; actor_active boolean;\nBEGIN\n proof:=kaname.authority_protocol_attestation();intent:=p_envelope->'intent';descriptor:=kaname._authority_crud_intent_v3(intent);"
  ],
  [
    " certificate:=jsonb_build_object('intent',intent,'command',descriptor->>'command','program',program,'graph_index',maximum->'graph_index');",
    " certificate:=jsonb_build_object('intent',intent,'command',descriptor->>'command','program',program,'graph_index',maximum->'graph_index');\n IF descriptor->>'command'='project.create' AND intent#>'{input,AccessLabels}' IS NOT NULL\n  AND sources#>>'{parent,row,id}'=descriptor->>'account' AND sources#>'{primary,row}'='null'::jsonb THEN\n  -- Keep Apply refusals private until the ordinary Project.Create decision.\n  IF used_reads>=p_reads OR used_rows>=p_rows THEN\n   RAISE EXCEPTION 'project create Apply actor budget exhausted' USING ERRCODE='54000';END IF;\n  actor_type:=split_part(intent->>'actor',':',1);actor_id:=split_part(intent->>'actor',':',2);\n  IF actor_type='user' THEN\n   SELECT email_verified_at IS NOT NULL INTO actor_active FROM ONLY kaname.users WHERE id=actor_id;\n  ELSE\n   SELECT enabled INTO actor_active FROM ONLY kaname.service_accounts WHERE id=actor_id;\n  END IF;\n  used_rows:=used_rows+1;used_reads:=used_reads+1;\n  IF actor_active THEN\n   label_requirements:=kaname._authority_project_create_access_label_requirements_v1(\n    descriptor->>'account',intent#>'{input,AccessLabels}',p_rows-used_rows,p_reads-used_reads);\n   used_rows:=used_rows+(label_requirements->>'rows')::integer;\n   used_reads:=used_reads+(label_requirements->>'reads')::integer;\n   IF jsonb_typeof(label_requirements->'requirements')='array' THEN\n    apply_receipt:=kaname._authority_resource_access_label_sources_hold_v1(actor_type,actor_id,\n     label_requirements->'requirements',p_rows-used_rows,p_reads-used_reads);\n    used_rows:=used_rows+(apply_receipt->>'rows')::integer;\n    used_reads:=used_reads+(apply_receipt->>'reads')::integer;\n   END IF;\n  END IF;\n  certificate:=certificate||jsonb_build_object('project_create_apply',\n   jsonb_build_object('requirements',label_requirements->'requirements','receipt',apply_receipt));\n END IF;"
  ]
]$edits$::jsonb),
        ('access_labels_immutable_v1()',
         '7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b',
         'c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3',
         $edits$[
  [
    " IF TG_OP='INSERT' THEN\n",
    " IF TG_OP='INSERT' THEN\n  IF TG_RELID='kaname.projects'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1\n   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb\n   AND to_regclass('pg_temp.kaname_authority_resource_manifest') IS NOT NULL\n   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN\n   command:=kaname._authority_project_create_full_insert_origin_v1();\n   IF command IS DISTINCT FROM to_jsonb(NEW) THEN\n    RAISE EXCEPTION 'protected FULL project insert differs from held image' USING ERRCODE='42501';END IF;\n   RETURN NEW;\n  END IF;\n"
  ]
]$edits$::jsonb),
        ('authority_protocol_grant_runtime(regrole)',
         '8cd2a079ab9d1f5aad69d9f5d47ce4486f063b396f2246ef1e4f07d5a9ff5f62',
         '041b4c3ed1ece6efce992c101e52e61bd4c1f0338b68f8187c4f2ac64e0af0bf',
         $edits$[
  [
    "  'authority_binding_create_protected_insert_v1(text)',",
    "  'authority_binding_create_protected_insert_v1(text)',\n  'authority_project_create_protected_insert_v1(jsonb,integer,integer)',"
  ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()',
         '9ebf029d15b888cc4bec15998057f504d9b0e52350ba940d6aeb78f0cf613f68',
         '9c27881d2ac39ff42b8da8bae6c435cf92944a16d1d5edd4802ffc9af2b465fb',
         $edits$[
  [
    "7990d1ff3d4c15a3192a703b5a95ff8d21d55e431a6e8723a7436ad4667d762a",
    "d028e9343ba2c732a8005633c836cd596e64912c1e43ee9f55cc05fd6a546bfb"
  ],
  [
    "092aea9c77c443b16de6c595ee2aeca2d22984fdbaf54831faad5b38659ce11d",
    "5f5e36d11dc664586c82aa25a5fcefcaca0c7b36a299d5922a6d722ae9b3e5c1"
  ],
  [
    "ea252acb7bcebc7c96da591416609deb3b606d01eeda6a3a32e911a0e77af3d1",
    "d7dedde0209d0f3013cc3ecae8b3c44b32c3fde286beea4a07c02e3cca315bc7"
  ],
  [
    "a825fdacfbf44d7420fd98bc7ad3587a035963113f1000781219340382d03028",
    "4938d63e632d4019284a7c64801517a669e156986931bc1deb29b2d743d6eba4"
  ],
  [
    "7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b",
    "c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3"
  ],
  [
    "8cd2a079ab9d1f5aad69d9f5d47ce4486f063b396f2246ef1e4f07d5a9ff5f62",
    "041b4c3ed1ece6efce992c101e52e61bd4c1f0338b68f8187c4f2ac64e0af0bf"
  ],
  [
    " ('authority_binding_create_protected_insert_v1(text)',",
    " ('_authority_project_create_access_label_requirements_v1(text,jsonb,integer,integer)','d3b57e0d4bfb89e47b8fc4cf0e26b95a7776d401f792a988b5093aba3b60fa1c',false,'v',true,'private'),\n ('_authority_project_create_full_insert_origin_v1()','cb2a8de964777160017e1da89de2bc027ab51624d18a082fc91270e76d89e772',false,'v',true,'private'),\n ('authority_project_create_protected_insert_v1(jsonb,integer,integer)','f0461a46c5969e9ce601bc40af167dc8185f89617504a195dfa837d4bf051063',true,'v',true,'export'),\n ('authority_binding_create_protected_insert_v1(text)',"
  ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '29a29f6d024161cb89cae919c24fc9c57d5aca55fc102d54d42b0334ab1fa378',
         '111a4e2cfdab68c26eb04549dbdd259f59e4eb5a82e3d3a609ff8dadb14318e5',
         $edits$[
  [
    "9ebf029d15b888cc4bec15998057f504d9b0e52350ba940d6aeb78f0cf613f68",
    "9c27881d2ac39ff42b8da8bae6c435cf92944a16d1d5edd4802ffc9af2b465fb"
  ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()',
         'f315b5a2f88333a318509074b41436368ee65a8a3dd01f928d709171d4dbb855',
         'c40b875ae88907d33384f48f61e591ba6e3a91f7c28e0d1a11417cff83aad478',
         $edits$[
  [
    "7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b",
    "c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3"
  ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'fc0e99268727f8269d3e5224e58d94df1c46a298ad5b700c3f02b703141f264f',
         'ab696c86f3018e7c45411bff61890c4f3f58a02e44173ea425586a4318fb59ee',
         $edits$[
  [
    "7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b",
    "c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3"
  ],
  [
    "9ebf029d15b888cc4bec15998057f504d9b0e52350ba940d6aeb78f0cf613f68",
    "9c27881d2ac39ff42b8da8bae6c435cf92944a16d1d5edd4802ffc9af2b465fb"
  ],
  [
    "29a29f6d024161cb89cae919c24fc9c57d5aca55fc102d54d42b0334ab1fa378",
    "111a4e2cfdab68c26eb04549dbdd259f59e4eb5a82e3d3a609ff8dadb14318e5"
  ],
  [
    "f315b5a2f88333a318509074b41436368ee65a8a3dd01f928d709171d4dbb855",
    "c40b875ae88907d33384f48f61e591ba6e3a91f7c28e0d1a11417cff83aad478"
  ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '06c4f80f107535c8a00dff4a6f3bea47ced0a11182008ac54f439d34d79c529c',
         '39a606bd66090c3d337875d5a998f017a6d667d4edb101b49f89df499140766e',
         $edits$[
  [
    "29a29f6d024161cb89cae919c24fc9c57d5aca55fc102d54d42b0334ab1fa378",
    "111a4e2cfdab68c26eb04549dbdd259f59e4eb5a82e3d3a609ff8dadb14318e5"
  ],
  [
    "f315b5a2f88333a318509074b41436368ee65a8a3dd01f928d709171d4dbb855",
    "c40b875ae88907d33384f48f61e591ba6e3a91f7c28e0d1a11417cff83aad478"
  ]
]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '8d3e71a23920d59e51c9a933ddd7b605d0ca7763610bf079f778ea583506be48',
         'fdaee1b19fa860d6e623870694f83b050cfd93a2fa7631822833f7bbf658c315',
         $edits$[
  [
    "06c4f80f107535c8a00dff4a6f3bea47ced0a11182008ac54f439d34d79c529c",
    "39a606bd66090c3d337875d5a998f017a6d667d4edb101b49f89df499140766e"
  ]
]$edits$::jsonb)
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'protected FULL project predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'protected FULL project edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'protected FULL project intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'protected FULL project installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'protected FULL project installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE item record; change jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'protected FULL project predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'fdaee1b19fa860d6e623870694f83b050cfd93a2fa7631822833f7bbf658c315',
         '8d3e71a23920d59e51c9a933ddd7b605d0ca7763610bf079f778ea583506be48',
         $edits$[
  [
    "39a606bd66090c3d337875d5a998f017a6d667d4edb101b49f89df499140766e",
    "06c4f80f107535c8a00dff4a6f3bea47ced0a11182008ac54f439d34d79c529c"
  ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '39a606bd66090c3d337875d5a998f017a6d667d4edb101b49f89df499140766e',
         '06c4f80f107535c8a00dff4a6f3bea47ced0a11182008ac54f439d34d79c529c',
         $edits$[
  [
    "c40b875ae88907d33384f48f61e591ba6e3a91f7c28e0d1a11417cff83aad478",
    "f315b5a2f88333a318509074b41436368ee65a8a3dd01f928d709171d4dbb855"
  ],
  [
    "111a4e2cfdab68c26eb04549dbdd259f59e4eb5a82e3d3a609ff8dadb14318e5",
    "29a29f6d024161cb89cae919c24fc9c57d5aca55fc102d54d42b0334ab1fa378"
  ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'ab696c86f3018e7c45411bff61890c4f3f58a02e44173ea425586a4318fb59ee',
         'fc0e99268727f8269d3e5224e58d94df1c46a298ad5b700c3f02b703141f264f',
         $edits$[
  [
    "c40b875ae88907d33384f48f61e591ba6e3a91f7c28e0d1a11417cff83aad478",
    "f315b5a2f88333a318509074b41436368ee65a8a3dd01f928d709171d4dbb855"
  ],
  [
    "111a4e2cfdab68c26eb04549dbdd259f59e4eb5a82e3d3a609ff8dadb14318e5",
    "29a29f6d024161cb89cae919c24fc9c57d5aca55fc102d54d42b0334ab1fa378"
  ],
  [
    "9c27881d2ac39ff42b8da8bae6c435cf92944a16d1d5edd4802ffc9af2b465fb",
    "9ebf029d15b888cc4bec15998057f504d9b0e52350ba940d6aeb78f0cf613f68"
  ],
  [
    "c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3",
    "7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b"
  ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()',
         'c40b875ae88907d33384f48f61e591ba6e3a91f7c28e0d1a11417cff83aad478',
         'f315b5a2f88333a318509074b41436368ee65a8a3dd01f928d709171d4dbb855',
         $edits$[
  [
    "c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3",
    "7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b"
  ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '111a4e2cfdab68c26eb04549dbdd259f59e4eb5a82e3d3a609ff8dadb14318e5',
         '29a29f6d024161cb89cae919c24fc9c57d5aca55fc102d54d42b0334ab1fa378',
         $edits$[
  [
    "9c27881d2ac39ff42b8da8bae6c435cf92944a16d1d5edd4802ffc9af2b465fb",
    "9ebf029d15b888cc4bec15998057f504d9b0e52350ba940d6aeb78f0cf613f68"
  ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()',
         '9c27881d2ac39ff42b8da8bae6c435cf92944a16d1d5edd4802ffc9af2b465fb',
         '9ebf029d15b888cc4bec15998057f504d9b0e52350ba940d6aeb78f0cf613f68',
         $edits$[
  [
    " ('_authority_project_create_access_label_requirements_v1(text,jsonb,integer,integer)','d3b57e0d4bfb89e47b8fc4cf0e26b95a7776d401f792a988b5093aba3b60fa1c',false,'v',true,'private'),\n ('_authority_project_create_full_insert_origin_v1()','cb2a8de964777160017e1da89de2bc027ab51624d18a082fc91270e76d89e772',false,'v',true,'private'),\n ('authority_project_create_protected_insert_v1(jsonb,integer,integer)','f0461a46c5969e9ce601bc40af167dc8185f89617504a195dfa837d4bf051063',true,'v',true,'export'),\n ('authority_binding_create_protected_insert_v1(text)',",
    " ('authority_binding_create_protected_insert_v1(text)',"
  ],
  [
    "041b4c3ed1ece6efce992c101e52e61bd4c1f0338b68f8187c4f2ac64e0af0bf",
    "8cd2a079ab9d1f5aad69d9f5d47ce4486f063b396f2246ef1e4f07d5a9ff5f62"
  ],
  [
    "c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3",
    "7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b"
  ],
  [
    "4938d63e632d4019284a7c64801517a669e156986931bc1deb29b2d743d6eba4",
    "a825fdacfbf44d7420fd98bc7ad3587a035963113f1000781219340382d03028"
  ],
  [
    "d7dedde0209d0f3013cc3ecae8b3c44b32c3fde286beea4a07c02e3cca315bc7",
    "ea252acb7bcebc7c96da591416609deb3b606d01eeda6a3a32e911a0e77af3d1"
  ],
  [
    "5f5e36d11dc664586c82aa25a5fcefcaca0c7b36a299d5922a6d722ae9b3e5c1",
    "092aea9c77c443b16de6c595ee2aeca2d22984fdbaf54831faad5b38659ce11d"
  ],
  [
    "d028e9343ba2c732a8005633c836cd596e64912c1e43ee9f55cc05fd6a546bfb",
    "7990d1ff3d4c15a3192a703b5a95ff8d21d55e431a6e8723a7436ad4667d762a"
  ]
]$edits$::jsonb),
        ('authority_protocol_grant_runtime(regrole)',
         '041b4c3ed1ece6efce992c101e52e61bd4c1f0338b68f8187c4f2ac64e0af0bf',
         '8cd2a079ab9d1f5aad69d9f5d47ce4486f063b396f2246ef1e4f07d5a9ff5f62',
         $edits$[
  [
    "  'authority_binding_create_protected_insert_v1(text)',\n  'authority_project_create_protected_insert_v1(jsonb,integer,integer)',",
    "  'authority_binding_create_protected_insert_v1(text)',"
  ]
]$edits$::jsonb),
        ('access_labels_immutable_v1()',
         'c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3',
         '7936e5a625a92d535536f9000e717a29f3781eb0256a886b0ad97e798aa1403b',
         $edits$[
  [
    " IF TG_OP='INSERT' THEN\n  IF TG_RELID='kaname.projects'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1\n   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb\n   AND to_regclass('pg_temp.kaname_authority_resource_manifest') IS NOT NULL\n   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN\n   command:=kaname._authority_project_create_full_insert_origin_v1();\n   IF command IS DISTINCT FROM to_jsonb(NEW) THEN\n    RAISE EXCEPTION 'protected FULL project insert differs from held image' USING ERRCODE='42501';END IF;\n   RETURN NEW;\n  END IF;\n",
    " IF TG_OP='INSERT' THEN\n"
  ]
]$edits$::jsonb),
        ('_authority_resource_crud_prepare_v3(jsonb,integer,integer)',
         '4938d63e632d4019284a7c64801517a669e156986931bc1deb29b2d743d6eba4',
         'a825fdacfbf44d7420fd98bc7ad3587a035963113f1000781219340382d03028',
         $edits$[
  [
    " certificate:=jsonb_build_object('intent',intent,'command',descriptor->>'command','program',program,'graph_index',maximum->'graph_index');\n IF descriptor->>'command'='project.create' AND intent#>'{input,AccessLabels}' IS NOT NULL\n  AND sources#>>'{parent,row,id}'=descriptor->>'account' AND sources#>'{primary,row}'='null'::jsonb THEN\n  -- Keep Apply refusals private until the ordinary Project.Create decision.\n  IF used_reads>=p_reads OR used_rows>=p_rows THEN\n   RAISE EXCEPTION 'project create Apply actor budget exhausted' USING ERRCODE='54000';END IF;\n  actor_type:=split_part(intent->>'actor',':',1);actor_id:=split_part(intent->>'actor',':',2);\n  IF actor_type='user' THEN\n   SELECT email_verified_at IS NOT NULL INTO actor_active FROM ONLY kaname.users WHERE id=actor_id;\n  ELSE\n   SELECT enabled INTO actor_active FROM ONLY kaname.service_accounts WHERE id=actor_id;\n  END IF;\n  used_rows:=used_rows+1;used_reads:=used_reads+1;\n  IF actor_active THEN\n   label_requirements:=kaname._authority_project_create_access_label_requirements_v1(\n    descriptor->>'account',intent#>'{input,AccessLabels}',p_rows-used_rows,p_reads-used_reads);\n   used_rows:=used_rows+(label_requirements->>'rows')::integer;\n   used_reads:=used_reads+(label_requirements->>'reads')::integer;\n   IF jsonb_typeof(label_requirements->'requirements')='array' THEN\n    apply_receipt:=kaname._authority_resource_access_label_sources_hold_v1(actor_type,actor_id,\n     label_requirements->'requirements',p_rows-used_rows,p_reads-used_reads);\n    used_rows:=used_rows+(apply_receipt->>'rows')::integer;\n    used_reads:=used_reads+(apply_receipt->>'reads')::integer;\n   END IF;\n  END IF;\n  certificate:=certificate||jsonb_build_object('project_create_apply',\n   jsonb_build_object('requirements',label_requirements->'requirements','receipt',apply_receipt));\n END IF;",
    " certificate:=jsonb_build_object('intent',intent,'command',descriptor->>'command','program',program,'graph_index',maximum->'graph_index');"
  ],
  [
    " label_requirements jsonb; apply_receipt jsonb; actor_type text; actor_id text; actor_active boolean;\nBEGIN\n proof:=kaname.authority_protocol_attestation();intent:=p_envelope->'intent';descriptor:=kaname._authority_crud_intent_v3(intent);",
    "BEGIN\n proof:=kaname.authority_protocol_attestation();intent:=p_envelope->'intent';descriptor:=kaname._authority_crud_intent_v3(intent);"
  ]
]$edits$::jsonb),
        ('_authority_crud_command_plan_v3(jsonb,jsonb)',
         'd7dedde0209d0f3013cc3ecae8b3c44b32c3fde286beea4a07c02e3cca315bc7',
         'ea252acb7bcebc7c96da591416609deb3b606d01eeda6a3a32e911a0e77af3d1',
         $edits$[
  [
    " IF command='project.create' AND input ? 'AccessLabels' THEN\n  payload:=payload||jsonb_build_object('access_labels',input->'AccessLabels');\n END IF;\n IF command='account.create' THEN payload:=payload||jsonb_build_object('id_source',input->>'IDSource');END IF;",
    " IF command='account.create' THEN payload:=payload||jsonb_build_object('id_source',input->>'IDSource');END IF;"
  ]
]$edits$::jsonb),
        ('_authority_crud_domain_images_v3(jsonb,jsonb,jsonb,timestamptz)',
         '5f5e36d11dc664586c82aa25a5fcefcaca0c7b36a299d5922a6d722ae9b3e5c1',
         '092aea9c77c443b16de6c595ee2aeca2d22984fdbaf54831faad5b38659ce11d',
         $edits$[
  [
    "'labels',coalesce(nullif(request->'Labels','null'::jsonb),'{}'::jsonb),\n    'access_labels',CASE WHEN descriptor->>'command'='project.create' AND kind='project.insert'\n     THEN coalesce(request->'AccessLabels','{}'::jsonb) ELSE '{}'::jsonb END,'created_at',p_at);",
    "'labels',coalesce(nullif(request->'Labels','null'::jsonb),'{}'::jsonb),'access_labels','{}'::jsonb,'created_at',p_at);"
  ]
]$edits$::jsonb),
        ('_authority_crud_intent_v3(jsonb)',
         'd028e9343ba2c732a8005633c836cd596e64912c1e43ee9f55cc05fd6a546bfb',
         '7990d1ff3d4c15a3192a703b5a95ff8d21d55e431a6e8723a7436ad4667d762a',
         $edits$[
  [
    "WHEN 'project.create' THEN ARRAY['ID','AccountID','Name','Description','Labels','CreatedAt','AccessLabels']",
    "WHEN 'project.create' THEN ARRAY['ID','AccountID','Name','Description','Labels','CreatedAt']"
  ],
  [
    "  owner_account:=input->>'AccountID';\n  IF input ? 'AccessLabels' AND (kaname.access_labels_valid_v1(input->'AccessLabels') IS DISTINCT FROM true\n   OR input->'AccessLabels'='{}'::jsonb) THEN\n   RAISE EXCEPTION 'invalid CRUD initial project access labels' USING ERRCODE='42501';END IF;\n WHEN 'service_account.create' THEN",
    "  owner_account:=input->>'AccountID';\n WHEN 'service_account.create' THEN"
  ]
]$edits$::jsonb)
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'protected FULL project predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'protected FULL project edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'protected FULL project intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'protected FULL project installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'protected FULL project installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_project_create_protected_insert_v1(jsonb,integer,integer);
DROP FUNCTION kaname._authority_project_create_full_insert_origin_v1();
