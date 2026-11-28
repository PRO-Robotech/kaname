-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Permit initial protected labels only on the enrolled Account.Create command.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_account_create_access_label_requirements_v1(
    p_labels jsonb,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $requirements$
DECLARE
    pair record;
    definition record;
    requirements jsonb:='[]'::jsonb;
    used_rows integer;
    used_reads integer:=1;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed'
       OR kaname.access_labels_valid_v1(p_labels) IS DISTINCT FROM true OR p_labels='{}'::jsonb THEN
        RAISE EXCEPTION 'invalid initial account access label image' USING ERRCODE='42501';
    END IF;
    SELECT count(*) INTO used_rows FROM jsonb_object_keys(p_labels);
    IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads AND 4096 THEN
        RAISE EXCEPTION 'initial account access label budget exhausted' USING ERRCODE='54000';
    END IF;
    LOCK TABLE ONLY kaname.authority_access_label_definition IN SHARE MODE NOWAIT;
    FOR pair IN SELECT key,value FROM jsonb_each_text(p_labels) ORDER BY key COLLATE "C" LOOP
        used_rows:=used_rows+4;
        used_reads:=used_reads+3;
        IF used_rows>p_rows OR used_reads>p_reads THEN
            RAISE EXCEPTION 'initial account access label budget exhausted' USING ERRCODE='54000';
        END IF;
        SELECT q.*,count(*) OVER () AS candidates INTO definition FROM (
            SELECT d.id,d.revision,d.xmin::text AS row_xmin,d.ctid::text AS row_ctid
            FROM ONLY kaname.authority_access_label_definition d
            WHERE d.scope_kind='cluster' AND d.scope_id='cluster_root'
              AND d.module='iam' AND d.resource='account' AND d.label_key=pair.key
            ORDER BY d.id LIMIT 2
        ) q LIMIT 1;
        IF NOT FOUND OR definition.candidates<>1
           OR kaname.authority_access_label_definition_hold_v1('cluster','cluster_root','iam','account',
            pair.key,definition.id,definition.revision,definition.row_xmin,definition.row_ctid,pair.value) IS DISTINCT FROM true THEN
            RETURN jsonb_build_object('requirements',NULL,'rows',used_rows,'reads',used_reads);
        END IF;
        requirements:=requirements||jsonb_build_array(jsonb_build_object('key',pair.key,
            'old_value',NULL,'new_value',pair.value,'definition_id',definition.id,
            'scope_kind','cluster','scope_id','cluster_root','revision',definition.revision,
            'row_xmin',definition.row_xmin,'row_ctid',definition.row_ctid));
    END LOOP;
    RETURN jsonb_build_object('requirements',requirements,'rows',used_rows,'reads',used_reads);
END;
$requirements$;

CREATE FUNCTION kaname._authority_account_create_gen1_insert_origin_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $origin$
DECLARE
    proof jsonb:=kaname.authority_protocol_attestation();
    held jsonb;
    manifest jsonb;
    expected jsonb;
    image jsonb;
    storage oid:=to_regclass('pg_temp.kaname_account_create_attempt');
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF pg_trigger_depth()<>1 OR storage IS NULL OR NOT EXISTS(
        SELECT FROM pg_catalog.pg_class c WHERE c.oid=storage AND c.relnamespace=pg_my_temp_schema()
          AND c.relowner=current_user::regrole AND c.relpersistence='t' AND c.relkind='r'
          AND NOT(c.relrowsecurity OR c.relforcerowsecurity)
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
                         WHERE a.grantee<>c.relowner)) THEN
        RAISE EXCEPTION 'protected account INSERT needs its signed held command' USING ERRCODE='42501';
    END IF;
    held:=kaname._authority_account_create_command_v1(proof,NULL,ARRAY['applying']);
    manifest:=kaname._authority_resource_manifest_v2();
    expected:=held->'insert_image';
    image:=manifest#>'{registration_physical,images,0}';
    IF held IS NULL OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR (held->>'decision_at')::timestamptz IS DISTINCT FROM (proof->>'decision_at')::timestamptz
       OR manifest->'intent' IS DISTINCT FROM held->'intent'
       OR manifest->>'state' IS DISTINCT FROM 'body'
       OR manifest->'object_command' IS DISTINCT FROM '1'::jsonb
       OR manifest->'registration_program_claimed' IS DISTINCT FROM 'true'::jsonb
       OR manifest#>>'{registration_program,commands,0,kind}' IS DISTINCT FROM 'account.insert'
       OR jsonb_typeof(expected) IS DISTINCT FROM 'object'
       OR expected->'access_labels' IS DISTINCT FROM held#>'{intent,input,Account,AccessLabels}'
       OR image->>'table' IS DISTINCT FROM 'accounts'
       OR image->>'operation' IS DISTINCT FROM 'INSERT'
       OR image->'command' IS DISTINCT FROM '1'::jsonb
       OR image->'old' IS DISTINCT FROM 'null'::jsonb
       OR image->'required' IS DISTINCT FROM 'true'::jsonb
       OR image->'new' IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'protected account INSERT image differs' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_account_create_attempt SET insert_image=NULL
       WHERE singleton AND phase='applying' AND insert_image=expected
         AND nonce=(proof->>'nonce')::uuid;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'protected account INSERT approval was consumed' USING ERRCODE='42501';
    END IF;
    RETURN expected;
END;
$origin$;

CREATE FUNCTION kaname.authority_account_create_apply_protected_v1(
    p_at timestamptz,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE
    proof jsonb:=kaname.authority_protocol_attestation();
    held jsonb;
    protected_labels jsonb;
    applied jsonb;
    result jsonb;
    command_rows constant integer:=8;
    command_reads constant integer:=16;
BEGIN
    held:=kaname._authority_account_create_command_v1(proof,NULL,ARRAY['grant_pending']);
    protected_labels:=held#>'{intent,input,Account,AccessLabels}';
    IF held IS NULL OR pg_trigger_depth()<>0 OR p_at IS NULL OR NOT isfinite(p_at)
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR p_at IS DISTINCT FROM (proof->>'decision_at')::timestamptz
       OR p_at IS DISTINCT FROM (held->>'decision_at')::timestamptz
       OR kaname.access_labels_valid_v1(protected_labels) IS DISTINCT FROM true
       OR protected_labels='{}'::jsonb THEN
        RAISE EXCEPTION 'protected account creation final decision differs' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN command_rows+1 AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN command_reads+1 AND 4096 THEN
        RAISE EXCEPTION 'protected account creation final budget exhausted' USING ERRCODE='54000';
    END IF;
    IF NOT EXISTS(SELECT FROM ONLY kaname.users u
        WHERE u.id=held#>>'{intent,input,Account,OwnerUserID}'
          AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL)
       OR held#>'{apply_receipt,actor}' IS DISTINCT FROM
            jsonb_build_object('type','user','id',held#>>'{intent,input,Account,OwnerUserID}')
       OR jsonb_typeof(held->'label_requirements') IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION 'account access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='account_create_apply';
    END IF;
    BEGIN
        applied:=kaname._authority_resource_access_label_sources_require_v1(held->'apply_receipt',
            held->'label_requirements',p_at,p_rows-command_rows,p_reads-command_reads);
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE EXCEPTION 'account access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='account_create_apply';
    END;
    UPDATE ONLY pg_temp.kaname_account_create_attempt SET apply_map=protected_labels
       WHERE singleton AND phase='grant_pending' AND apply_map IS NULL AND nonce=(proof->>'nonce')::uuid;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'protected account creation Apply already consumed' USING ERRCODE='42501';
    END IF;
    result:=kaname.authority_account_create_apply_v1(p_at);
    RETURN result||jsonb_build_object('decision_at',p_at,'rows',command_rows+(applied->>'rows')::integer,
        'reads',command_reads+(applied->>'reads')::integer);
END;
$apply$;

DO $private$
DECLARE fn regprocedure; grantee record; seat record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_account_create_access_label_requirements_v1(jsonb,integer,integer)'::regprocedure,
        'kaname._authority_account_create_gen1_insert_origin_v1()'::regprocedure,
        'kaname.authority_account_create_apply_protected_v1(timestamptz,integer,integer)'::regprocedure
    ] LOOP
        FOR grantee IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
    FOR seat IN SELECT e.executor_name FROM ONLY kaname.authority_account_create_executor e
        WHERE e.singleton AND kaname._authority_account_create_pair_v1(e.runtime_oid,e.runtime_name::text,e.executor_oid)
          AND has_function_privilege(e.executor_oid,'kaname.authority_account_create_apply_v1(timestamptz)','EXECUTE')
    LOOP
        EXECUTE format('GRANT EXECUTE ON FUNCTION kaname.authority_account_create_apply_protected_v1(timestamptz,integer,integer) TO %I',
            seat.executor_name);
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $account$
DECLARE
    item record;
    change jsonb;
    fn regprocedure;
    original text;
    body text;
    definition text;
    marker text;
    needle text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Account.Create predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_crud_intent_v3(jsonb)',
         'd028e9343ba2c732a8005633c836cd596e64912c1e43ee9f55cc05fd6a546bfb',
         'ad308ec25a566a91e376feede2ec9ad979c5ff0ee6688ea0b19860576e2407f9',
         $edits$[
  [
    "  object_input:=input->'Account';target_table:='accounts';target_type:='account';",
    "  object_input:=input->'Account';target_table:='accounts';target_type:='account';\n  IF object_input ? 'AccessLabels' AND (kaname.access_labels_valid_v1(object_input->'AccessLabels') IS DISTINCT FROM true\n   OR object_input->'AccessLabels'='{}'::jsonb) THEN\n   RAISE EXCEPTION 'invalid CRUD initial account access labels' USING ERRCODE='42501';END IF;"
  ],
  [
    "WHEN 'account.create' THEN ARRAY['ID','Name','Description','Labels','OwnerUserID','CreatedAt']",
    "WHEN 'account.create' THEN ARRAY['ID','Name','Description','Labels','OwnerUserID','CreatedAt','AccessLabels']"
  ]
]$edits$::jsonb),
        ('_authority_crud_domain_images_v3(jsonb,jsonb,jsonb,timestamptz)',
         '5f5e36d11dc664586c82aa25a5fcefcaca0c7b36a299d5922a6d722ae9b3e5c1',
         '265d92950e7a3a0feea390863bd1965a8a74a7391c44783f26cbb4fa896ebbe0',
         $edits$[
  [
    "'access_labels',CASE WHEN descriptor->>'command'='project.create' AND kind='project.insert'",
    "'access_labels',CASE WHEN kind='account.insert'\n      OR (descriptor->>'command'='project.create' AND kind='project.insert')"
  ]
]$edits$::jsonb),
        ('_authority_crud_command_plan_v3(jsonb,jsonb)',
         'd7dedde0209d0f3013cc3ecae8b3c44b32c3fde286beea4a07c02e3cca315bc7',
         '370d2a4cd3464a7ab957aaf5117d4b8887c0ae98a055886f54266886b8818fec',
         $edits$[
  [
    " IF command='account.create' THEN payload:=payload||jsonb_build_object('id_source',input->>'IDSource');END IF;",
    " IF command='account.create' THEN\n  payload:=payload||jsonb_build_object('id_source',input->>'IDSource');\n  IF input#>'{Account,AccessLabels}' IS NOT NULL THEN\n   payload:=payload||jsonb_build_object('access_labels',input#>'{Account,AccessLabels}');\n  END IF;\n END IF;"
  ],
  [
    "    'RoleID','rol72122ce96bfec66e2','BindingID',binding_id,'TenantAccountID',target_id,'ExtraPayload',NULL));\n ELSIF command IN ('project.create','service_account.create') THEN",
    "    'RoleID','rol72122ce96bfec66e2','BindingID',binding_id,'TenantAccountID',target_id,'ExtraPayload',NULL));\n  IF input#>'{Account,AccessLabels}' IS NOT NULL THEN\n   commands:=commands||kaname._authority_crud_command_v3('reconcile',\n    jsonb_build_object('EventType','mirror.upsert','ObjectType','iam.account','ObjectID',target_id));\n  END IF;\n ELSIF command IN ('project.create','service_account.create') THEN"
  ]
]$edits$::jsonb),
        ('_authority_resource_crud_prepare_v3(jsonb,integer,integer)',
         '4938d63e632d4019284a7c64801517a669e156986931bc1deb29b2d743d6eba4',
         '9c4f1558c848dbe22cba32e41fedb252c94aa95790386f3282195359a8880048',
         $edits$[
  [
    " SELECT * INTO STRICT bundle_result FROM kaname._authority_resource_bundle_catalog_v2(p_rows,p_reads);",
    " IF descriptor->>'command'='account.create' AND intent#>'{input,Account,AccessLabels}' IS NOT NULL\n  AND kaname._authority_account_create_command_v1(proof,intent,ARRAY['prewait']) IS NULL THEN\n  RAISE EXCEPTION 'protected account create requires the enrolled command' USING ERRCODE='42501';END IF;\n SELECT * INTO STRICT bundle_result FROM kaname._authority_resource_bundle_catalog_v2(p_rows,p_reads);"
  ]
]$edits$::jsonb),
        ('authority_account_create_enter_v1(jsonb,jsonb,text,text,text,oid,text)',
         '77ec742496480adf5aaf4d3fade4a566fd73cb7da264460b81a240eb13a50b57',
         '78bc8481d784f6972f94da5d5f2b2e90e06140f21d546164d6d55f8fe3144940',
         $edits$[
  [
    "intent jsonb NOT NULL, phase text NOT NULL, decision_at timestamptz",
    "intent jsonb NOT NULL, phase text NOT NULL, decision_at timestamptz,\n        label_requirements jsonb, apply_receipt jsonb, apply_map jsonb, insert_image jsonb"
  ],
  [
    "    INSERT INTO pg_temp.kaname_account_create_attempt VALUES(true,pg_backend_pid(),pg_current_xact_id(),",
    "    INSERT INTO pg_temp.kaname_account_create_attempt(\n        singleton,backend,transaction_id,nonce,executor_oid,executor_name,runtime_oid,intent,phase,decision_at\n    ) VALUES(true,pg_backend_pid(),pg_current_xact_id(),"
  ]
]$edits$::jsonb),
        ('authority_account_create_prewait_v1(jsonb,integer,integer)',
         '30d1d7485cea36302f38b4537ebd10c6d5f6d5f40084bafdcc5a4bf459b9bbcd',
         'f50b80b820e50b1096d4e628fb8b9c473607152e586428c3e5befeeaaea0cd03',
         $edits$[
  [
    "DECLARE proof jsonb:=kaname.authority_protocol_attestation(); held jsonb; reserved record;",
    "DECLARE proof jsonb:=kaname.authority_protocol_attestation(); held jsonb; reserved record;\n    actor text; protected_labels jsonb; definition_capture jsonb; receipt jsonb;\n    used_rows integer; used_reads integer;"
  ],
  [
    "    UPDATE ONLY pg_temp.kaname_account_create_attempt SET phase='prepared' WHERE singleton;\n    RETURN QUERY SELECT reserved.logical_rows,reserved.logical_reads;",
    "    used_rows:=reserved.logical_rows; used_reads:=reserved.logical_reads;\n    protected_labels:=held#>'{intent,input,Account,AccessLabels}';\n    IF protected_labels IS NOT NULL THEN\n        actor:=held#>>'{intent,input,Account,OwnerUserID}';\n        IF used_rows>=p_rows OR used_reads>=p_reads THEN\n            RAISE EXCEPTION 'account creation actor budget exhausted' USING ERRCODE='54000';\n        END IF;\n        used_rows:=used_rows+1; used_reads:=used_reads+1;\n        -- Defer the Apply refusal until the final command has passed the\n        -- existing User admission, supplied-ID check and held Grant.\n        PERFORM u.id FROM ONLY kaname.users u\n          WHERE u.id=actor AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL\n          FOR SHARE OF u NOWAIT;\n        IF FOUND THEN\n            definition_capture:=kaname._authority_account_create_access_label_requirements_v1(\n                protected_labels,p_rows-used_rows,p_reads-used_reads);\n            used_rows:=used_rows+(definition_capture->>'rows')::integer;\n            used_reads:=used_reads+(definition_capture->>'reads')::integer;\n            IF jsonb_typeof(definition_capture->'requirements')='array' THEN\n                receipt:=kaname._authority_resource_access_label_sources_hold_v1('user',actor,\n                    definition_capture->'requirements',p_rows-used_rows,p_reads-used_reads);\n                used_rows:=used_rows+(receipt->>'rows')::integer;\n                used_reads:=used_reads+(receipt->>'reads')::integer;\n            END IF;\n        END IF;\n    END IF;\n    UPDATE ONLY pg_temp.kaname_account_create_attempt SET phase='prepared',\n        label_requirements=definition_capture->'requirements',apply_receipt=receipt WHERE singleton;\n    RETURN QUERY SELECT used_rows,used_reads;"
  ]
]$edits$::jsonb),
        ('authority_account_create_apply_v1(timestamptz)',
         'eb84f6f755acffa997857609e7c41c8506a22a7c14731515e3ca616a54869959',
         'dd397a6ad5ecdd046914fe5dada530f19ada6b85a85105c114364c4ed0841d54',
         $edits$[
  [
    "    stamp timestamptz; command jsonb; request jsonb; step jsonb; account_row jsonb;",
    "    stamp timestamptz; command jsonb; request jsonb; step jsonb; account_row jsonb; protected_labels jsonb; expected_account jsonb;"
  ],
  [
    "    intent:=held->'intent';\n    m:=kaname._authority_resource_manifest_v2();",
    "    intent:=held->'intent';\n    protected_labels:=intent#>'{input,Account,AccessLabels}';\n    IF protected_labels IS NOT NULL THEN\n        IF held->'apply_map' IS DISTINCT FROM protected_labels THEN\n            RAISE EXCEPTION 'protected account creation requires approved Apply' USING ERRCODE='42501';\n        END IF;\n        expected:=array_append(expected,'reconcile');\n    END IF;\n    m:=kaname._authority_resource_manifest_v2();"
  ],
  [
    "OR jsonb_array_length(m#>'{registration_program,commands}') IS DISTINCT FROM 11 THEN",
    "OR jsonb_array_length(m#>'{registration_program,commands}') IS DISTINCT FROM cardinality(expected) THEN"
  ],
  [
    "            INSERT INTO kaname.accounts AS a(id,name,description,labels,owner_user_id,created_at)\n            VALUES(request->>'ID',request->>'Name',request->>'Description',coalesce(nullif(request->'Labels','null'::jsonb),'{}'::jsonb),request->>'OwnerUserID',stamp)",
    "            IF protected_labels IS NOT NULL THEN\n                expected_account:=m#>'{registration_physical,images,0,new}';\n                IF expected_account->'access_labels' IS DISTINCT FROM protected_labels THEN\n                    RAISE EXCEPTION 'protected account differs from the compiled image' USING ERRCODE='42501';\n                END IF;\n                UPDATE ONLY pg_temp.kaname_account_create_attempt SET insert_image=expected_account\n                   WHERE singleton AND phase='applying' AND insert_image IS NULL AND apply_map=protected_labels;\n                IF NOT FOUND THEN\n                    RAISE EXCEPTION 'protected account INSERT approval was already opened' USING ERRCODE='42501';\n                END IF;\n            END IF;\n            INSERT INTO kaname.accounts AS a(id,name,description,labels,owner_user_id,created_at,access_labels)\n            VALUES(request->>'ID',request->>'Name',request->>'Description',coalesce(nullif(request->'Labels','null'::jsonb),'{}'::jsonb),\n                request->>'OwnerUserID',stamp,coalesce(protected_labels,'{}'::jsonb))"
  ],
  [
    "            SET CONSTRAINTS kaname.accounts_quota_count,kaname.accounts_rate_admission IMMEDIATE;",
    "            IF protected_labels IS NOT NULL AND (account_row IS DISTINCT FROM expected_account\n               OR EXISTS(SELECT FROM ONLY pg_temp.kaname_account_create_attempt WHERE insert_image IS NOT NULL)) THEN\n                RAISE EXCEPTION 'protected account creation returned a different account' USING ERRCODE='42501';\n            END IF;\n            SET CONSTRAINTS kaname.accounts_quota_count,kaname.accounts_rate_admission IMMEDIATE;"
  ]
]$edits$::jsonb),
        ('access_labels_immutable_v1()',
         'c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3',
         'ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f',
         $edits$[
  [
    " IF TG_OP='INSERT' THEN\n",
    " IF TG_OP='INSERT' THEN\n  IF TG_RELID='kaname.accounts'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1\n   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb\n   AND to_regclass('pg_temp.kaname_account_create_attempt') IS NOT NULL\n   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN\n   command:=kaname._authority_account_create_gen1_insert_origin_v1();\n   IF command IS DISTINCT FROM to_jsonb(NEW) THEN\n    RAISE EXCEPTION 'protected account INSERT differs from held image' USING ERRCODE='42501';END IF;\n   RETURN NEW;\n  END IF;\n"
  ]
]$edits$::jsonb),
        ('authority_account_create_install_v1(regrole,regrole)',
         '4ac1d13d1377d46a52c75de17ad63d73989d98f777477d1473392c41fc59082e',
         '733dbd2cfd0fa7c082dc055f4f926ee4874279b84365ea6712e65f085b55fe5e',
         $edits$[
  [
    "        'kaname.authority_account_create_apply_v1(timestamptz)'::regprocedure,",
    "        'kaname.authority_account_create_apply_v1(timestamptz)'::regprocedure,\n        'kaname.authority_account_create_apply_protected_v1(timestamptz,integer,integer)'::regprocedure,"
  ]
]$edits$::jsonb),
        ('_authority_same_pair_exec_acl_v1(oid,oid,oid[])',
         '796b0ac72c49e2b354dee276be2c9ce27469a3d658554ddc2f3e98f7609ad1f3',
         'd81923c59fb553e447f2f9dbcc83c1c310a1259298a7970226fa0cb8d6ed9f54',
         $edits$[
  [
    "        'kaname.authority_account_create_apply_v1(timestamptz)',",
    "        'kaname.authority_account_create_apply_v1(timestamptz)',\n        'kaname.authority_account_create_apply_protected_v1(timestamptz,integer,integer)',"
  ]
]$edits$::jsonb),
        ('authority_account_create_ready_v1(oid,text)',
         '938b2e480dd692e7342719ed9ae920b7fcfcb88e56998027fa06d42157eea8cb',
         'fb5c0d5c2c45147181bb11447dc616c262d0bcd6fafeb56c2faffff349aadd17',
         $edits$[
  [
    "77ec742496480adf5aaf4d3fade4a566fd73cb7da264460b81a240eb13a50b57",
    "78bc8481d784f6972f94da5d5f2b2e90e06140f21d546164d6d55f8fe3144940"
  ],
  [
    "30d1d7485cea36302f38b4537ebd10c6d5f6d5f40084bafdcc5a4bf459b9bbcd",
    "f50b80b820e50b1096d4e628fb8b9c473607152e586428c3e5befeeaaea0cd03"
  ],
  [
    "eb84f6f755acffa997857609e7c41c8506a22a7c14731515e3ca616a54869959",
    "dd397a6ad5ecdd046914fe5dada530f19ada6b85a85105c114364c4ed0841d54"
  ],
  [
    "4ac1d13d1377d46a52c75de17ad63d73989d98f777477d1473392c41fc59082e",
    "733dbd2cfd0fa7c082dc055f4f926ee4874279b84365ea6712e65f085b55fe5e"
  ],
  [
    "           ('_authority_account_create_intent_v1(jsonb)',",
    "           ('_authority_account_create_access_label_requirements_v1(jsonb,integer,integer)','30d0653ff7f2d845240e81fbef3602439f4ba5e42ea6313cba976139792bebc7','plpgsql','v',false,false),\n           ('_authority_account_create_gen1_insert_origin_v1()','40b1ed222192fae5c1788f7b8f6ecc8fd106413ce0d7ff1b9bf4971b4711755b','plpgsql','v',false,false),\n           ('authority_account_create_apply_protected_v1(timestamptz,integer,integer)','0631a825d381698eaec71a7b1bc0f32e55b8f6e4f9a57ec9df78192b949d448c','plpgsql','v',true,true),\n           ('_authority_account_create_intent_v1(jsonb)',"
  ]
]$edits$::jsonb),
        ('_authority_project_create_gen1_dependencies_v1(oid)',
         'ba6c1ae20caf67889fdba72f91e8858ffe2ed3c148909a42a9b2477ceb0fc217',
         '532c35dcc25182276ab68e83c8433b0cfbdc2198cd97b8aa95aaadfc8dca7001',
         $edits$[
  [
    "938b2e480dd692e7342719ed9ae920b7fcfcb88e56998027fa06d42157eea8cb",
    "fb5c0d5c2c45147181bb11447dc616c262d0bcd6fafeb56c2faffff349aadd17"
  ]
]$edits$::jsonb),
        ('authority_project_create_gen1_ready_v1(oid,text)',
         'f5641b7b3bfe5731e77b2639c75c303c86dccff9f36065f05441c12aeb2d8bee',
         'c13c805f5d88c66a69e13f3408cea37f64a4aeb7cb782b47f29123925c2d334a',
         $edits$[
  [
    "ba6c1ae20caf67889fdba72f91e8858ffe2ed3c148909a42a9b2477ceb0fc217",
    "532c35dcc25182276ab68e83c8433b0cfbdc2198cd97b8aa95aaadfc8dca7001"
  ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()',
         'c40b875ae88907d33384f48f61e591ba6e3a91f7c28e0d1a11417cff83aad478',
         '15580f1a9e04713070e10007e3dcadc9b87a42b8d476ea6d14438b980ef05f92',
         $edits$[
  [
    "c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3",
    "ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f"
  ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()',
         '0a7803815d45809ef0f5ef59be8f9505d192485b0a5a110398ac9948ec392645',
         '6a149262dcbcd1048c076f777eb88472ea228410103234ab8ea9ac8fd21dc0da',
         $edits$[
  [
    "d028e9343ba2c732a8005633c836cd596e64912c1e43ee9f55cc05fd6a546bfb",
    "ad308ec25a566a91e376feede2ec9ad979c5ff0ee6688ea0b19860576e2407f9"
  ],
  [
    "5f5e36d11dc664586c82aa25a5fcefcaca0c7b36a299d5922a6d722ae9b3e5c1",
    "265d92950e7a3a0feea390863bd1965a8a74a7391c44783f26cbb4fa896ebbe0"
  ],
  [
    "d7dedde0209d0f3013cc3ecae8b3c44b32c3fde286beea4a07c02e3cca315bc7",
    "370d2a4cd3464a7ab957aaf5117d4b8887c0ae98a055886f54266886b8818fec"
  ],
  [
    "4938d63e632d4019284a7c64801517a669e156986931bc1deb29b2d743d6eba4",
    "9c4f1558c848dbe22cba32e41fedb252c94aa95790386f3282195359a8880048"
  ],
  [
    "77ec742496480adf5aaf4d3fade4a566fd73cb7da264460b81a240eb13a50b57",
    "78bc8481d784f6972f94da5d5f2b2e90e06140f21d546164d6d55f8fe3144940"
  ],
  [
    "30d1d7485cea36302f38b4537ebd10c6d5f6d5f40084bafdcc5a4bf459b9bbcd",
    "f50b80b820e50b1096d4e628fb8b9c473607152e586428c3e5befeeaaea0cd03"
  ],
  [
    "eb84f6f755acffa997857609e7c41c8506a22a7c14731515e3ca616a54869959",
    "dd397a6ad5ecdd046914fe5dada530f19ada6b85a85105c114364c4ed0841d54"
  ],
  [
    "4ac1d13d1377d46a52c75de17ad63d73989d98f777477d1473392c41fc59082e",
    "733dbd2cfd0fa7c082dc055f4f926ee4874279b84365ea6712e65f085b55fe5e"
  ],
  [
    "938b2e480dd692e7342719ed9ae920b7fcfcb88e56998027fa06d42157eea8cb",
    "fb5c0d5c2c45147181bb11447dc616c262d0bcd6fafeb56c2faffff349aadd17"
  ],
  [
    "796b0ac72c49e2b354dee276be2c9ce27469a3d658554ddc2f3e98f7609ad1f3",
    "d81923c59fb553e447f2f9dbcc83c1c310a1259298a7970226fa0cb8d6ed9f54"
  ],
  [
    "c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3",
    "ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f"
  ],
  [
    " ('authority_account_create_apply_v1(timestamptz)',",
    " ('_authority_account_create_access_label_requirements_v1(jsonb,integer,integer)','30d0653ff7f2d845240e81fbef3602439f4ba5e42ea6313cba976139792bebc7',false,'v',true,'private'),\n ('_authority_account_create_gen1_insert_origin_v1()','40b1ed222192fae5c1788f7b8f6ecc8fd106413ce0d7ff1b9bf4971b4711755b',false,'v',true,'private'),\n ('authority_account_create_apply_protected_v1(timestamptz,integer,integer)','0631a825d381698eaec71a7b1bc0f32e55b8f6e4f9a57ec9df78192b949d448c',true,'v',true,'role_login'),\n ('authority_account_create_apply_v1(timestamptz)',"
  ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '25282139c661b161d687e77d8092a2c633e555f0d8069c507f73d93d4c6f2b2e',
         'faa562813395b7b36513c6bf0dd678c46bdfaf3b274410317e450095e030984e',
         $edits$[
  [
    "0a7803815d45809ef0f5ef59be8f9505d192485b0a5a110398ac9948ec392645",
    "6a149262dcbcd1048c076f777eb88472ea228410103234ab8ea9ac8fd21dc0da"
  ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'aea83eee2fcca1c6f262d62ffbd73535193654f358aca0681fd8fcb897c542fa',
         'ef4a6201f53828fdd1bf1261a409027e6a7f8ec7560fcbe92185363e5caa0e13',
         $edits$[
  [
    "0a7803815d45809ef0f5ef59be8f9505d192485b0a5a110398ac9948ec392645",
    "6a149262dcbcd1048c076f777eb88472ea228410103234ab8ea9ac8fd21dc0da"
  ],
  [
    "25282139c661b161d687e77d8092a2c633e555f0d8069c507f73d93d4c6f2b2e",
    "faa562813395b7b36513c6bf0dd678c46bdfaf3b274410317e450095e030984e"
  ],
  [
    "c40b875ae88907d33384f48f61e591ba6e3a91f7c28e0d1a11417cff83aad478",
    "15580f1a9e04713070e10007e3dcadc9b87a42b8d476ea6d14438b980ef05f92"
  ],
  [
    "c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3",
    "ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f"
  ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'f32e54e3f5824df09eb09d30da1151fb839397cecf64ceebbd961aee293388ea',
         '901b645a34c77db21794e4519cda57c02837b9f1916d6c5bde350937c7d8ecfa',
         $edits$[
  [
    "25282139c661b161d687e77d8092a2c633e555f0d8069c507f73d93d4c6f2b2e",
    "faa562813395b7b36513c6bf0dd678c46bdfaf3b274410317e450095e030984e"
  ],
  [
    "c40b875ae88907d33384f48f61e591ba6e3a91f7c28e0d1a11417cff83aad478",
    "15580f1a9e04713070e10007e3dcadc9b87a42b8d476ea6d14438b980ef05f92"
  ]
]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '5a393f376652f632bccdb499bd955ab02292803eccde23049e4a92e66d1c6e90',
         'aa3c36ea8a496ffcf372a5b5a632daaac0ad5ea888f4676df2b634424e14ef37',
         $edits$[
  [
    "f32e54e3f5824df09eb09d30da1151fb839397cecf64ceebbd961aee293388ea",
    "901b645a34c77db21794e4519cda57c02837b9f1916d6c5bde350937c7d8ecfa"
  ]
]$edits$::jsonb)
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'Account.Create predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'Account.Create edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'Account.Create intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'Account.Create installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Account.Create installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$account$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $account$
DECLARE
    item record;
    change jsonb;
    fn regprocedure;
    original text;
    body text;
    definition text;
    marker text;
    needle text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Account.Create predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'aa3c36ea8a496ffcf372a5b5a632daaac0ad5ea888f4676df2b634424e14ef37',
         '5a393f376652f632bccdb499bd955ab02292803eccde23049e4a92e66d1c6e90',
         $edits$[
  [
    "901b645a34c77db21794e4519cda57c02837b9f1916d6c5bde350937c7d8ecfa",
    "f32e54e3f5824df09eb09d30da1151fb839397cecf64ceebbd961aee293388ea"
  ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '901b645a34c77db21794e4519cda57c02837b9f1916d6c5bde350937c7d8ecfa',
         'f32e54e3f5824df09eb09d30da1151fb839397cecf64ceebbd961aee293388ea',
         $edits$[
  [
    "15580f1a9e04713070e10007e3dcadc9b87a42b8d476ea6d14438b980ef05f92",
    "c40b875ae88907d33384f48f61e591ba6e3a91f7c28e0d1a11417cff83aad478"
  ],
  [
    "faa562813395b7b36513c6bf0dd678c46bdfaf3b274410317e450095e030984e",
    "25282139c661b161d687e77d8092a2c633e555f0d8069c507f73d93d4c6f2b2e"
  ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'ef4a6201f53828fdd1bf1261a409027e6a7f8ec7560fcbe92185363e5caa0e13',
         'aea83eee2fcca1c6f262d62ffbd73535193654f358aca0681fd8fcb897c542fa',
         $edits$[
  [
    "ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f",
    "c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3"
  ],
  [
    "15580f1a9e04713070e10007e3dcadc9b87a42b8d476ea6d14438b980ef05f92",
    "c40b875ae88907d33384f48f61e591ba6e3a91f7c28e0d1a11417cff83aad478"
  ],
  [
    "faa562813395b7b36513c6bf0dd678c46bdfaf3b274410317e450095e030984e",
    "25282139c661b161d687e77d8092a2c633e555f0d8069c507f73d93d4c6f2b2e"
  ],
  [
    "6a149262dcbcd1048c076f777eb88472ea228410103234ab8ea9ac8fd21dc0da",
    "0a7803815d45809ef0f5ef59be8f9505d192485b0a5a110398ac9948ec392645"
  ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()',
         'faa562813395b7b36513c6bf0dd678c46bdfaf3b274410317e450095e030984e',
         '25282139c661b161d687e77d8092a2c633e555f0d8069c507f73d93d4c6f2b2e',
         $edits$[
  [
    "6a149262dcbcd1048c076f777eb88472ea228410103234ab8ea9ac8fd21dc0da",
    "0a7803815d45809ef0f5ef59be8f9505d192485b0a5a110398ac9948ec392645"
  ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()',
         '6a149262dcbcd1048c076f777eb88472ea228410103234ab8ea9ac8fd21dc0da',
         '0a7803815d45809ef0f5ef59be8f9505d192485b0a5a110398ac9948ec392645',
         $edits$[
  [
    " ('_authority_account_create_access_label_requirements_v1(jsonb,integer,integer)','30d0653ff7f2d845240e81fbef3602439f4ba5e42ea6313cba976139792bebc7',false,'v',true,'private'),\n ('_authority_account_create_gen1_insert_origin_v1()','40b1ed222192fae5c1788f7b8f6ecc8fd106413ce0d7ff1b9bf4971b4711755b',false,'v',true,'private'),\n ('authority_account_create_apply_protected_v1(timestamptz,integer,integer)','0631a825d381698eaec71a7b1bc0f32e55b8f6e4f9a57ec9df78192b949d448c',true,'v',true,'role_login'),\n ('authority_account_create_apply_v1(timestamptz)',",
    " ('authority_account_create_apply_v1(timestamptz)',"
  ],
  [
    "ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f",
    "c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3"
  ],
  [
    "d81923c59fb553e447f2f9dbcc83c1c310a1259298a7970226fa0cb8d6ed9f54",
    "796b0ac72c49e2b354dee276be2c9ce27469a3d658554ddc2f3e98f7609ad1f3"
  ],
  [
    "fb5c0d5c2c45147181bb11447dc616c262d0bcd6fafeb56c2faffff349aadd17",
    "938b2e480dd692e7342719ed9ae920b7fcfcb88e56998027fa06d42157eea8cb"
  ],
  [
    "733dbd2cfd0fa7c082dc055f4f926ee4874279b84365ea6712e65f085b55fe5e",
    "4ac1d13d1377d46a52c75de17ad63d73989d98f777477d1473392c41fc59082e"
  ],
  [
    "dd397a6ad5ecdd046914fe5dada530f19ada6b85a85105c114364c4ed0841d54",
    "eb84f6f755acffa997857609e7c41c8506a22a7c14731515e3ca616a54869959"
  ],
  [
    "f50b80b820e50b1096d4e628fb8b9c473607152e586428c3e5befeeaaea0cd03",
    "30d1d7485cea36302f38b4537ebd10c6d5f6d5f40084bafdcc5a4bf459b9bbcd"
  ],
  [
    "78bc8481d784f6972f94da5d5f2b2e90e06140f21d546164d6d55f8fe3144940",
    "77ec742496480adf5aaf4d3fade4a566fd73cb7da264460b81a240eb13a50b57"
  ],
  [
    "9c4f1558c848dbe22cba32e41fedb252c94aa95790386f3282195359a8880048",
    "4938d63e632d4019284a7c64801517a669e156986931bc1deb29b2d743d6eba4"
  ],
  [
    "370d2a4cd3464a7ab957aaf5117d4b8887c0ae98a055886f54266886b8818fec",
    "d7dedde0209d0f3013cc3ecae8b3c44b32c3fde286beea4a07c02e3cca315bc7"
  ],
  [
    "265d92950e7a3a0feea390863bd1965a8a74a7391c44783f26cbb4fa896ebbe0",
    "5f5e36d11dc664586c82aa25a5fcefcaca0c7b36a299d5922a6d722ae9b3e5c1"
  ],
  [
    "ad308ec25a566a91e376feede2ec9ad979c5ff0ee6688ea0b19860576e2407f9",
    "d028e9343ba2c732a8005633c836cd596e64912c1e43ee9f55cc05fd6a546bfb"
  ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()',
         '15580f1a9e04713070e10007e3dcadc9b87a42b8d476ea6d14438b980ef05f92',
         'c40b875ae88907d33384f48f61e591ba6e3a91f7c28e0d1a11417cff83aad478',
         $edits$[
  [
    "ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f",
    "c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3"
  ]
]$edits$::jsonb),
        ('authority_project_create_gen1_ready_v1(oid,text)',
         'c13c805f5d88c66a69e13f3408cea37f64a4aeb7cb782b47f29123925c2d334a',
         'f5641b7b3bfe5731e77b2639c75c303c86dccff9f36065f05441c12aeb2d8bee',
         $edits$[
  [
    "532c35dcc25182276ab68e83c8433b0cfbdc2198cd97b8aa95aaadfc8dca7001",
    "ba6c1ae20caf67889fdba72f91e8858ffe2ed3c148909a42a9b2477ceb0fc217"
  ]
]$edits$::jsonb),
        ('_authority_project_create_gen1_dependencies_v1(oid)',
         '532c35dcc25182276ab68e83c8433b0cfbdc2198cd97b8aa95aaadfc8dca7001',
         'ba6c1ae20caf67889fdba72f91e8858ffe2ed3c148909a42a9b2477ceb0fc217',
         $edits$[
  [
    "fb5c0d5c2c45147181bb11447dc616c262d0bcd6fafeb56c2faffff349aadd17",
    "938b2e480dd692e7342719ed9ae920b7fcfcb88e56998027fa06d42157eea8cb"
  ]
]$edits$::jsonb),
        ('authority_account_create_ready_v1(oid,text)',
         'fb5c0d5c2c45147181bb11447dc616c262d0bcd6fafeb56c2faffff349aadd17',
         '938b2e480dd692e7342719ed9ae920b7fcfcb88e56998027fa06d42157eea8cb',
         $edits$[
  [
    "           ('_authority_account_create_access_label_requirements_v1(jsonb,integer,integer)','30d0653ff7f2d845240e81fbef3602439f4ba5e42ea6313cba976139792bebc7','plpgsql','v',false,false),\n           ('_authority_account_create_gen1_insert_origin_v1()','40b1ed222192fae5c1788f7b8f6ecc8fd106413ce0d7ff1b9bf4971b4711755b','plpgsql','v',false,false),\n           ('authority_account_create_apply_protected_v1(timestamptz,integer,integer)','0631a825d381698eaec71a7b1bc0f32e55b8f6e4f9a57ec9df78192b949d448c','plpgsql','v',true,true),\n           ('_authority_account_create_intent_v1(jsonb)',",
    "           ('_authority_account_create_intent_v1(jsonb)',"
  ],
  [
    "733dbd2cfd0fa7c082dc055f4f926ee4874279b84365ea6712e65f085b55fe5e",
    "4ac1d13d1377d46a52c75de17ad63d73989d98f777477d1473392c41fc59082e"
  ],
  [
    "dd397a6ad5ecdd046914fe5dada530f19ada6b85a85105c114364c4ed0841d54",
    "eb84f6f755acffa997857609e7c41c8506a22a7c14731515e3ca616a54869959"
  ],
  [
    "f50b80b820e50b1096d4e628fb8b9c473607152e586428c3e5befeeaaea0cd03",
    "30d1d7485cea36302f38b4537ebd10c6d5f6d5f40084bafdcc5a4bf459b9bbcd"
  ],
  [
    "78bc8481d784f6972f94da5d5f2b2e90e06140f21d546164d6d55f8fe3144940",
    "77ec742496480adf5aaf4d3fade4a566fd73cb7da264460b81a240eb13a50b57"
  ]
]$edits$::jsonb),
        ('_authority_same_pair_exec_acl_v1(oid,oid,oid[])',
         'd81923c59fb553e447f2f9dbcc83c1c310a1259298a7970226fa0cb8d6ed9f54',
         '796b0ac72c49e2b354dee276be2c9ce27469a3d658554ddc2f3e98f7609ad1f3',
         $edits$[
  [
    "        'kaname.authority_account_create_apply_v1(timestamptz)',\n        'kaname.authority_account_create_apply_protected_v1(timestamptz,integer,integer)',",
    "        'kaname.authority_account_create_apply_v1(timestamptz)',"
  ]
]$edits$::jsonb),
        ('authority_account_create_install_v1(regrole,regrole)',
         '733dbd2cfd0fa7c082dc055f4f926ee4874279b84365ea6712e65f085b55fe5e',
         '4ac1d13d1377d46a52c75de17ad63d73989d98f777477d1473392c41fc59082e',
         $edits$[
  [
    "        'kaname.authority_account_create_apply_v1(timestamptz)'::regprocedure,\n        'kaname.authority_account_create_apply_protected_v1(timestamptz,integer,integer)'::regprocedure,",
    "        'kaname.authority_account_create_apply_v1(timestamptz)'::regprocedure,"
  ]
]$edits$::jsonb),
        ('access_labels_immutable_v1()',
         'ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f',
         'c2400e726ef4872cdbb897fc9977f65e74ee92fcb830957538313d14f65037d3',
         $edits$[
  [
    " IF TG_OP='INSERT' THEN\n  IF TG_RELID='kaname.accounts'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1\n   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb\n   AND to_regclass('pg_temp.kaname_account_create_attempt') IS NOT NULL\n   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN\n   command:=kaname._authority_account_create_gen1_insert_origin_v1();\n   IF command IS DISTINCT FROM to_jsonb(NEW) THEN\n    RAISE EXCEPTION 'protected account INSERT differs from held image' USING ERRCODE='42501';END IF;\n   RETURN NEW;\n  END IF;\n",
    " IF TG_OP='INSERT' THEN\n"
  ]
]$edits$::jsonb),
        ('authority_account_create_apply_v1(timestamptz)',
         'dd397a6ad5ecdd046914fe5dada530f19ada6b85a85105c114364c4ed0841d54',
         'eb84f6f755acffa997857609e7c41c8506a22a7c14731515e3ca616a54869959',
         $edits$[
  [
    "            IF protected_labels IS NOT NULL AND (account_row IS DISTINCT FROM expected_account\n               OR EXISTS(SELECT FROM ONLY pg_temp.kaname_account_create_attempt WHERE insert_image IS NOT NULL)) THEN\n                RAISE EXCEPTION 'protected account creation returned a different account' USING ERRCODE='42501';\n            END IF;\n            SET CONSTRAINTS kaname.accounts_quota_count,kaname.accounts_rate_admission IMMEDIATE;",
    "            SET CONSTRAINTS kaname.accounts_quota_count,kaname.accounts_rate_admission IMMEDIATE;"
  ],
  [
    "            IF protected_labels IS NOT NULL THEN\n                expected_account:=m#>'{registration_physical,images,0,new}';\n                IF expected_account->'access_labels' IS DISTINCT FROM protected_labels THEN\n                    RAISE EXCEPTION 'protected account differs from the compiled image' USING ERRCODE='42501';\n                END IF;\n                UPDATE ONLY pg_temp.kaname_account_create_attempt SET insert_image=expected_account\n                   WHERE singleton AND phase='applying' AND insert_image IS NULL AND apply_map=protected_labels;\n                IF NOT FOUND THEN\n                    RAISE EXCEPTION 'protected account INSERT approval was already opened' USING ERRCODE='42501';\n                END IF;\n            END IF;\n            INSERT INTO kaname.accounts AS a(id,name,description,labels,owner_user_id,created_at,access_labels)\n            VALUES(request->>'ID',request->>'Name',request->>'Description',coalesce(nullif(request->'Labels','null'::jsonb),'{}'::jsonb),\n                request->>'OwnerUserID',stamp,coalesce(protected_labels,'{}'::jsonb))",
    "            INSERT INTO kaname.accounts AS a(id,name,description,labels,owner_user_id,created_at)\n            VALUES(request->>'ID',request->>'Name',request->>'Description',coalesce(nullif(request->'Labels','null'::jsonb),'{}'::jsonb),request->>'OwnerUserID',stamp)"
  ],
  [
    "OR jsonb_array_length(m#>'{registration_program,commands}') IS DISTINCT FROM cardinality(expected) THEN",
    "OR jsonb_array_length(m#>'{registration_program,commands}') IS DISTINCT FROM 11 THEN"
  ],
  [
    "    intent:=held->'intent';\n    protected_labels:=intent#>'{input,Account,AccessLabels}';\n    IF protected_labels IS NOT NULL THEN\n        IF held->'apply_map' IS DISTINCT FROM protected_labels THEN\n            RAISE EXCEPTION 'protected account creation requires approved Apply' USING ERRCODE='42501';\n        END IF;\n        expected:=array_append(expected,'reconcile');\n    END IF;\n    m:=kaname._authority_resource_manifest_v2();",
    "    intent:=held->'intent';\n    m:=kaname._authority_resource_manifest_v2();"
  ],
  [
    "    stamp timestamptz; command jsonb; request jsonb; step jsonb; account_row jsonb; protected_labels jsonb; expected_account jsonb;",
    "    stamp timestamptz; command jsonb; request jsonb; step jsonb; account_row jsonb;"
  ]
]$edits$::jsonb),
        ('authority_account_create_prewait_v1(jsonb,integer,integer)',
         'f50b80b820e50b1096d4e628fb8b9c473607152e586428c3e5befeeaaea0cd03',
         '30d1d7485cea36302f38b4537ebd10c6d5f6d5f40084bafdcc5a4bf459b9bbcd',
         $edits$[
  [
    "    used_rows:=reserved.logical_rows; used_reads:=reserved.logical_reads;\n    protected_labels:=held#>'{intent,input,Account,AccessLabels}';\n    IF protected_labels IS NOT NULL THEN\n        actor:=held#>>'{intent,input,Account,OwnerUserID}';\n        IF used_rows>=p_rows OR used_reads>=p_reads THEN\n            RAISE EXCEPTION 'account creation actor budget exhausted' USING ERRCODE='54000';\n        END IF;\n        used_rows:=used_rows+1; used_reads:=used_reads+1;\n        -- Defer the Apply refusal until the final command has passed the\n        -- existing User admission, supplied-ID check and held Grant.\n        PERFORM u.id FROM ONLY kaname.users u\n          WHERE u.id=actor AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL\n          FOR SHARE OF u NOWAIT;\n        IF FOUND THEN\n            definition_capture:=kaname._authority_account_create_access_label_requirements_v1(\n                protected_labels,p_rows-used_rows,p_reads-used_reads);\n            used_rows:=used_rows+(definition_capture->>'rows')::integer;\n            used_reads:=used_reads+(definition_capture->>'reads')::integer;\n            IF jsonb_typeof(definition_capture->'requirements')='array' THEN\n                receipt:=kaname._authority_resource_access_label_sources_hold_v1('user',actor,\n                    definition_capture->'requirements',p_rows-used_rows,p_reads-used_reads);\n                used_rows:=used_rows+(receipt->>'rows')::integer;\n                used_reads:=used_reads+(receipt->>'reads')::integer;\n            END IF;\n        END IF;\n    END IF;\n    UPDATE ONLY pg_temp.kaname_account_create_attempt SET phase='prepared',\n        label_requirements=definition_capture->'requirements',apply_receipt=receipt WHERE singleton;\n    RETURN QUERY SELECT used_rows,used_reads;",
    "    UPDATE ONLY pg_temp.kaname_account_create_attempt SET phase='prepared' WHERE singleton;\n    RETURN QUERY SELECT reserved.logical_rows,reserved.logical_reads;"
  ],
  [
    "DECLARE proof jsonb:=kaname.authority_protocol_attestation(); held jsonb; reserved record;\n    actor text; protected_labels jsonb; definition_capture jsonb; receipt jsonb;\n    used_rows integer; used_reads integer;",
    "DECLARE proof jsonb:=kaname.authority_protocol_attestation(); held jsonb; reserved record;"
  ]
]$edits$::jsonb),
        ('authority_account_create_enter_v1(jsonb,jsonb,text,text,text,oid,text)',
         '78bc8481d784f6972f94da5d5f2b2e90e06140f21d546164d6d55f8fe3144940',
         '77ec742496480adf5aaf4d3fade4a566fd73cb7da264460b81a240eb13a50b57',
         $edits$[
  [
    "    INSERT INTO pg_temp.kaname_account_create_attempt(\n        singleton,backend,transaction_id,nonce,executor_oid,executor_name,runtime_oid,intent,phase,decision_at\n    ) VALUES(true,pg_backend_pid(),pg_current_xact_id(),",
    "    INSERT INTO pg_temp.kaname_account_create_attempt VALUES(true,pg_backend_pid(),pg_current_xact_id(),"
  ],
  [
    "intent jsonb NOT NULL, phase text NOT NULL, decision_at timestamptz,\n        label_requirements jsonb, apply_receipt jsonb, apply_map jsonb, insert_image jsonb",
    "intent jsonb NOT NULL, phase text NOT NULL, decision_at timestamptz"
  ]
]$edits$::jsonb),
        ('_authority_resource_crud_prepare_v3(jsonb,integer,integer)',
         '9c4f1558c848dbe22cba32e41fedb252c94aa95790386f3282195359a8880048',
         '4938d63e632d4019284a7c64801517a669e156986931bc1deb29b2d743d6eba4',
         $edits$[
  [
    " IF descriptor->>'command'='account.create' AND intent#>'{input,Account,AccessLabels}' IS NOT NULL\n  AND kaname._authority_account_create_command_v1(proof,intent,ARRAY['prewait']) IS NULL THEN\n  RAISE EXCEPTION 'protected account create requires the enrolled command' USING ERRCODE='42501';END IF;\n SELECT * INTO STRICT bundle_result FROM kaname._authority_resource_bundle_catalog_v2(p_rows,p_reads);",
    " SELECT * INTO STRICT bundle_result FROM kaname._authority_resource_bundle_catalog_v2(p_rows,p_reads);"
  ]
]$edits$::jsonb),
        ('_authority_crud_command_plan_v3(jsonb,jsonb)',
         '370d2a4cd3464a7ab957aaf5117d4b8887c0ae98a055886f54266886b8818fec',
         'd7dedde0209d0f3013cc3ecae8b3c44b32c3fde286beea4a07c02e3cca315bc7',
         $edits$[
  [
    "    'RoleID','rol72122ce96bfec66e2','BindingID',binding_id,'TenantAccountID',target_id,'ExtraPayload',NULL));\n  IF input#>'{Account,AccessLabels}' IS NOT NULL THEN\n   commands:=commands||kaname._authority_crud_command_v3('reconcile',\n    jsonb_build_object('EventType','mirror.upsert','ObjectType','iam.account','ObjectID',target_id));\n  END IF;\n ELSIF command IN ('project.create','service_account.create') THEN",
    "    'RoleID','rol72122ce96bfec66e2','BindingID',binding_id,'TenantAccountID',target_id,'ExtraPayload',NULL));\n ELSIF command IN ('project.create','service_account.create') THEN"
  ],
  [
    " IF command='account.create' THEN\n  payload:=payload||jsonb_build_object('id_source',input->>'IDSource');\n  IF input#>'{Account,AccessLabels}' IS NOT NULL THEN\n   payload:=payload||jsonb_build_object('access_labels',input#>'{Account,AccessLabels}');\n  END IF;\n END IF;",
    " IF command='account.create' THEN payload:=payload||jsonb_build_object('id_source',input->>'IDSource');END IF;"
  ]
]$edits$::jsonb),
        ('_authority_crud_domain_images_v3(jsonb,jsonb,jsonb,timestamptz)',
         '265d92950e7a3a0feea390863bd1965a8a74a7391c44783f26cbb4fa896ebbe0',
         '5f5e36d11dc664586c82aa25a5fcefcaca0c7b36a299d5922a6d722ae9b3e5c1',
         $edits$[
  [
    "'access_labels',CASE WHEN kind='account.insert'\n      OR (descriptor->>'command'='project.create' AND kind='project.insert')",
    "'access_labels',CASE WHEN descriptor->>'command'='project.create' AND kind='project.insert'"
  ]
]$edits$::jsonb),
        ('_authority_crud_intent_v3(jsonb)',
         'ad308ec25a566a91e376feede2ec9ad979c5ff0ee6688ea0b19860576e2407f9',
         'd028e9343ba2c732a8005633c836cd596e64912c1e43ee9f55cc05fd6a546bfb',
         $edits$[
  [
    "WHEN 'account.create' THEN ARRAY['ID','Name','Description','Labels','OwnerUserID','CreatedAt','AccessLabels']",
    "WHEN 'account.create' THEN ARRAY['ID','Name','Description','Labels','OwnerUserID','CreatedAt']"
  ],
  [
    "  object_input:=input->'Account';target_table:='accounts';target_type:='account';\n  IF object_input ? 'AccessLabels' AND (kaname.access_labels_valid_v1(object_input->'AccessLabels') IS DISTINCT FROM true\n   OR object_input->'AccessLabels'='{}'::jsonb) THEN\n   RAISE EXCEPTION 'invalid CRUD initial account access labels' USING ERRCODE='42501';END IF;",
    "  object_input:=input->'Account';target_table:='accounts';target_type:='account';"
  ]
]$edits$::jsonb)
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'Account.Create predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'Account.Create edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'Account.Create intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'Account.Create installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Account.Create installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$account$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_account_create_apply_protected_v1(timestamptz,integer,integer);
DROP FUNCTION kaname._authority_account_create_gen1_insert_origin_v1();
DROP FUNCTION kaname._authority_account_create_access_label_requirements_v1(jsonb,integer,integer);
