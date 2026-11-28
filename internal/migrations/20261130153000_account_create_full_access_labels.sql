-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Protected FULL Account.Create uses the same compiled account program as
-- Gen1. The FULL compiler holds Apply evidence before its final decision.

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_account_create_full_insert_origin_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $origin$
DECLARE manifest jsonb; proof jsonb; expected jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    manifest:=kaname._authority_resource_manifest_v2();
    proof:=kaname.authority_protocol_attestation();
    expected:=manifest#>'{registration_body,account_create_insert_image}';
    IF pg_trigger_depth()<>1 OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_source_pending'
       OR manifest->>'state' IS DISTINCT FROM 'body'
       OR manifest#>>'{intent,command}' IS DISTINCT FROM 'account.create'
       OR manifest->'object_command' IS DISTINCT FROM '1'::jsonb
       OR manifest->'registration_program_claimed' IS DISTINCT FROM 'true'::jsonb
       OR manifest#>>'{registration_program,commands,0,kind}' IS DISTINCT FROM 'account.insert'
       OR jsonb_typeof(expected) IS DISTINCT FROM 'object'
       OR expected IS DISTINCT FROM manifest#>'{registration_physical,images,0,new}' THEN
        RAISE EXCEPTION 'protected FULL account INSERT needs its held image' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_authority_resource_manifest
       SET registration_body=registration_body-'account_create_insert_image'
       WHERE state='body' AND object_command=1 AND registration_body->'account_create_insert_image'=expected;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'protected FULL account INSERT approval was consumed' USING ERRCODE='42501';
    END IF;
    RETURN expected;
END;
$origin$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_account_create_full_protected_insert_v1(p_request jsonb,p_rows integer,p_reads integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $insert$
DECLARE manifest jsonb; proof jsonb; apply_state jsonb; actor text; applied jsonb;
    entry jsonb; expected jsonb; actual jsonb; decision timestamptz;
    command_rows constant integer:=8; command_reads constant integer:=16;
BEGIN
    manifest:=kaname._authority_resource_manifest_v2();
    proof:=kaname.authority_protocol_attestation();
    actor:=p_request->>'OwnerUserID';
    IF pg_trigger_depth()<>0 OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_source_pending'
       OR manifest->>'state' IS DISTINCT FROM 'body'
       OR manifest#>>'{intent,command}' IS DISTINCT FROM 'account.create'
       OR manifest#>>'{intent,actor}' IS DISTINCT FROM 'user:'||actor
       OR manifest#>'{intent,input,Account}' IS DISTINCT FROM p_request
       OR manifest->'registration_program_claimed' IS DISTINCT FROM 'true'::jsonb
       OR manifest->'object_command' IS DISTINCT FROM '0'::jsonb
       OR jsonb_array_length(manifest#>'{registration_program,commands}') IS DISTINCT FROM 12
       OR manifest#>>'{registration_program,commands,0,kind}' IS DISTINCT FROM 'account.insert'
       OR manifest#>'{registration_program,commands,0,request}' IS DISTINCT FROM p_request
       OR manifest#>>'{registration_program,commands,11,kind}' IS DISTINCT FROM 'reconcile'
       OR manifest#>'{registration_program,commands,11,request}' IS DISTINCT FROM
           jsonb_build_object('EventType','mirror.upsert','ObjectType','iam.account','ObjectID',p_request->>'ID')
       OR kaname.access_labels_valid_v1(p_request->'AccessLabels') IS DISTINCT FROM true
       OR p_request->'AccessLabels'='{}'::jsonb THEN
        RAISE EXCEPTION 'protected FULL account INSERT requires its signed command' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN command_rows+1 AND 100000
       OR p_reads IS NULL OR p_reads NOT BETWEEN command_reads+1 AND 4096 THEN
        RAISE EXCEPTION 'protected FULL account INSERT budget exhausted' USING ERRCODE='54000';
    END IF;
    decision:=(manifest->>'decision_at')::timestamptz;
    entry:=manifest#>'{registration_physical,images,0}';
    expected:=entry->'new';
    IF decision IS NULL OR NOT isfinite(decision)
       OR entry->'command' IS DISTINCT FROM '1'::jsonb OR entry->>'table' IS DISTINCT FROM 'accounts'
       OR entry->>'operation' IS DISTINCT FROM 'INSERT' OR entry->'old' IS DISTINCT FROM 'null'::jsonb
       OR entry->'required' IS DISTINCT FROM 'true'::jsonb
       OR expected->>'id' IS DISTINCT FROM p_request->>'ID'
       OR expected->>'owner_user_id' IS DISTINCT FROM actor
       OR expected->'access_labels' IS DISTINCT FROM p_request->'AccessLabels' THEN
        RAISE EXCEPTION 'protected FULL account INSERT image differs' USING ERRCODE='42501';
    END IF;
    apply_state:=manifest#>'{registration_certificate,account_create_apply}';
    IF NOT EXISTS(SELECT FROM ONLY kaname.users u
         WHERE u.id=actor AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL)
       OR apply_state#>'{receipt,actor}' IS DISTINCT FROM jsonb_build_object('type','user','id',actor)
       OR jsonb_typeof(apply_state->'requirements') IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION 'account access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='account_create_apply';
    END IF;
    BEGIN
        applied:=kaname._authority_resource_access_label_sources_require_v1(
            apply_state->'receipt',apply_state->'requirements',decision,p_rows-command_rows,p_reads-command_reads);
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE EXCEPTION 'account access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='account_create_apply';
    END;
    PERFORM kaname.authority_resource_crud_step_v3('account.insert',p_request);
    UPDATE ONLY pg_temp.kaname_authority_resource_manifest
       SET registration_body=registration_body||jsonb_build_object('account_create_insert_image',expected)
       WHERE state='body' AND object_command=1 AND NOT (registration_body ? 'account_create_insert_image');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'protected FULL account INSERT approval was already opened' USING ERRCODE='42501';
    END IF;
    INSERT INTO kaname.accounts AS a (id,name,description,labels,owner_user_id,created_at,access_labels)
    VALUES (expected->>'id',expected->>'name',expected->>'description',expected->'labels',actor,
        (expected->>'created_at')::timestamptz,expected->'access_labels')
    ON CONFLICT DO NOTHING RETURNING to_jsonb(a) INTO actual;
    IF NOT FOUND THEN
        IF EXISTS(SELECT FROM ONLY kaname.accounts a WHERE a.id=p_request->>'ID') THEN
            RAISE EXCEPTION 'account identifier already assigned' USING ERRCODE='23505',CONSTRAINT='accounts_pkey';
        END IF;
        RAISE EXCEPTION 'account name already assigned' USING ERRCODE='23505',CONSTRAINT='accounts_name_unique';
    END IF;
    IF actual IS DISTINCT FROM expected
       OR EXISTS(SELECT FROM ONLY pg_temp.kaname_authority_resource_manifest WHERE registration_body ? 'account_create_insert_image') THEN
        RAISE EXCEPTION 'protected FULL account INSERT differs from consumed image' USING ERRCODE='42501';
    END IF;
    RETURN jsonb_build_object('account',actual,'decision_at',decision,
        'rows',command_rows+(applied->>'rows')::integer,'reads',command_reads+(applied->>'reads')::integer);
END;
$insert$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_account_create_full_insert_origin_v1()'::regprocedure,
        'kaname.authority_account_create_full_protected_insert_v1(jsonb,integer,integer)'::regprocedure
    ] LOOP
        FOR grantee IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
    FOR grantee IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(p.proacl) a
        JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid='kaname.authority_protocol_enter_full_v3(text,text[],jsonb,text,text,text,text,text,jsonb)'::regprocedure
          AND a.grantee<>p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable
    LOOP
        EXECUTE format('GRANT EXECUTE ON FUNCTION kaname.authority_account_create_full_protected_insert_v1(jsonb,integer,integer) TO %I',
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
        RAISE EXCEPTION 'protected FULL account predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_resource_crud_prepare_v3(jsonb,integer,integer)',
         '9c4f1558c848dbe22cba32e41fedb252c94aa95790386f3282195359a8880048',
         '3dc03574dabc773ad52657fdcc3c042fec6eb97a29ba855b3c79bebfe4d64b12',
         $edits$[
  [
    " IF descriptor->>'command'='account.create' AND intent#>'{input,Account,AccessLabels}' IS NOT NULL\n  AND kaname._authority_account_create_command_v1(proof,intent,ARRAY['prewait']) IS NULL THEN\n  RAISE EXCEPTION 'protected account create requires the enrolled command' USING ERRCODE='42501';END IF;",
    " IF descriptor->>'command'='account.create' AND intent#>'{input,Account,AccessLabels}' IS NOT NULL THEN\n  IF proof->>'writer_contract'='2' THEN\n   PERFORM kaname._authority_account_create_intent_v1(intent);\n  ELSIF kaname._authority_account_create_command_v1(proof,intent,ARRAY['prewait']) IS NULL THEN\n   RAISE EXCEPTION 'protected account create requires its signed command' USING ERRCODE='42501';\n  END IF;\n END IF;"
  ],
  [
    " compiled:=jsonb_build_object('intent',intent,'certificate',certificate,'sources',sources,",
    " IF proof->>'writer_contract'='2' AND descriptor->>'command'='account.create'\n  AND intent#>'{input,Account,AccessLabels}' IS NOT NULL THEN\n  -- Hold the exact human actor and Apply sources. Refusals remain private\n  -- until the existing actor, ID origin and Grant checks have succeeded.\n  IF used_rows>=p_rows OR used_reads>=p_reads THEN\n   RAISE EXCEPTION 'account creation Apply actor budget exhausted' USING ERRCODE='54000';END IF;\n  actor_id:=intent#>>'{input,Account,OwnerUserID}';\n  used_rows:=used_rows+1;used_reads:=used_reads+1;\n  PERFORM u.id FROM ONLY kaname.users u\n   WHERE u.id=actor_id AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL\n   FOR SHARE OF u NOWAIT;\n  IF FOUND THEN\n   label_requirements:=kaname._authority_account_create_access_label_requirements_v1(\n    intent#>'{input,Account,AccessLabels}',p_rows-used_rows,p_reads-used_reads);\n   used_rows:=used_rows+(label_requirements->>'rows')::integer;\n   used_reads:=used_reads+(label_requirements->>'reads')::integer;\n   IF jsonb_typeof(label_requirements->'requirements')='array' THEN\n    apply_receipt:=kaname._authority_resource_access_label_sources_hold_v1('user',actor_id,\n     label_requirements->'requirements',p_rows-used_rows,p_reads-used_reads);\n    used_rows:=used_rows+(apply_receipt->>'rows')::integer;\n    used_reads:=used_reads+(apply_receipt->>'reads')::integer;\n   END IF;\n  END IF;\n  certificate:=certificate||jsonb_build_object('account_create_apply',\n   jsonb_build_object('requirements',label_requirements->'requirements','receipt',apply_receipt));\n END IF;\n compiled:=jsonb_build_object('intent',intent,'certificate',certificate,'sources',sources,"
  ]
]$edits$::jsonb),
        ('access_labels_immutable_v1()',
         'ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f',
         '59ed716e9e2130b0494b5712978833c5696101b832e33b0d7ab5e020ac93cea4',
         $edits$[
  [
    " IF TG_OP='INSERT' THEN\n",
    " IF TG_OP='INSERT' THEN\n  IF TG_RELID='kaname.accounts'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1\n   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb\n   AND to_regclass('pg_temp.kaname_authority_resource_manifest') IS NOT NULL\n   AND to_regclass('pg_temp.kaname_account_create_attempt') IS NULL\n   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN\n   command:=kaname._authority_account_create_full_insert_origin_v1();\n   IF command IS DISTINCT FROM to_jsonb(NEW) THEN\n    RAISE EXCEPTION 'protected FULL account INSERT differs from held image' USING ERRCODE='42501';END IF;\n   RETURN NEW;\n  END IF;\n"
  ]
]$edits$::jsonb),
        ('authority_protocol_grant_runtime(regrole)',
         '041b4c3ed1ece6efce992c101e52e61bd4c1f0338b68f8187c4f2ac64e0af0bf',
         '13b59035032b92d943940d9cd2951f57f30dd28b0020da03ed99f46dd646d538',
         $edits$[
  [
    "  'authority_project_create_protected_insert_v1(jsonb,integer,integer)',",
    "  'authority_project_create_protected_insert_v1(jsonb,integer,integer)',\n  'authority_account_create_full_protected_insert_v1(jsonb,integer,integer)',"
  ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()',
         '6a149262dcbcd1048c076f777eb88472ea228410103234ab8ea9ac8fd21dc0da',
         '44b8dc4b5b2c78782d96c68bfc34cc51e1a2130cdccae8e6c4463476227654fc',
         $edits$[
  [
    "9c4f1558c848dbe22cba32e41fedb252c94aa95790386f3282195359a8880048",
    "3dc03574dabc773ad52657fdcc3c042fec6eb97a29ba855b3c79bebfe4d64b12"
  ],
  [
    "ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f",
    "59ed716e9e2130b0494b5712978833c5696101b832e33b0d7ab5e020ac93cea4"
  ],
  [
    "041b4c3ed1ece6efce992c101e52e61bd4c1f0338b68f8187c4f2ac64e0af0bf",
    "13b59035032b92d943940d9cd2951f57f30dd28b0020da03ed99f46dd646d538"
  ],
  [
    " ('authority_project_create_protected_insert_v1(jsonb,integer,integer)',",
    " ('_authority_account_create_full_insert_origin_v1()','0947440d173bf9a32ca6858a129b5c590a6149683b5d03aed69cb14a7330c637',false,'v',true,'private'),\n ('authority_account_create_full_protected_insert_v1(jsonb,integer,integer)','eed45e4e08f25e038eaf410e4826862085e832aa8b42ab5f01bb5bc741163015',true,'v',true,'export'),\n ('authority_project_create_protected_insert_v1(jsonb,integer,integer)',"
  ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()',
         'faa562813395b7b36513c6bf0dd678c46bdfaf3b274410317e450095e030984e',
         '8b949e8fa01fd8ec8b30571f6fa863da63044a3a3d29ad3351b9dd7219502780',
         $edits$[
  [
    "6a149262dcbcd1048c076f777eb88472ea228410103234ab8ea9ac8fd21dc0da",
    "44b8dc4b5b2c78782d96c68bfc34cc51e1a2130cdccae8e6c4463476227654fc"
  ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()',
         '15580f1a9e04713070e10007e3dcadc9b87a42b8d476ea6d14438b980ef05f92',
         '5890f9d992df7808a5f804c0604ecc06ffdf23bb1ac70f1dfb145d1bf365a490',
         $edits$[
  [
    "ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f",
    "59ed716e9e2130b0494b5712978833c5696101b832e33b0d7ab5e020ac93cea4"
  ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'ef4a6201f53828fdd1bf1261a409027e6a7f8ec7560fcbe92185363e5caa0e13',
         'ad0e2f27ed9ce50617e0a251c7140bb7a55dadd989c496f8b205379a11f899a9',
         $edits$[
  [
    "ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f",
    "59ed716e9e2130b0494b5712978833c5696101b832e33b0d7ab5e020ac93cea4"
  ],
  [
    "6a149262dcbcd1048c076f777eb88472ea228410103234ab8ea9ac8fd21dc0da",
    "44b8dc4b5b2c78782d96c68bfc34cc51e1a2130cdccae8e6c4463476227654fc"
  ],
  [
    "faa562813395b7b36513c6bf0dd678c46bdfaf3b274410317e450095e030984e",
    "8b949e8fa01fd8ec8b30571f6fa863da63044a3a3d29ad3351b9dd7219502780"
  ],
  [
    "15580f1a9e04713070e10007e3dcadc9b87a42b8d476ea6d14438b980ef05f92",
    "5890f9d992df7808a5f804c0604ecc06ffdf23bb1ac70f1dfb145d1bf365a490"
  ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '901b645a34c77db21794e4519cda57c02837b9f1916d6c5bde350937c7d8ecfa',
         '44db4be20e51170d55dd827dad5643f488af0e8d0ab65c2cc266471504fd3cef',
         $edits$[
  [
    "faa562813395b7b36513c6bf0dd678c46bdfaf3b274410317e450095e030984e",
    "8b949e8fa01fd8ec8b30571f6fa863da63044a3a3d29ad3351b9dd7219502780"
  ],
  [
    "15580f1a9e04713070e10007e3dcadc9b87a42b8d476ea6d14438b980ef05f92",
    "5890f9d992df7808a5f804c0604ecc06ffdf23bb1ac70f1dfb145d1bf365a490"
  ]
]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'aa3c36ea8a496ffcf372a5b5a632daaac0ad5ea888f4676df2b634424e14ef37',
         'a14996567640e36ed8622824151624610d7c0cf805582eb7ed4abb1a1716b768',
         $edits$[
  [
    "901b645a34c77db21794e4519cda57c02837b9f1916d6c5bde350937c7d8ecfa",
    "44db4be20e51170d55dd827dad5643f488af0e8d0ab65c2cc266471504fd3cef"
  ]
]$edits$::jsonb)
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'protected FULL account predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'protected FULL account edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'protected FULL account intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'protected FULL account installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'protected FULL account installed storage differs' USING ERRCODE='55000';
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
        RAISE EXCEPTION 'protected FULL account predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'a14996567640e36ed8622824151624610d7c0cf805582eb7ed4abb1a1716b768',
         'aa3c36ea8a496ffcf372a5b5a632daaac0ad5ea888f4676df2b634424e14ef37',
         $edits$[
  [
    "44db4be20e51170d55dd827dad5643f488af0e8d0ab65c2cc266471504fd3cef",
    "901b645a34c77db21794e4519cda57c02837b9f1916d6c5bde350937c7d8ecfa"
  ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '44db4be20e51170d55dd827dad5643f488af0e8d0ab65c2cc266471504fd3cef',
         '901b645a34c77db21794e4519cda57c02837b9f1916d6c5bde350937c7d8ecfa',
         $edits$[
  [
    "5890f9d992df7808a5f804c0604ecc06ffdf23bb1ac70f1dfb145d1bf365a490",
    "15580f1a9e04713070e10007e3dcadc9b87a42b8d476ea6d14438b980ef05f92"
  ],
  [
    "8b949e8fa01fd8ec8b30571f6fa863da63044a3a3d29ad3351b9dd7219502780",
    "faa562813395b7b36513c6bf0dd678c46bdfaf3b274410317e450095e030984e"
  ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'ad0e2f27ed9ce50617e0a251c7140bb7a55dadd989c496f8b205379a11f899a9',
         'ef4a6201f53828fdd1bf1261a409027e6a7f8ec7560fcbe92185363e5caa0e13',
         $edits$[
  [
    "5890f9d992df7808a5f804c0604ecc06ffdf23bb1ac70f1dfb145d1bf365a490",
    "15580f1a9e04713070e10007e3dcadc9b87a42b8d476ea6d14438b980ef05f92"
  ],
  [
    "8b949e8fa01fd8ec8b30571f6fa863da63044a3a3d29ad3351b9dd7219502780",
    "faa562813395b7b36513c6bf0dd678c46bdfaf3b274410317e450095e030984e"
  ],
  [
    "44b8dc4b5b2c78782d96c68bfc34cc51e1a2130cdccae8e6c4463476227654fc",
    "6a149262dcbcd1048c076f777eb88472ea228410103234ab8ea9ac8fd21dc0da"
  ],
  [
    "59ed716e9e2130b0494b5712978833c5696101b832e33b0d7ab5e020ac93cea4",
    "ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f"
  ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()',
         '5890f9d992df7808a5f804c0604ecc06ffdf23bb1ac70f1dfb145d1bf365a490',
         '15580f1a9e04713070e10007e3dcadc9b87a42b8d476ea6d14438b980ef05f92',
         $edits$[
  [
    "59ed716e9e2130b0494b5712978833c5696101b832e33b0d7ab5e020ac93cea4",
    "ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f"
  ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '8b949e8fa01fd8ec8b30571f6fa863da63044a3a3d29ad3351b9dd7219502780',
         'faa562813395b7b36513c6bf0dd678c46bdfaf3b274410317e450095e030984e',
         $edits$[
  [
    "44b8dc4b5b2c78782d96c68bfc34cc51e1a2130cdccae8e6c4463476227654fc",
    "6a149262dcbcd1048c076f777eb88472ea228410103234ab8ea9ac8fd21dc0da"
  ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()',
         '44b8dc4b5b2c78782d96c68bfc34cc51e1a2130cdccae8e6c4463476227654fc',
         '6a149262dcbcd1048c076f777eb88472ea228410103234ab8ea9ac8fd21dc0da',
         $edits$[
  [
    " ('_authority_account_create_full_insert_origin_v1()','0947440d173bf9a32ca6858a129b5c590a6149683b5d03aed69cb14a7330c637',false,'v',true,'private'),\n ('authority_account_create_full_protected_insert_v1(jsonb,integer,integer)','eed45e4e08f25e038eaf410e4826862085e832aa8b42ab5f01bb5bc741163015',true,'v',true,'export'),\n ('authority_project_create_protected_insert_v1(jsonb,integer,integer)',",
    " ('authority_project_create_protected_insert_v1(jsonb,integer,integer)',"
  ],
  [
    "13b59035032b92d943940d9cd2951f57f30dd28b0020da03ed99f46dd646d538",
    "041b4c3ed1ece6efce992c101e52e61bd4c1f0338b68f8187c4f2ac64e0af0bf"
  ],
  [
    "59ed716e9e2130b0494b5712978833c5696101b832e33b0d7ab5e020ac93cea4",
    "ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f"
  ],
  [
    "3dc03574dabc773ad52657fdcc3c042fec6eb97a29ba855b3c79bebfe4d64b12",
    "9c4f1558c848dbe22cba32e41fedb252c94aa95790386f3282195359a8880048"
  ]
]$edits$::jsonb),
        ('authority_protocol_grant_runtime(regrole)',
         '13b59035032b92d943940d9cd2951f57f30dd28b0020da03ed99f46dd646d538',
         '041b4c3ed1ece6efce992c101e52e61bd4c1f0338b68f8187c4f2ac64e0af0bf',
         $edits$[
  [
    "  'authority_project_create_protected_insert_v1(jsonb,integer,integer)',\n  'authority_account_create_full_protected_insert_v1(jsonb,integer,integer)',",
    "  'authority_project_create_protected_insert_v1(jsonb,integer,integer)',"
  ]
]$edits$::jsonb),
        ('access_labels_immutable_v1()',
         '59ed716e9e2130b0494b5712978833c5696101b832e33b0d7ab5e020ac93cea4',
         'ac1cfb554274cb2814bd01a1cd1d089637a050fd71d566278210c5c25863823f',
         $edits$[
  [
    " IF TG_OP='INSERT' THEN\n  IF TG_RELID='kaname.accounts'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1\n   AND NEW.access_labels IS DISTINCT FROM '{}'::jsonb\n   AND to_regclass('pg_temp.kaname_authority_resource_manifest') IS NOT NULL\n   AND to_regclass('pg_temp.kaname_account_create_attempt') IS NULL\n   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN\n   command:=kaname._authority_account_create_full_insert_origin_v1();\n   IF command IS DISTINCT FROM to_jsonb(NEW) THEN\n    RAISE EXCEPTION 'protected FULL account INSERT differs from held image' USING ERRCODE='42501';END IF;\n   RETURN NEW;\n  END IF;\n",
    " IF TG_OP='INSERT' THEN\n"
  ]
]$edits$::jsonb),
        ('_authority_resource_crud_prepare_v3(jsonb,integer,integer)',
         '3dc03574dabc773ad52657fdcc3c042fec6eb97a29ba855b3c79bebfe4d64b12',
         '9c4f1558c848dbe22cba32e41fedb252c94aa95790386f3282195359a8880048',
         $edits$[
  [
    " IF proof->>'writer_contract'='2' AND descriptor->>'command'='account.create'\n  AND intent#>'{input,Account,AccessLabels}' IS NOT NULL THEN\n  -- Hold the exact human actor and Apply sources. Refusals remain private\n  -- until the existing actor, ID origin and Grant checks have succeeded.\n  IF used_rows>=p_rows OR used_reads>=p_reads THEN\n   RAISE EXCEPTION 'account creation Apply actor budget exhausted' USING ERRCODE='54000';END IF;\n  actor_id:=intent#>>'{input,Account,OwnerUserID}';\n  used_rows:=used_rows+1;used_reads:=used_reads+1;\n  PERFORM u.id FROM ONLY kaname.users u\n   WHERE u.id=actor_id AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL\n   FOR SHARE OF u NOWAIT;\n  IF FOUND THEN\n   label_requirements:=kaname._authority_account_create_access_label_requirements_v1(\n    intent#>'{input,Account,AccessLabels}',p_rows-used_rows,p_reads-used_reads);\n   used_rows:=used_rows+(label_requirements->>'rows')::integer;\n   used_reads:=used_reads+(label_requirements->>'reads')::integer;\n   IF jsonb_typeof(label_requirements->'requirements')='array' THEN\n    apply_receipt:=kaname._authority_resource_access_label_sources_hold_v1('user',actor_id,\n     label_requirements->'requirements',p_rows-used_rows,p_reads-used_reads);\n    used_rows:=used_rows+(apply_receipt->>'rows')::integer;\n    used_reads:=used_reads+(apply_receipt->>'reads')::integer;\n   END IF;\n  END IF;\n  certificate:=certificate||jsonb_build_object('account_create_apply',\n   jsonb_build_object('requirements',label_requirements->'requirements','receipt',apply_receipt));\n END IF;\n compiled:=jsonb_build_object('intent',intent,'certificate',certificate,'sources',sources,",
    " compiled:=jsonb_build_object('intent',intent,'certificate',certificate,'sources',sources,"
  ],
  [
    " IF descriptor->>'command'='account.create' AND intent#>'{input,Account,AccessLabels}' IS NOT NULL THEN\n  IF proof->>'writer_contract'='2' THEN\n   PERFORM kaname._authority_account_create_intent_v1(intent);\n  ELSIF kaname._authority_account_create_command_v1(proof,intent,ARRAY['prewait']) IS NULL THEN\n   RAISE EXCEPTION 'protected account create requires its signed command' USING ERRCODE='42501';\n  END IF;\n END IF;",
    " IF descriptor->>'command'='account.create' AND intent#>'{input,Account,AccessLabels}' IS NOT NULL\n  AND kaname._authority_account_create_command_v1(proof,intent,ARRAY['prewait']) IS NULL THEN\n  RAISE EXCEPTION 'protected account create requires the enrolled command' USING ERRCODE='42501';END IF;"
  ]
]$edits$::jsonb)
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'protected FULL account predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'protected FULL account edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'protected FULL account intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'protected FULL account installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'protected FULL account installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_account_create_full_protected_insert_v1(jsonb,integer,integer);
DROP FUNCTION kaname._authority_account_create_full_insert_origin_v1();
