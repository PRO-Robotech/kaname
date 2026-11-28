-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Issue the first Apply for an account-scoped iam.project definition to the
-- verified account owner through the existing signed Gen1 installation entry.

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE item record; change jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'initial Gen1 project Apply predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_initial_access_label_apply_target_v1(text,text,uuid,bigint)',
         'ae893345b80ffd99132d4be148aa5a074e3d96d7c20c78bc6072a8de77c42f58',
         '9d1302055f40d6c004a0d196eec2898add68959680e8a8c0276681f582e0161c',
         $edits$[
  [
    "d.module='iam' AND d.resource='user' AND d.scope_kind='account'",
    "d.module='iam' AND d.resource IN ('user','project') AND d.scope_kind='account'"
  ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()',
         '9c27881d2ac39ff42b8da8bae6c435cf92944a16d1d5edd4802ffc9af2b465fb',
         '0a7803815d45809ef0f5ef59be8f9505d192485b0a5a110398ac9948ec392645',
         $edits$[
  [
    "ae893345b80ffd99132d4be148aa5a074e3d96d7c20c78bc6072a8de77c42f58",
    "9d1302055f40d6c004a0d196eec2898add68959680e8a8c0276681f582e0161c"
  ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '111a4e2cfdab68c26eb04549dbdd259f59e4eb5a82e3d3a609ff8dadb14318e5',
         '25282139c661b161d687e77d8092a2c633e555f0d8069c507f73d93d4c6f2b2e',
         $edits$[
  [
    "9c27881d2ac39ff42b8da8bae6c435cf92944a16d1d5edd4802ffc9af2b465fb",
    "0a7803815d45809ef0f5ef59be8f9505d192485b0a5a110398ac9948ec392645"
  ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'ab696c86f3018e7c45411bff61890c4f3f58a02e44173ea425586a4318fb59ee',
         'aea83eee2fcca1c6f262d62ffbd73535193654f358aca0681fd8fcb897c542fa',
         $edits$[
  [
    "9c27881d2ac39ff42b8da8bae6c435cf92944a16d1d5edd4802ffc9af2b465fb",
    "0a7803815d45809ef0f5ef59be8f9505d192485b0a5a110398ac9948ec392645"
  ],
  [
    "111a4e2cfdab68c26eb04549dbdd259f59e4eb5a82e3d3a609ff8dadb14318e5",
    "25282139c661b161d687e77d8092a2c633e555f0d8069c507f73d93d4c6f2b2e"
  ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '39a606bd66090c3d337875d5a998f017a6d667d4edb101b49f89df499140766e',
         'f32e54e3f5824df09eb09d30da1151fb839397cecf64ceebbd961aee293388ea',
         $edits$[
  [
    "111a4e2cfdab68c26eb04549dbdd259f59e4eb5a82e3d3a609ff8dadb14318e5",
    "25282139c661b161d687e77d8092a2c633e555f0d8069c507f73d93d4c6f2b2e"
  ]
]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'fdaee1b19fa860d6e623870694f83b050cfd93a2fa7631822833f7bbf658c315',
         '5a393f376652f632bccdb499bd955ab02292803eccde23049e4a92e66d1c6e90',
         $edits$[
  [
    "39a606bd66090c3d337875d5a998f017a6d667d4edb101b49f89df499140766e",
    "f32e54e3f5824df09eb09d30da1151fb839397cecf64ceebbd961aee293388ea"
  ]
]$edits$::jsonb)
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'initial Gen1 project Apply predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'initial Gen1 project Apply edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'initial Gen1 project Apply intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'initial Gen1 project Apply installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'initial Gen1 project Apply installed storage differs' USING ERRCODE='55000';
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
        RAISE EXCEPTION 'initial Gen1 project Apply predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '5a393f376652f632bccdb499bd955ab02292803eccde23049e4a92e66d1c6e90',
         'fdaee1b19fa860d6e623870694f83b050cfd93a2fa7631822833f7bbf658c315',
         $edits$[
  [
    "f32e54e3f5824df09eb09d30da1151fb839397cecf64ceebbd961aee293388ea",
    "39a606bd66090c3d337875d5a998f017a6d667d4edb101b49f89df499140766e"
  ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'f32e54e3f5824df09eb09d30da1151fb839397cecf64ceebbd961aee293388ea',
         '39a606bd66090c3d337875d5a998f017a6d667d4edb101b49f89df499140766e',
         $edits$[
  [
    "25282139c661b161d687e77d8092a2c633e555f0d8069c507f73d93d4c6f2b2e",
    "111a4e2cfdab68c26eb04549dbdd259f59e4eb5a82e3d3a609ff8dadb14318e5"
  ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'aea83eee2fcca1c6f262d62ffbd73535193654f358aca0681fd8fcb897c542fa',
         'ab696c86f3018e7c45411bff61890c4f3f58a02e44173ea425586a4318fb59ee',
         $edits$[
  [
    "25282139c661b161d687e77d8092a2c633e555f0d8069c507f73d93d4c6f2b2e",
    "111a4e2cfdab68c26eb04549dbdd259f59e4eb5a82e3d3a609ff8dadb14318e5"
  ],
  [
    "0a7803815d45809ef0f5ef59be8f9505d192485b0a5a110398ac9948ec392645",
    "9c27881d2ac39ff42b8da8bae6c435cf92944a16d1d5edd4802ffc9af2b465fb"
  ]
]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '25282139c661b161d687e77d8092a2c633e555f0d8069c507f73d93d4c6f2b2e',
         '111a4e2cfdab68c26eb04549dbdd259f59e4eb5a82e3d3a609ff8dadb14318e5',
         $edits$[
  [
    "0a7803815d45809ef0f5ef59be8f9505d192485b0a5a110398ac9948ec392645",
    "9c27881d2ac39ff42b8da8bae6c435cf92944a16d1d5edd4802ffc9af2b465fb"
  ]
]$edits$::jsonb),
        ('_authority_crud_storage_v3()',
         '0a7803815d45809ef0f5ef59be8f9505d192485b0a5a110398ac9948ec392645',
         '9c27881d2ac39ff42b8da8bae6c435cf92944a16d1d5edd4802ffc9af2b465fb',
         $edits$[
  [
    "9d1302055f40d6c004a0d196eec2898add68959680e8a8c0276681f582e0161c",
    "ae893345b80ffd99132d4be148aa5a074e3d96d7c20c78bc6072a8de77c42f58"
  ]
]$edits$::jsonb),
        ('_authority_initial_access_label_apply_target_v1(text,text,uuid,bigint)',
         '9d1302055f40d6c004a0d196eec2898add68959680e8a8c0276681f582e0161c',
         'ae893345b80ffd99132d4be148aa5a074e3d96d7c20c78bc6072a8de77c42f58',
         $edits$[
  [
    "d.module='iam' AND d.resource IN ('user','project') AND d.scope_kind='account'",
    "d.module='iam' AND d.resource='user' AND d.scope_kind='account'"
  ]
]$edits$::jsonb)
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'initial Gen1 project Apply predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
            ORDER BY e.position
        LOOP
            needle:=change->>0;
            IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'initial Gen1 project Apply edit differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'initial Gen1 project Apply intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'initial Gen1 project Apply installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'initial Gen1 project Apply installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd
