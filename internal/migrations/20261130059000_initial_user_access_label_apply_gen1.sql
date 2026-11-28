-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Admit one account-scoped iam.user Apply through the existing owner command
-- under signed Gen1. FULL keeps its original target predicate and entry.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $profile$
DECLARE
    item record; change jsonb; fn regprocedure; original text; rewritten text; definition text; marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_initial_access_label_apply_target_v1(text,text,uuid,bigint)',
         '6c3c70cd5c748d4fe7e8a4e2f5f1cfdf767d60e273f59de678dbb9f3148acc5a',
         'ae893345b80ffd99132d4be148aa5a074e3d96d7c20c78bc6072a8de77c42f58',$changes$[
 [
  "       OR proof->>'writer_contract' IS DISTINCT FROM '2'",
  "       OR NOT coalesce(proof->>'writer_contract'='2' OR (\n            proof->>'writer_contract'='1' AND current_user=session_user\n            AND proof->>'invoker_oid'=current_user::regrole::oid::text\n            AND p_project=''\n            AND EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c\n                WHERE c.singleton AND c.required_contract=1 AND c.staged_contract=1)),false)"
 ],
 [
  " AND u.email_verified_at IS NOT NULL",
  " AND u.email_verified_at IS NOT NULL\n      AND (proof->>'writer_contract'='2' OR (d.module='iam' AND d.resource='user' AND d.scope_kind='account'))"
 ],
 [
  "initial access label apply requires signed full installation entry",
  "initial access label apply requires the signed owner installation entry"
 ]
]$changes$::jsonb),
        ('_authority_crud_storage_v3()',
         '0afd4be878a8c9a57941e29a2f4e809893303b65899be0dbf7910efe6f39ebe9',
         'fe014e9a4b3451d35209b249e97706e3077c593ef9762a61a9d5cb44037eec33',$changes$[
 [
  "6c3c70cd5c748d4fe7e8a4e2f5f1cfdf767d60e273f59de678dbb9f3148acc5a",
  "ae893345b80ffd99132d4be148aa5a074e3d96d7c20c78bc6072a8de77c42f58"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '07bee7cbb41af1873a7c01345d65a19f2c6198abc37494251313172467d83b3b',
         'e77dc1a435d7a5edcc6a8e161f9a1b97fb5e18e4a93fec83fcc1be1e13da2e0f',$changes$[
 [
  "0afd4be878a8c9a57941e29a2f4e809893303b65899be0dbf7910efe6f39ebe9",
  "fe014e9a4b3451d35209b249e97706e3077c593ef9762a61a9d5cb44037eec33"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '7bcd3aee7cea6a80f9df02643ded7a3d2c0ebbf0b98796be7a492351ed2b83b5',
         '85bff9c9026c13788391f210f056925b0cdd40fbd121bdbaa672b47939e80cb6',$changes$[
 [
  "0afd4be878a8c9a57941e29a2f4e809893303b65899be0dbf7910efe6f39ebe9",
  "fe014e9a4b3451d35209b249e97706e3077c593ef9762a61a9d5cb44037eec33"
 ],
 [
  "07bee7cbb41af1873a7c01345d65a19f2c6198abc37494251313172467d83b3b",
  "e77dc1a435d7a5edcc6a8e161f9a1b97fb5e18e4a93fec83fcc1be1e13da2e0f"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '3eff49c2434d82816d59d930046a6116db6422dc0ab874a34e196d10a5c8aa4b',
         'd718abc421b9ff054145a11b85d166a29f54898229429443630e6dede649a320',$changes$[
 [
  "07bee7cbb41af1873a7c01345d65a19f2c6198abc37494251313172467d83b3b",
  "e77dc1a435d7a5edcc6a8e161f9a1b97fb5e18e4a93fec83fcc1be1e13da2e0f"
 ]
]$changes$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'fe3d532c1ad2b238cb8560ad434ef90594320306de2513072033581d3fd58986',
         '76a36f43cac45d7ab6947b355b28567e8a2cee6c1e4d37294ffbc26ee878e633',$changes$[
 [
  "3eff49c2434d82816d59d930046a6116db6422dc0ab874a34e196d10a5c8aa4b",
  "d718abc421b9ff054145a11b85d166a29f54898229429443630e6dede649a320"
 ]
]$changes$::jsonb)
    ) patch(signature,previous,installed,changes) LOOP        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.previous
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'user participant contract predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR change IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
            IF octet_length(rewritten)-octet_length(replace(rewritten,change->>0,''))<>octet_length(change->>0) THEN
                RAISE EXCEPTION 'user participant contract replacement is ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,change->>0,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'user participant contract body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(rewritten));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'user participant installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user participant storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$profile$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $profile$
DECLARE
    item record; change jsonb; fn regprocedure; original text; rewritten text; definition text; marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '76a36f43cac45d7ab6947b355b28567e8a2cee6c1e4d37294ffbc26ee878e633',
         'fe3d532c1ad2b238cb8560ad434ef90594320306de2513072033581d3fd58986',$changes$[
 [
  "d718abc421b9ff054145a11b85d166a29f54898229429443630e6dede649a320",
  "3eff49c2434d82816d59d930046a6116db6422dc0ab874a34e196d10a5c8aa4b"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'd718abc421b9ff054145a11b85d166a29f54898229429443630e6dede649a320',
         '3eff49c2434d82816d59d930046a6116db6422dc0ab874a34e196d10a5c8aa4b',$changes$[
 [
  "e77dc1a435d7a5edcc6a8e161f9a1b97fb5e18e4a93fec83fcc1be1e13da2e0f",
  "07bee7cbb41af1873a7c01345d65a19f2c6198abc37494251313172467d83b3b"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '85bff9c9026c13788391f210f056925b0cdd40fbd121bdbaa672b47939e80cb6',
         '7bcd3aee7cea6a80f9df02643ded7a3d2c0ebbf0b98796be7a492351ed2b83b5',$changes$[
 [
  "e77dc1a435d7a5edcc6a8e161f9a1b97fb5e18e4a93fec83fcc1be1e13da2e0f",
  "07bee7cbb41af1873a7c01345d65a19f2c6198abc37494251313172467d83b3b"
 ],
 [
  "fe014e9a4b3451d35209b249e97706e3077c593ef9762a61a9d5cb44037eec33",
  "0afd4be878a8c9a57941e29a2f4e809893303b65899be0dbf7910efe6f39ebe9"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         'e77dc1a435d7a5edcc6a8e161f9a1b97fb5e18e4a93fec83fcc1be1e13da2e0f',
         '07bee7cbb41af1873a7c01345d65a19f2c6198abc37494251313172467d83b3b',$changes$[
 [
  "fe014e9a4b3451d35209b249e97706e3077c593ef9762a61a9d5cb44037eec33",
  "0afd4be878a8c9a57941e29a2f4e809893303b65899be0dbf7910efe6f39ebe9"
 ]
]$changes$::jsonb),
        ('_authority_crud_storage_v3()',
         'fe014e9a4b3451d35209b249e97706e3077c593ef9762a61a9d5cb44037eec33',
         '0afd4be878a8c9a57941e29a2f4e809893303b65899be0dbf7910efe6f39ebe9',$changes$[
 [
  "ae893345b80ffd99132d4be148aa5a074e3d96d7c20c78bc6072a8de77c42f58",
  "6c3c70cd5c748d4fe7e8a4e2f5f1cfdf767d60e273f59de678dbb9f3148acc5a"
 ]
]$changes$::jsonb),
        ('_authority_initial_access_label_apply_target_v1(text,text,uuid,bigint)',
         'ae893345b80ffd99132d4be148aa5a074e3d96d7c20c78bc6072a8de77c42f58',
         '6c3c70cd5c748d4fe7e8a4e2f5f1cfdf767d60e273f59de678dbb9f3148acc5a',$changes$[
 [
  "initial access label apply requires the signed owner installation entry",
  "initial access label apply requires signed full installation entry"
 ],
 [
  " AND u.email_verified_at IS NOT NULL\n      AND (proof->>'writer_contract'='2' OR (d.module='iam' AND d.resource='user' AND d.scope_kind='account'))",
  " AND u.email_verified_at IS NOT NULL"
 ],
 [
  "       OR NOT coalesce(proof->>'writer_contract'='2' OR (\n            proof->>'writer_contract'='1' AND current_user=session_user\n            AND proof->>'invoker_oid'=current_user::regrole::oid::text\n            AND p_project=''\n            AND EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c\n                WHERE c.singleton AND c.required_contract=1 AND c.staged_contract=1)),false)",
  "       OR proof->>'writer_contract' IS DISTINCT FROM '2'"
 ]
]$changes$::jsonb)
    ) patch(signature,previous,installed,changes) LOOP        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.previous
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'user participant contract predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR change IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
            IF octet_length(rewritten)-octet_length(replace(rewritten,change->>0,''))<>octet_length(change->>0) THEN
                RAISE EXCEPTION 'user participant contract replacement is ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,change->>0,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'user participant contract body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(rewritten));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'user participant installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user participant storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$profile$;
-- +goose StatementEnd
