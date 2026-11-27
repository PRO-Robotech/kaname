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
         '177c16282efbdc1a94688707a8649415422a750b25a92adc10b0f56e41152251',
         'a9ab4fa546c564426276545c3fc3ce17c25c9ceb820791599523014f5056e8b4',$changes$[
 [
  "6c3c70cd5c748d4fe7e8a4e2f5f1cfdf767d60e273f59de678dbb9f3148acc5a",
  "ae893345b80ffd99132d4be148aa5a074e3d96d7c20c78bc6072a8de77c42f58"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '5e2ab74038b978a61a0e26afa29ee047083b33ec25f7ba483c148e837b2e1fdd',
         'c9f9fc986eb176acfda6b8570fd9b52cbd4b709a335c71cc4b9acd29fee863ef',$changes$[
 [
  "177c16282efbdc1a94688707a8649415422a750b25a92adc10b0f56e41152251",
  "a9ab4fa546c564426276545c3fc3ce17c25c9ceb820791599523014f5056e8b4"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '66513e2c45560b0276ab6cbe57234c6cb6b05c7640514380086f44d8167f324b',
         'b750d723aa508175e683a36fe3bffd7c676414a1b7deb95649f24caa7e4bbf52',$changes$[
 [
  "177c16282efbdc1a94688707a8649415422a750b25a92adc10b0f56e41152251",
  "a9ab4fa546c564426276545c3fc3ce17c25c9ceb820791599523014f5056e8b4"
 ],
 [
  "5e2ab74038b978a61a0e26afa29ee047083b33ec25f7ba483c148e837b2e1fdd",
  "c9f9fc986eb176acfda6b8570fd9b52cbd4b709a335c71cc4b9acd29fee863ef"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'db07fd7e073d1920e37d20a4f7bf199d2f43794b54655360bba37a4eba76a4e4',
         '496097fff7850d93439613a958a2fb62d02798ea4949d477cb8468f3e38b40db',$changes$[
 [
  "5e2ab74038b978a61a0e26afa29ee047083b33ec25f7ba483c148e837b2e1fdd",
  "c9f9fc986eb176acfda6b8570fd9b52cbd4b709a335c71cc4b9acd29fee863ef"
 ]
]$changes$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '49727425d0fdd16cdacf8c6ae405ed4bec85f2b815d48f331c6b32a0a8e03760',
         'fd87f585881cc061aea3cf6e133c5d20ae671b52d0d05a09d0777a6f8f2d7907',$changes$[
 [
  "db07fd7e073d1920e37d20a4f7bf199d2f43794b54655360bba37a4eba76a4e4",
  "496097fff7850d93439613a958a2fb62d02798ea4949d477cb8468f3e38b40db"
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
         'fd87f585881cc061aea3cf6e133c5d20ae671b52d0d05a09d0777a6f8f2d7907',
         '49727425d0fdd16cdacf8c6ae405ed4bec85f2b815d48f331c6b32a0a8e03760',$changes$[
 [
  "496097fff7850d93439613a958a2fb62d02798ea4949d477cb8468f3e38b40db",
  "db07fd7e073d1920e37d20a4f7bf199d2f43794b54655360bba37a4eba76a4e4"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '496097fff7850d93439613a958a2fb62d02798ea4949d477cb8468f3e38b40db',
         'db07fd7e073d1920e37d20a4f7bf199d2f43794b54655360bba37a4eba76a4e4',$changes$[
 [
  "c9f9fc986eb176acfda6b8570fd9b52cbd4b709a335c71cc4b9acd29fee863ef",
  "5e2ab74038b978a61a0e26afa29ee047083b33ec25f7ba483c148e837b2e1fdd"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'b750d723aa508175e683a36fe3bffd7c676414a1b7deb95649f24caa7e4bbf52',
         '66513e2c45560b0276ab6cbe57234c6cb6b05c7640514380086f44d8167f324b',$changes$[
 [
  "c9f9fc986eb176acfda6b8570fd9b52cbd4b709a335c71cc4b9acd29fee863ef",
  "5e2ab74038b978a61a0e26afa29ee047083b33ec25f7ba483c148e837b2e1fdd"
 ],
 [
  "a9ab4fa546c564426276545c3fc3ce17c25c9ceb820791599523014f5056e8b4",
  "177c16282efbdc1a94688707a8649415422a750b25a92adc10b0f56e41152251"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         'c9f9fc986eb176acfda6b8570fd9b52cbd4b709a335c71cc4b9acd29fee863ef',
         '5e2ab74038b978a61a0e26afa29ee047083b33ec25f7ba483c148e837b2e1fdd',$changes$[
 [
  "a9ab4fa546c564426276545c3fc3ce17c25c9ceb820791599523014f5056e8b4",
  "177c16282efbdc1a94688707a8649415422a750b25a92adc10b0f56e41152251"
 ]
]$changes$::jsonb),
        ('_authority_crud_storage_v3()',
         'a9ab4fa546c564426276545c3fc3ce17c25c9ceb820791599523014f5056e8b4',
         '177c16282efbdc1a94688707a8649415422a750b25a92adc10b0f56e41152251',$changes$[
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
