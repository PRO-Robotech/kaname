-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The closed Project.Create command reads held account and cluster grants.
-- Take the GLOBAL source fence from entry while retaining the project-owned
-- physical program, account FK wait and final clock.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $project_create$
DECLARE
    item record; change jsonb; fn regprocedure;
    original text; rewritten text; definition text; marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_crud_intent_v3(jsonb)',
         'e62f470c0c69a980308bec36a35f515609cb8fea56c79ec7632ac654a43e0f49',
         '7990d1ff3d4c15a3192a703b5a95ff8d21d55e431a6e8723a7436ad4667d762a',
         $changes$[
 [
  "object_input:=input;target_table:='projects';target_type:='project';global_mode:=false;",
  "object_input:=input;target_table:='projects';target_type:='project';"
 ]
]$changes$::jsonb),
        ('_authority_crud_storage_v3()',
         'e98cf7e70629cbf217499598e6e81563c2ac9e3640af24b293751f90e9be4507',
         '240d70a8c95c8d4fdee12a6e932fceee671e41bde8683d7fee882ea9deaccc13',
         $changes$[
 [
  "e62f470c0c69a980308bec36a35f515609cb8fea56c79ec7632ac654a43e0f49",
  "7990d1ff3d4c15a3192a703b5a95ff8d21d55e431a6e8723a7436ad4667d762a"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '76606adb81fe2b24fb39657d1547039756b412375dbfc5fd4557725abf1b017c',
         '7be185e85a389f457ff503773917b6ee382ea282c6df04580861521a09a96d68',
         $changes$[
 [
  "e98cf7e70629cbf217499598e6e81563c2ac9e3640af24b293751f90e9be4507",
  "240d70a8c95c8d4fdee12a6e932fceee671e41bde8683d7fee882ea9deaccc13"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'f40b3ea12e7aefe9636f01d41dce80d1bd37e9b59cdc13e3d4274eb6ce04e6c4',
         'b931014b8e39e6fb5a3c5aab6c959e44dc11e30ffa6fe04a29e2e3215369b90c',
         $changes$[
 [
  "e98cf7e70629cbf217499598e6e81563c2ac9e3640af24b293751f90e9be4507",
  "240d70a8c95c8d4fdee12a6e932fceee671e41bde8683d7fee882ea9deaccc13"
 ],
 [
  "76606adb81fe2b24fb39657d1547039756b412375dbfc5fd4557725abf1b017c",
  "7be185e85a389f457ff503773917b6ee382ea282c6df04580861521a09a96d68"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '24419262a3c0ad0ed5590a61ce7a47eca2500cea998d34891a7e7f062ca2b2d8',
         '51bfbd59421c943d62a4a949d90b76ef4203645d481a846aecb4d665a013946c',
         $changes$[
 [
  "76606adb81fe2b24fb39657d1547039756b412375dbfc5fd4557725abf1b017c",
  "7be185e85a389f457ff503773917b6ee382ea282c6df04580861521a09a96d68"
 ]
]$changes$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'eeb084b6de9d3b126dd4159d4396ae0e94bc4abf7c44660391f5a4d6abefaae7',
         'fc5a47d45920bebb024b2076506be6877acd47c127e836123f60c8887c52cafe',
         $changes$[
 [
  "24419262a3c0ad0ed5590a61ce7a47eca2500cea998d34891a7e7f062ca2b2d8",
  "51bfbd59421c943d62a4a949d90b76ef4203645d481a846aecb4d665a013946c"
 ]
]$changes$::jsonb)
    ) AS p(signature, previous, installed, changes) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT prosrc,pg_get_functiondef(oid) INTO STRICT original,definition
          FROM pg_catalog.pg_proc WHERE oid=fn AND proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.previous THEN
            RAISE EXCEPTION 'Project.Create predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR change IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
            IF octet_length(rewritten)-octet_length(replace(rewritten,change->>0,''))<>octet_length(change->>0) THEN
                RAISE EXCEPTION 'Project.Create replacement differs: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,change->>0,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'Project.Create intended function differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(rewritten));
        IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'Project.Create installed function differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Project.Create storage contract differs' USING ERRCODE='55000';
    END IF;
END;
$project_create$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $project_create$
DECLARE
    item record; change jsonb; fn regprocedure;
    original text; rewritten text; definition text; marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'fc5a47d45920bebb024b2076506be6877acd47c127e836123f60c8887c52cafe',
         'eeb084b6de9d3b126dd4159d4396ae0e94bc4abf7c44660391f5a4d6abefaae7',
         $changes$[
 [
  "51bfbd59421c943d62a4a949d90b76ef4203645d481a846aecb4d665a013946c",
  "24419262a3c0ad0ed5590a61ce7a47eca2500cea998d34891a7e7f062ca2b2d8"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '51bfbd59421c943d62a4a949d90b76ef4203645d481a846aecb4d665a013946c',
         '24419262a3c0ad0ed5590a61ce7a47eca2500cea998d34891a7e7f062ca2b2d8',
         $changes$[
 [
  "7be185e85a389f457ff503773917b6ee382ea282c6df04580861521a09a96d68",
  "76606adb81fe2b24fb39657d1547039756b412375dbfc5fd4557725abf1b017c"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'b931014b8e39e6fb5a3c5aab6c959e44dc11e30ffa6fe04a29e2e3215369b90c',
         'f40b3ea12e7aefe9636f01d41dce80d1bd37e9b59cdc13e3d4274eb6ce04e6c4',
         $changes$[
 [
  "7be185e85a389f457ff503773917b6ee382ea282c6df04580861521a09a96d68",
  "76606adb81fe2b24fb39657d1547039756b412375dbfc5fd4557725abf1b017c"
 ],
 [
  "240d70a8c95c8d4fdee12a6e932fceee671e41bde8683d7fee882ea9deaccc13",
  "e98cf7e70629cbf217499598e6e81563c2ac9e3640af24b293751f90e9be4507"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '7be185e85a389f457ff503773917b6ee382ea282c6df04580861521a09a96d68',
         '76606adb81fe2b24fb39657d1547039756b412375dbfc5fd4557725abf1b017c',
         $changes$[
 [
  "240d70a8c95c8d4fdee12a6e932fceee671e41bde8683d7fee882ea9deaccc13",
  "e98cf7e70629cbf217499598e6e81563c2ac9e3640af24b293751f90e9be4507"
 ]
]$changes$::jsonb),
        ('_authority_crud_storage_v3()',
         '240d70a8c95c8d4fdee12a6e932fceee671e41bde8683d7fee882ea9deaccc13',
         'e98cf7e70629cbf217499598e6e81563c2ac9e3640af24b293751f90e9be4507',
         $changes$[
 [
  "7990d1ff3d4c15a3192a703b5a95ff8d21d55e431a6e8723a7436ad4667d762a",
  "e62f470c0c69a980308bec36a35f515609cb8fea56c79ec7632ac654a43e0f49"
 ]
]$changes$::jsonb),
        ('_authority_crud_intent_v3(jsonb)',
         '7990d1ff3d4c15a3192a703b5a95ff8d21d55e431a6e8723a7436ad4667d762a',
         'e62f470c0c69a980308bec36a35f515609cb8fea56c79ec7632ac654a43e0f49',
         $changes$[
 [
  "object_input:=input;target_table:='projects';target_type:='project';",
  "object_input:=input;target_table:='projects';target_type:='project';global_mode:=false;"
 ]
]$changes$::jsonb)
    ) AS p(signature, previous, installed, changes) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT prosrc,pg_get_functiondef(oid) INTO STRICT original,definition
          FROM pg_catalog.pg_proc WHERE oid=fn AND proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.previous THEN
            RAISE EXCEPTION 'Project.Create predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR change IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
            IF octet_length(rewritten)-octet_length(replace(rewritten,change->>0,''))<>octet_length(change->>0) THEN
                RAISE EXCEPTION 'Project.Create replacement differs: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,change->>0,change->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'Project.Create intended function differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(rewritten));
        IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'Project.Create installed function differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Project.Create storage contract differs' USING ERRCODE='55000';
    END IF;
END;
$project_create$;
-- +goose StatementEnd
