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
         'aa97f49a5ef0d6de454e68b3d03b891f95cefae5ea5ff40ebe5743738261e922',
         '1b2e1b74bf9773a56d2e53b40a248e8ed933ae45a771cc4fa067cd673b2762f5',
         $changes$[
 [
  "e62f470c0c69a980308bec36a35f515609cb8fea56c79ec7632ac654a43e0f49",
  "7990d1ff3d4c15a3192a703b5a95ff8d21d55e431a6e8723a7436ad4667d762a"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         'e501793840b4188ad61ec8af1d6a7e03a86096f7d4e0275beba9b33669873e70',
         '1eeed54a07b22e7967a52475241bfd794faa7c522df1082d4534383a74261616',
         $changes$[
 [
  "aa97f49a5ef0d6de454e68b3d03b891f95cefae5ea5ff40ebe5743738261e922",
  "1b2e1b74bf9773a56d2e53b40a248e8ed933ae45a771cc4fa067cd673b2762f5"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'eb19258b586c9ba32dfd4744dfcf3d7019745c5d1f0054bae7c4cfed58685864',
         '0d5d9c71f4d96877b59eab2c2c3d8b9f990b32472b2c460ec20efbd6deae26af',
         $changes$[
 [
  "aa97f49a5ef0d6de454e68b3d03b891f95cefae5ea5ff40ebe5743738261e922",
  "1b2e1b74bf9773a56d2e53b40a248e8ed933ae45a771cc4fa067cd673b2762f5"
 ],
 [
  "e501793840b4188ad61ec8af1d6a7e03a86096f7d4e0275beba9b33669873e70",
  "1eeed54a07b22e7967a52475241bfd794faa7c522df1082d4534383a74261616"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'd5e39d05a1c8770698d995d5fd072a3efacf9cbc7f321042ae46a9dd07bfe5a6',
         '21cc7f279b4311845aaba87ee901328d55d3db69c8c7fbb10f387391f1e5bae0',
         $changes$[
 [
  "e501793840b4188ad61ec8af1d6a7e03a86096f7d4e0275beba9b33669873e70",
  "1eeed54a07b22e7967a52475241bfd794faa7c522df1082d4534383a74261616"
 ]
]$changes$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '742cc74ad41cd544777e8ed533c43492629e7f025efc283b7ffb34662bc38a41',
         '8ae263611479251e34595d5aee81bafde2ce86954c8de0d066781cae364b1757',
         $changes$[
 [
  "d5e39d05a1c8770698d995d5fd072a3efacf9cbc7f321042ae46a9dd07bfe5a6",
  "21cc7f279b4311845aaba87ee901328d55d3db69c8c7fbb10f387391f1e5bae0"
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
         '8ae263611479251e34595d5aee81bafde2ce86954c8de0d066781cae364b1757',
         '742cc74ad41cd544777e8ed533c43492629e7f025efc283b7ffb34662bc38a41',
         $changes$[
 [
  "21cc7f279b4311845aaba87ee901328d55d3db69c8c7fbb10f387391f1e5bae0",
  "d5e39d05a1c8770698d995d5fd072a3efacf9cbc7f321042ae46a9dd07bfe5a6"
 ]
]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '21cc7f279b4311845aaba87ee901328d55d3db69c8c7fbb10f387391f1e5bae0',
         'd5e39d05a1c8770698d995d5fd072a3efacf9cbc7f321042ae46a9dd07bfe5a6',
         $changes$[
 [
  "1eeed54a07b22e7967a52475241bfd794faa7c522df1082d4534383a74261616",
  "e501793840b4188ad61ec8af1d6a7e03a86096f7d4e0275beba9b33669873e70"
 ]
]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '0d5d9c71f4d96877b59eab2c2c3d8b9f990b32472b2c460ec20efbd6deae26af',
         'eb19258b586c9ba32dfd4744dfcf3d7019745c5d1f0054bae7c4cfed58685864',
         $changes$[
 [
  "1eeed54a07b22e7967a52475241bfd794faa7c522df1082d4534383a74261616",
  "e501793840b4188ad61ec8af1d6a7e03a86096f7d4e0275beba9b33669873e70"
 ],
 [
  "1b2e1b74bf9773a56d2e53b40a248e8ed933ae45a771cc4fa067cd673b2762f5",
  "aa97f49a5ef0d6de454e68b3d03b891f95cefae5ea5ff40ebe5743738261e922"
 ]
]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '1eeed54a07b22e7967a52475241bfd794faa7c522df1082d4534383a74261616',
         'e501793840b4188ad61ec8af1d6a7e03a86096f7d4e0275beba9b33669873e70',
         $changes$[
 [
  "1b2e1b74bf9773a56d2e53b40a248e8ed933ae45a771cc4fa067cd673b2762f5",
  "aa97f49a5ef0d6de454e68b3d03b891f95cefae5ea5ff40ebe5743738261e922"
 ]
]$changes$::jsonb),
        ('_authority_crud_storage_v3()',
         '1b2e1b74bf9773a56d2e53b40a248e8ed933ae45a771cc4fa067cd673b2762f5',
         'aa97f49a5ef0d6de454e68b3d03b891f95cefae5ea5ff40ebe5743738261e922',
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
