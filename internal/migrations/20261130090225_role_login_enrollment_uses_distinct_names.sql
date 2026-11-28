-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Distinguish the LOGIN names in PL/pgSQL from the columns read by
-- the row comparison and upsert. The enrollment and grants are unchanged.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $enrollment$
DECLARE item record; edit jsonb; fn regprocedure; original text; definition text; body text; marker text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('authority_role_actor_login_configure_v1(regrole,regrole)',
  '1e0eed2bb89e777697bdb59e7a2dbfd069160ae1d196d206502753f9448ecf13',
  '0d04477fcb79fc7a71df416a24f6f6fc710d410622667e4936641309e8af873a',
  $changes$[
   ["DECLARE runtime_name name;role_name name;", "DECLARE runtime_login name;role_login name;"],
   ["INTO STRICT runtime_name FROM", "INTO STRICT runtime_login FROM"],
   ["INTO STRICT role_name FROM", "INTO STRICT role_login FROM"],
   ["(p_runtime::oid,runtime_name,p_role::oid,role_name)", "(p_runtime::oid,runtime_login,p_role::oid,role_login)"],
   ["VALUES(true,p_runtime::oid,runtime_name,p_role::oid,role_name)", "VALUES(true,p_runtime::oid,runtime_login,p_role::oid,role_login)"]
  ]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
  'da395b3e8252d52a6cbc61c977765080af366a35cb78f304ec915cf1438d0036',
  '0bbab5af5f3ff9a205a0552b801972cc059d1e124a9f7e9ef27a47242ac984b2',
  $changes$[
   ["1e0eed2bb89e777697bdb59e7a2dbfd069160ae1d196d206502753f9448ecf13", "0d04477fcb79fc7a71df416a24f6f6fc710d410622667e4936641309e8af873a"]
  ]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
  '61e2c9ad9dee371c8bde01e471b1ae339b3fd2636d970aab81a54314c40b4fb2',
  '8d8590d710776fc8175be2a8f3de7e5757fe084fa4e1d0c4193d2d794f2976fd',
  $changes$[
   ["da395b3e8252d52a6cbc61c977765080af366a35cb78f304ec915cf1438d0036", "0bbab5af5f3ff9a205a0552b801972cc059d1e124a9f7e9ef27a47242ac984b2"]
  ]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
  '06523245bb80683f1dcda6c35ae9be35cc6cd1b11595bf33d3220f4c270d6082',
  'f895952847253de68de8467519cd4a3175429bf4d59ead11ba614ad3f88dc1af',
  $changes$[
   ["da395b3e8252d52a6cbc61c977765080af366a35cb78f304ec915cf1438d0036", "0bbab5af5f3ff9a205a0552b801972cc059d1e124a9f7e9ef27a47242ac984b2"],
   ["61e2c9ad9dee371c8bde01e471b1ae339b3fd2636d970aab81a54314c40b4fb2", "8d8590d710776fc8175be2a8f3de7e5757fe084fa4e1d0c4193d2d794f2976fd"]
  ]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  'be8b78f8d08df2d601b89f0f09246b3fd4ca026dcd7e070ae8f64500e7ea4a15',
  '4669ed7a0db3982e9f7f59e9d2d62dcc218e88293e2a73ef737bce9e8320534a',
  $changes$[
   ["61e2c9ad9dee371c8bde01e471b1ae339b3fd2636d970aab81a54314c40b4fb2", "8d8590d710776fc8175be2a8f3de7e5757fe084fa4e1d0c4193d2d794f2976fd"]
  ]$changes$::jsonb),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  '8da664b7962292cf62be5fafa4ba2b14c6122ca912cfb1355696b1e4aa9d2bf0',
  '4a312118d047044f54d2222808d7ffb070f9b2559328292cc2c81a705e5c57f7',
  $changes$[
   ["be8b78f8d08df2d601b89f0f09246b3fd4ca026dcd7e070ae8f64500e7ea4a15", "4669ed7a0db3982e9f7f59e9d2d62dcc218e88293e2a73ef737bce9e8320534a"]
  ]$changes$::jsonb)
 ) AS x(signature,prior,installed,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'role login enrollment predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'role login enrollment replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
   OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'role login enrollment replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,marker||body||marker);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'role login enrollment installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'role login enrollment storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$enrollment$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $enrollment$
DECLARE item record; edit jsonb; fn regprocedure; original text; definition text; body text; marker text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  '4a312118d047044f54d2222808d7ffb070f9b2559328292cc2c81a705e5c57f7',
  '8da664b7962292cf62be5fafa4ba2b14c6122ca912cfb1355696b1e4aa9d2bf0',
  $changes$[
   ["4669ed7a0db3982e9f7f59e9d2d62dcc218e88293e2a73ef737bce9e8320534a", "be8b78f8d08df2d601b89f0f09246b3fd4ca026dcd7e070ae8f64500e7ea4a15"]
  ]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '4669ed7a0db3982e9f7f59e9d2d62dcc218e88293e2a73ef737bce9e8320534a',
  'be8b78f8d08df2d601b89f0f09246b3fd4ca026dcd7e070ae8f64500e7ea4a15',
  $changes$[
   ["8d8590d710776fc8175be2a8f3de7e5757fe084fa4e1d0c4193d2d794f2976fd", "61e2c9ad9dee371c8bde01e471b1ae339b3fd2636d970aab81a54314c40b4fb2"]
  ]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
  'f895952847253de68de8467519cd4a3175429bf4d59ead11ba614ad3f88dc1af',
  '06523245bb80683f1dcda6c35ae9be35cc6cd1b11595bf33d3220f4c270d6082',
  $changes$[
   ["8d8590d710776fc8175be2a8f3de7e5757fe084fa4e1d0c4193d2d794f2976fd", "61e2c9ad9dee371c8bde01e471b1ae339b3fd2636d970aab81a54314c40b4fb2"],
   ["0bbab5af5f3ff9a205a0552b801972cc059d1e124a9f7e9ef27a47242ac984b2", "da395b3e8252d52a6cbc61c977765080af366a35cb78f304ec915cf1438d0036"]
  ]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
  '8d8590d710776fc8175be2a8f3de7e5757fe084fa4e1d0c4193d2d794f2976fd',
  '61e2c9ad9dee371c8bde01e471b1ae339b3fd2636d970aab81a54314c40b4fb2',
  $changes$[
   ["0bbab5af5f3ff9a205a0552b801972cc059d1e124a9f7e9ef27a47242ac984b2", "da395b3e8252d52a6cbc61c977765080af366a35cb78f304ec915cf1438d0036"]
  ]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
  '0bbab5af5f3ff9a205a0552b801972cc059d1e124a9f7e9ef27a47242ac984b2',
  'da395b3e8252d52a6cbc61c977765080af366a35cb78f304ec915cf1438d0036',
  $changes$[
   ["0d04477fcb79fc7a71df416a24f6f6fc710d410622667e4936641309e8af873a", "1e0eed2bb89e777697bdb59e7a2dbfd069160ae1d196d206502753f9448ecf13"]
  ]$changes$::jsonb),
 ('authority_role_actor_login_configure_v1(regrole,regrole)',
  '0d04477fcb79fc7a71df416a24f6f6fc710d410622667e4936641309e8af873a',
  '1e0eed2bb89e777697bdb59e7a2dbfd069160ae1d196d206502753f9448ecf13',
  $changes$[
   ["VALUES(true,p_runtime::oid,runtime_login,p_role::oid,role_login)", "VALUES(true,p_runtime::oid,runtime_name,p_role::oid,role_name)"],
   ["(p_runtime::oid,runtime_login,p_role::oid,role_login)", "(p_runtime::oid,runtime_name,p_role::oid,role_name)"],
   ["INTO STRICT role_login FROM", "INTO STRICT role_name FROM"],
   ["INTO STRICT runtime_login FROM", "INTO STRICT runtime_name FROM"],
   ["DECLARE runtime_login name;role_login name;", "DECLARE runtime_name name;role_name name;"]
  ]$changes$::jsonb)
 ) AS x(signature,prior,installed,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'role login enrollment predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'role login enrollment replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
   OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'role login enrollment replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,marker||body||marker);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'role login enrollment installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'role login enrollment storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$enrollment$;
-- +goose StatementEnd
