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
  '76501225a2c8f7c751896d73ad99df71e8f19c8843c93620b567f151ca303f12',
  'b7933988bf5f583e2b70deb507b5901fa5b32efae4d4e1a34013207939552a09',
  $changes$[
   ["1e0eed2bb89e777697bdb59e7a2dbfd069160ae1d196d206502753f9448ecf13", "0d04477fcb79fc7a71df416a24f6f6fc710d410622667e4936641309e8af873a"]
  ]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
  '911761da76aa3701149449fc5399cfab72322d6ec11c8e5c463d8718307d15ae',
  '7bf77be1b69d86af51047fdc9be0c7eaa84e51937ac7e063ab92157b5db62ae1',
  $changes$[
   ["76501225a2c8f7c751896d73ad99df71e8f19c8843c93620b567f151ca303f12", "b7933988bf5f583e2b70deb507b5901fa5b32efae4d4e1a34013207939552a09"]
  ]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
  '43c2f7636c85af9394219a52384d00534fe1fc68b28af1625489044def76c91d',
  '17637c012fe75dbb215825dd6be7084eb112ef9be95370e8a591c63d65cd5bae',
  $changes$[
   ["76501225a2c8f7c751896d73ad99df71e8f19c8843c93620b567f151ca303f12", "b7933988bf5f583e2b70deb507b5901fa5b32efae4d4e1a34013207939552a09"],
   ["911761da76aa3701149449fc5399cfab72322d6ec11c8e5c463d8718307d15ae", "7bf77be1b69d86af51047fdc9be0c7eaa84e51937ac7e063ab92157b5db62ae1"]
  ]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '69ca343ac2d3ba2e6a5f4381e961577151c16badd5436ebc8fde2aaae0e17d98',
  'fb9ce1bdcef4e3edd376a463fc40b6a59dad987cf07ec5e085d455de8114ce53',
  $changes$[
   ["911761da76aa3701149449fc5399cfab72322d6ec11c8e5c463d8718307d15ae", "7bf77be1b69d86af51047fdc9be0c7eaa84e51937ac7e063ab92157b5db62ae1"]
  ]$changes$::jsonb),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  'af04172f448eb4b87fac553384944b40e1e721e452fb06c754bb0196c67ea1e1',
  '6442783abace9a2f9d045abea423a5b41baa77ba9d12b62da5ef688a58aedd24',
  $changes$[
   ["69ca343ac2d3ba2e6a5f4381e961577151c16badd5436ebc8fde2aaae0e17d98", "fb9ce1bdcef4e3edd376a463fc40b6a59dad987cf07ec5e085d455de8114ce53"]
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
  '6442783abace9a2f9d045abea423a5b41baa77ba9d12b62da5ef688a58aedd24',
  'af04172f448eb4b87fac553384944b40e1e721e452fb06c754bb0196c67ea1e1',
  $changes$[
   ["fb9ce1bdcef4e3edd376a463fc40b6a59dad987cf07ec5e085d455de8114ce53", "69ca343ac2d3ba2e6a5f4381e961577151c16badd5436ebc8fde2aaae0e17d98"]
  ]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  'fb9ce1bdcef4e3edd376a463fc40b6a59dad987cf07ec5e085d455de8114ce53',
  '69ca343ac2d3ba2e6a5f4381e961577151c16badd5436ebc8fde2aaae0e17d98',
  $changes$[
   ["7bf77be1b69d86af51047fdc9be0c7eaa84e51937ac7e063ab92157b5db62ae1", "911761da76aa3701149449fc5399cfab72322d6ec11c8e5c463d8718307d15ae"]
  ]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
  '17637c012fe75dbb215825dd6be7084eb112ef9be95370e8a591c63d65cd5bae',
  '43c2f7636c85af9394219a52384d00534fe1fc68b28af1625489044def76c91d',
  $changes$[
   ["7bf77be1b69d86af51047fdc9be0c7eaa84e51937ac7e063ab92157b5db62ae1", "911761da76aa3701149449fc5399cfab72322d6ec11c8e5c463d8718307d15ae"],
   ["b7933988bf5f583e2b70deb507b5901fa5b32efae4d4e1a34013207939552a09", "76501225a2c8f7c751896d73ad99df71e8f19c8843c93620b567f151ca303f12"]
  ]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
  '7bf77be1b69d86af51047fdc9be0c7eaa84e51937ac7e063ab92157b5db62ae1',
  '911761da76aa3701149449fc5399cfab72322d6ec11c8e5c463d8718307d15ae',
  $changes$[
   ["b7933988bf5f583e2b70deb507b5901fa5b32efae4d4e1a34013207939552a09", "76501225a2c8f7c751896d73ad99df71e8f19c8843c93620b567f151ca303f12"]
  ]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
  'b7933988bf5f583e2b70deb507b5901fa5b32efae4d4e1a34013207939552a09',
  '76501225a2c8f7c751896d73ad99df71e8f19c8843c93620b567f151ca303f12',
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
