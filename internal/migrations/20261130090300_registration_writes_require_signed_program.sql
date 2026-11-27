-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Acceptance: docs/engineering/acceptance/account-scoped-registration-writer.md

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registration_storage$
DECLARE item record; target regprocedure; original text; body text; definition text; marker text; change jsonb;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'registration write storage predecessor differs' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('authority_resource_registration_command_values_v2(jsonb)','a25e9040ececc5c5312410cf0212b25f35e4a9e1ee22f1ff7dc4386f47772f52',
  '210edfbfd20748e3c006b5b6b800626cd230dc169bbf873bd73ac9d1089b5135',jsonb_build_array(
  jsonb_build_array($change$ manifest:=kaname._authority_producer_resource_v2();IF manifest IS NULL THEN RETURN NULL;END IF;$change$,$change$ manifest:=kaname._authority_producer_resource_v2();
 IF manifest IS NULL THEN
  -- The owner can provision data before a writer is available. A protected
  -- runtime may only invoke the physical view as the signed mirror step.
  IF NOT (session_user=current_user AND current_setting('role') IN ('none',session_user))
  AND (current_setting('transaction_isolation') IN ('repeatable read','serializable')
   OR coalesce((SELECT i.phase<>'uninitialized' FROM ONLY kaname.authority_semantic_identity i WHERE i.singleton),true)) THEN
   PERFORM kaname.authority_protocol_attestation();
   RAISE EXCEPTION 'registration command requires a signed write program' USING ERRCODE='42501';
  END IF;
  RETURN NULL;
 END IF;$change$))),
 ('authority_protocol_row_guard()','31f886d6383f4c3cad7ab15e24094cdd31f4a3e8a35171ad4dea9ce18ec914a7',
  '8203ddb9d6c44eacdc96c360c4ec40fa3e0e8789ea402f538f2b40030b4f5a60',jsonb_build_array(
  jsonb_build_array($change$reconcile_row boolean:=TG_TABLE_NAME IN ('access_binding_target_members','access_binding_emitted_tuples','fga_outbox','relation_fact');$change$,$change$reconcile_row boolean:=TG_TABLE_NAME IN ('access_binding_target_members','access_binding_emitted_tuples','fga_outbox','relation_fact');
 registration_write boolean; registration_command jsonb;$change$),
  jsonb_build_array($change$ IF proof IS NOT NULL AND proof->>'mode'<>'global' THEN$change$,$change$ -- A scoped attestation establishes locking, but a registration write must
 -- also have a current manifest. The non-Resource mirror producers below
 -- check the exact approved OLD/NEW from their owner-private sequence.
 -- A transaction snapshot taken before preparation cannot reopen unsigned writes.
 IF TG_TABLE_SCHEMA='kaname'
 AND TG_TABLE_NAME IN ('resource_mirror','resource_parent_edge','resource_registration_scope','producer_source_receipt',
  'resource_registration_pointer','resource_registration_retirement')
 AND NOT (session_user=current_user AND current_setting('role') IN ('none',session_user))
  AND (current_setting('transaction_isolation') IN ('repeatable read','serializable')
   OR coalesce((SELECT i.phase<>'uninitialized' FROM ONLY kaname.authority_semantic_identity i WHERE i.singleton),true)) THEN
  IF TG_TABLE_NAME='resource_mirror' AND TG_OP='UPDATE'
   AND proof->>'consumer_profile'='full' AND proof->>'consumer_finalized'='true' THEN
   -- The Role root check is also used by the access-label and freshness guards.
   IF proof->>'kind'='role' THEN
    registration_write:=kaname._authority_role_move_root_trigger_v1(
     TG_RELID,to_jsonb(OLD),to_jsonb(NEW),OLD.xmin::text,OLD.ctid::text) IS NOT NULL;
   ELSIF proof->>'kind'='resource' AND OLD.access_labels IS DISTINCT FROM NEW.access_labels THEN
    registration_command:=kaname._authority_metadata_mirror_command_v1()#>'{frozen,mirror_command}';
    registration_write:=registration_command IS NOT NULL
     AND registration_command->'old'=to_jsonb(OLD) AND registration_command->'new'=to_jsonb(NEW)
     AND registration_command#>>'{physical,xmin}'=OLD.xmin::text
     AND registration_command#>>'{physical,ctid}'=OLD.ctid::text;
   ELSIF proof->>'kind'='resource' AND OLD.labels IS DISTINCT FROM NEW.labels THEN
    metadata_program:=kaname._authority_metadata_mirror_ordinary_command_v1();
    registration_command:=metadata_program#>'{frozen,ordinary_command,root}';
    registration_write:=metadata_program#>>'{frozen,phase}'='applying'
     AND registration_command->'old'=to_jsonb(OLD) AND registration_command->'new'=to_jsonb(NEW)
     AND registration_command#>>'{identity,mirror,0}'=OLD.xmin::text
     AND registration_command#>>'{identity,mirror,1}'=OLD.ctid::text;
   END IF;
  END IF;
  IF registration_write IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'registration storage requires a signed write program' USING ERRCODE='42501';
  END IF;
 END IF;
 IF proof IS NOT NULL AND proof->>'mode'<>'global' THEN$change$))),
 ('authority_protocol_statement_guard()','7608e2d0a1b1ce2bb11182a349150e5369e2bd97c5fb8abc3da84b3d2e0c229a',
  '045e79b520dac37f179f133a8f93bca7d29dd0e29a38db5dea469c8327d071e7',jsonb_build_array(
  jsonb_build_array($change$ -- В NULL-ветке producer выполнены только private consumer reads;$change$,$change$ IF TG_OP='TRUNCATE' AND TG_TABLE_SCHEMA='kaname'
 AND TG_TABLE_NAME IN ('resource_mirror','resource_parent_edge','resource_registration_scope','producer_source_receipt',
  'resource_registration_pointer','resource_registration_retirement')
 AND NOT (session_user=current_user AND current_setting('role') IN ('none',session_user))
  AND (current_setting('transaction_isolation') IN ('repeatable read','serializable')
   OR coalesce((SELECT i.phase<>'uninitialized' FROM ONLY kaname.authority_semantic_identity i WHERE i.singleton),true)) THEN
  RAISE EXCEPTION 'registration storage requires a signed write program' USING ERRCODE='42501';
 END IF;
 -- В NULL-ветке producer выполнены только private consumer reads;$change$))),
 ('_authority_crud_storage_v3()','b7933988bf5f583e2b70deb507b5901fa5b32efae4d4e1a34013207939552a09',
  '45fc401c648d745f1d55630cb641de6044a42a7eeef2c47f91cb8aea6a12575e',jsonb_build_array(
  jsonb_build_array($change$a25e9040ececc5c5312410cf0212b25f35e4a9e1ee22f1ff7dc4386f47772f52$change$,$change$210edfbfd20748e3c006b5b6b800626cd230dc169bbf873bd73ac9d1089b5135$change$),
  jsonb_build_array($change$7608e2d0a1b1ce2bb11182a349150e5369e2bd97c5fb8abc3da84b3d2e0c229a$change$,$change$045e79b520dac37f179f133a8f93bca7d29dd0e29a38db5dea469c8327d071e7$change$))),
 ('_authority_full_contract_storage_v3()','7bf77be1b69d86af51047fdc9be0c7eaa84e51937ac7e063ab92157b5db62ae1',
  '8554f1bb29c0c7ede7a07ee64cce142cc7c80451819640e4e534ee7ff07afa79',jsonb_build_array(
  jsonb_build_array($change$31f886d6383f4c3cad7ab15e24094cdd31f4a3e8a35171ad4dea9ce18ec914a7$change$,$change$8203ddb9d6c44eacdc96c360c4ec40fa3e0e8789ea402f538f2b40030b4f5a60$change$),
  jsonb_build_array($change$7608e2d0a1b1ce2bb11182a349150e5369e2bd97c5fb8abc3da84b3d2e0c229a$change$,$change$045e79b520dac37f179f133a8f93bca7d29dd0e29a38db5dea469c8327d071e7$change$),
  jsonb_build_array($change$b7933988bf5f583e2b70deb507b5901fa5b32efae4d4e1a34013207939552a09$change$,$change$45fc401c648d745f1d55630cb641de6044a42a7eeef2c47f91cb8aea6a12575e$change$))),
 ('authority_metadata_service_account_access_label_ready_v1()','17637c012fe75dbb215825dd6be7084eb112ef9be95370e8a591c63d65cd5bae',
  'd676ccf2db456626e1b8911433f446c1101c932e582e6c46967929157416a3b7',jsonb_build_array(
  jsonb_build_array($change$31f886d6383f4c3cad7ab15e24094cdd31f4a3e8a35171ad4dea9ce18ec914a7$change$,$change$8203ddb9d6c44eacdc96c360c4ec40fa3e0e8789ea402f538f2b40030b4f5a60$change$),
  jsonb_build_array($change$b7933988bf5f583e2b70deb507b5901fa5b32efae4d4e1a34013207939552a09$change$,$change$45fc401c648d745f1d55630cb641de6044a42a7eeef2c47f91cb8aea6a12575e$change$),
  jsonb_build_array($change$7bf77be1b69d86af51047fdc9be0c7eaa84e51937ac7e063ab92157b5db62ae1$change$,$change$8554f1bb29c0c7ede7a07ee64cce142cc7c80451819640e4e534ee7ff07afa79$change$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)','fb9ce1bdcef4e3edd376a463fc40b6a59dad987cf07ec5e085d455de8114ce53',
  'f0d7d6421512682c69f32a81f075bb04ed09e2a6c251262b63cd92c9ccc16bbf',jsonb_build_array(
  jsonb_build_array($change$7bf77be1b69d86af51047fdc9be0c7eaa84e51937ac7e063ab92157b5db62ae1$change$,$change$8554f1bb29c0c7ede7a07ee64cce142cc7c80451819640e4e534ee7ff07afa79$change$))),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)','6442783abace9a2f9d045abea423a5b41baa77ba9d12b62da5ef688a58aedd24',
  'e96abd7363e52e3a260a7c866876d9c0bd92eda926e8f4296060df38ed024379',jsonb_build_array(
  jsonb_build_array($change$fb9ce1bdcef4e3edd376a463fc40b6a59dad987cf07ec5e085d455de8114ce53$change$,$change$f0d7d6421512682c69f32a81f075bb04ed09e2a6c251262b63cd92c9ccc16bbf$change$)))
 ) AS expected(signature,prior,installed,changes) LOOP
  target:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
  FROM pg_catalog.pg_proc p WHERE p.oid=target AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior THEN
   RAISE EXCEPTION 'registration write predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR change IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
   IF length(change->>0)=0 OR length(body)-length(replace(body,change->>0,''))<>length(change->>0) THEN
    RAISE EXCEPTION 'registration write replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,change->>0,change->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR length(definition)-length(replace(definition,marker||original||marker,''))<>length(marker||original||marker)
   OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'registration write replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(body));
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=target)
   IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'registration write installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'registration write storage graph differs' USING ERRCODE='55000';
 END IF;
END;
$registration_storage$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registration_storage$
DECLARE item record; target regprocedure; original text; body text; definition text; marker text; change jsonb;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'registration write storage predecessor differs' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('authority_resource_registration_command_values_v2(jsonb)','210edfbfd20748e3c006b5b6b800626cd230dc169bbf873bd73ac9d1089b5135',
  'a25e9040ececc5c5312410cf0212b25f35e4a9e1ee22f1ff7dc4386f47772f52',jsonb_build_array(
  jsonb_build_array($change$ manifest:=kaname._authority_producer_resource_v2();
 IF manifest IS NULL THEN
  -- The owner can provision data before a writer is available. A protected
  -- runtime may only invoke the physical view as the signed mirror step.
  IF NOT (session_user=current_user AND current_setting('role') IN ('none',session_user))
  AND (current_setting('transaction_isolation') IN ('repeatable read','serializable')
   OR coalesce((SELECT i.phase<>'uninitialized' FROM ONLY kaname.authority_semantic_identity i WHERE i.singleton),true)) THEN
   PERFORM kaname.authority_protocol_attestation();
   RAISE EXCEPTION 'registration command requires a signed write program' USING ERRCODE='42501';
  END IF;
  RETURN NULL;
 END IF;$change$,$change$ manifest:=kaname._authority_producer_resource_v2();IF manifest IS NULL THEN RETURN NULL;END IF;$change$))),
 ('authority_protocol_row_guard()','8203ddb9d6c44eacdc96c360c4ec40fa3e0e8789ea402f538f2b40030b4f5a60',
  '31f886d6383f4c3cad7ab15e24094cdd31f4a3e8a35171ad4dea9ce18ec914a7',jsonb_build_array(
  jsonb_build_array($change$ -- A scoped attestation establishes locking, but a registration write must
 -- also have a current manifest. The non-Resource mirror producers below
 -- check the exact approved OLD/NEW from their owner-private sequence.
 -- A transaction snapshot taken before preparation cannot reopen unsigned writes.
 IF TG_TABLE_SCHEMA='kaname'
 AND TG_TABLE_NAME IN ('resource_mirror','resource_parent_edge','resource_registration_scope','producer_source_receipt',
  'resource_registration_pointer','resource_registration_retirement')
 AND NOT (session_user=current_user AND current_setting('role') IN ('none',session_user))
  AND (current_setting('transaction_isolation') IN ('repeatable read','serializable')
   OR coalesce((SELECT i.phase<>'uninitialized' FROM ONLY kaname.authority_semantic_identity i WHERE i.singleton),true)) THEN
  IF TG_TABLE_NAME='resource_mirror' AND TG_OP='UPDATE'
   AND proof->>'consumer_profile'='full' AND proof->>'consumer_finalized'='true' THEN
   -- The Role root check is also used by the access-label and freshness guards.
   IF proof->>'kind'='role' THEN
    registration_write:=kaname._authority_role_move_root_trigger_v1(
     TG_RELID,to_jsonb(OLD),to_jsonb(NEW),OLD.xmin::text,OLD.ctid::text) IS NOT NULL;
   ELSIF proof->>'kind'='resource' AND OLD.access_labels IS DISTINCT FROM NEW.access_labels THEN
    registration_command:=kaname._authority_metadata_mirror_command_v1()#>'{frozen,mirror_command}';
    registration_write:=registration_command IS NOT NULL
     AND registration_command->'old'=to_jsonb(OLD) AND registration_command->'new'=to_jsonb(NEW)
     AND registration_command#>>'{physical,xmin}'=OLD.xmin::text
     AND registration_command#>>'{physical,ctid}'=OLD.ctid::text;
   ELSIF proof->>'kind'='resource' AND OLD.labels IS DISTINCT FROM NEW.labels THEN
    metadata_program:=kaname._authority_metadata_mirror_ordinary_command_v1();
    registration_command:=metadata_program#>'{frozen,ordinary_command,root}';
    registration_write:=metadata_program#>>'{frozen,phase}'='applying'
     AND registration_command->'old'=to_jsonb(OLD) AND registration_command->'new'=to_jsonb(NEW)
     AND registration_command#>>'{identity,mirror,0}'=OLD.xmin::text
     AND registration_command#>>'{identity,mirror,1}'=OLD.ctid::text;
   END IF;
  END IF;
  IF registration_write IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'registration storage requires a signed write program' USING ERRCODE='42501';
  END IF;
 END IF;
 IF proof IS NOT NULL AND proof->>'mode'<>'global' THEN$change$,$change$ IF proof IS NOT NULL AND proof->>'mode'<>'global' THEN$change$),
  jsonb_build_array($change$reconcile_row boolean:=TG_TABLE_NAME IN ('access_binding_target_members','access_binding_emitted_tuples','fga_outbox','relation_fact');
 registration_write boolean; registration_command jsonb;$change$,$change$reconcile_row boolean:=TG_TABLE_NAME IN ('access_binding_target_members','access_binding_emitted_tuples','fga_outbox','relation_fact');$change$))),
 ('authority_protocol_statement_guard()','045e79b520dac37f179f133a8f93bca7d29dd0e29a38db5dea469c8327d071e7',
  '7608e2d0a1b1ce2bb11182a349150e5369e2bd97c5fb8abc3da84b3d2e0c229a',jsonb_build_array(
  jsonb_build_array($change$ IF TG_OP='TRUNCATE' AND TG_TABLE_SCHEMA='kaname'
 AND TG_TABLE_NAME IN ('resource_mirror','resource_parent_edge','resource_registration_scope','producer_source_receipt',
  'resource_registration_pointer','resource_registration_retirement')
 AND NOT (session_user=current_user AND current_setting('role') IN ('none',session_user))
  AND (current_setting('transaction_isolation') IN ('repeatable read','serializable')
   OR coalesce((SELECT i.phase<>'uninitialized' FROM ONLY kaname.authority_semantic_identity i WHERE i.singleton),true)) THEN
  RAISE EXCEPTION 'registration storage requires a signed write program' USING ERRCODE='42501';
 END IF;
 -- В NULL-ветке producer выполнены только private consumer reads;$change$,$change$ -- В NULL-ветке producer выполнены только private consumer reads;$change$))),
 ('_authority_crud_storage_v3()','45fc401c648d745f1d55630cb641de6044a42a7eeef2c47f91cb8aea6a12575e',
  'b7933988bf5f583e2b70deb507b5901fa5b32efae4d4e1a34013207939552a09',jsonb_build_array(
  jsonb_build_array($change$045e79b520dac37f179f133a8f93bca7d29dd0e29a38db5dea469c8327d071e7$change$,$change$7608e2d0a1b1ce2bb11182a349150e5369e2bd97c5fb8abc3da84b3d2e0c229a$change$),
  jsonb_build_array($change$210edfbfd20748e3c006b5b6b800626cd230dc169bbf873bd73ac9d1089b5135$change$,$change$a25e9040ececc5c5312410cf0212b25f35e4a9e1ee22f1ff7dc4386f47772f52$change$))),
 ('_authority_full_contract_storage_v3()','8554f1bb29c0c7ede7a07ee64cce142cc7c80451819640e4e534ee7ff07afa79',
  '7bf77be1b69d86af51047fdc9be0c7eaa84e51937ac7e063ab92157b5db62ae1',jsonb_build_array(
  jsonb_build_array($change$45fc401c648d745f1d55630cb641de6044a42a7eeef2c47f91cb8aea6a12575e$change$,$change$b7933988bf5f583e2b70deb507b5901fa5b32efae4d4e1a34013207939552a09$change$),
  jsonb_build_array($change$045e79b520dac37f179f133a8f93bca7d29dd0e29a38db5dea469c8327d071e7$change$,$change$7608e2d0a1b1ce2bb11182a349150e5369e2bd97c5fb8abc3da84b3d2e0c229a$change$),
  jsonb_build_array($change$8203ddb9d6c44eacdc96c360c4ec40fa3e0e8789ea402f538f2b40030b4f5a60$change$,$change$31f886d6383f4c3cad7ab15e24094cdd31f4a3e8a35171ad4dea9ce18ec914a7$change$))),
 ('authority_metadata_service_account_access_label_ready_v1()','d676ccf2db456626e1b8911433f446c1101c932e582e6c46967929157416a3b7',
  '17637c012fe75dbb215825dd6be7084eb112ef9be95370e8a591c63d65cd5bae',jsonb_build_array(
  jsonb_build_array($change$8554f1bb29c0c7ede7a07ee64cce142cc7c80451819640e4e534ee7ff07afa79$change$,$change$7bf77be1b69d86af51047fdc9be0c7eaa84e51937ac7e063ab92157b5db62ae1$change$),
  jsonb_build_array($change$45fc401c648d745f1d55630cb641de6044a42a7eeef2c47f91cb8aea6a12575e$change$,$change$b7933988bf5f583e2b70deb507b5901fa5b32efae4d4e1a34013207939552a09$change$),
  jsonb_build_array($change$8203ddb9d6c44eacdc96c360c4ec40fa3e0e8789ea402f538f2b40030b4f5a60$change$,$change$31f886d6383f4c3cad7ab15e24094cdd31f4a3e8a35171ad4dea9ce18ec914a7$change$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)','f0d7d6421512682c69f32a81f075bb04ed09e2a6c251262b63cd92c9ccc16bbf',
  'fb9ce1bdcef4e3edd376a463fc40b6a59dad987cf07ec5e085d455de8114ce53',jsonb_build_array(
  jsonb_build_array($change$8554f1bb29c0c7ede7a07ee64cce142cc7c80451819640e4e534ee7ff07afa79$change$,$change$7bf77be1b69d86af51047fdc9be0c7eaa84e51937ac7e063ab92157b5db62ae1$change$))),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)','e96abd7363e52e3a260a7c866876d9c0bd92eda926e8f4296060df38ed024379',
  '6442783abace9a2f9d045abea423a5b41baa77ba9d12b62da5ef688a58aedd24',jsonb_build_array(
  jsonb_build_array($change$f0d7d6421512682c69f32a81f075bb04ed09e2a6c251262b63cd92c9ccc16bbf$change$,$change$fb9ce1bdcef4e3edd376a463fc40b6a59dad987cf07ec5e085d455de8114ce53$change$)))
 ) AS expected(signature,prior,installed,changes) LOOP
  target:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
  FROM pg_catalog.pg_proc p WHERE p.oid=target AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior THEN
   RAISE EXCEPTION 'registration write predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR change IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
   IF length(change->>0)=0 OR length(body)-length(replace(body,change->>0,''))<>length(change->>0) THEN
    RAISE EXCEPTION 'registration write replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,change->>0,change->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR length(definition)-length(replace(definition,marker||original||marker,''))<>length(marker||original||marker)
   OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'registration write replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(body));
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=target)
   IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'registration write installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'registration write storage graph differs' USING ERRCODE='55000';
 END IF;
END;
$registration_storage$;
-- +goose StatementEnd
