-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
-- The signed FULL SOURCE compiler emits two Role images for one withdrawal
-- command. Only the required AFTER image reserves and consumes a journal slot.
-- Keep both images in the physical manifest, and preserve the Gen1 receipt.
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE item record;edit jsonb;fn regprocedure;before_body text;after_body text;definition text;marker text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'FULL Role withdrawal requires intact storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('_authority_resource_registration_sequence_prepare_v3(jsonb,integer,integer)',
 '851d9e5fca1d2f7dc8a03c2fcfc62da5e9db60590a3f8a4b2e4fa71bc8733902',
 '975156aaca52141691a945ecd187c03c32f8880ae869ec3d8bda24d2791086ef',jsonb_build_array(
  jsonb_build_array($old$BEGIN
$old$,$new$ proof jsonb;role_command jsonb;after_image jsonb;image_ordinal integer;
 physical_images jsonb:=p_body#>'{physical,images}';physical_commands jsonb;
BEGIN
$new$),
  jsonb_build_array($old$ FOR image_value IN SELECT value FROM jsonb_array_elements(p_body#>'{physical,images}') LOOP
$old$,$new$ FOR image_value,image_ordinal IN
  SELECT img.value,img.ordinality FROM jsonb_array_elements(physical_images) WITH ORDINALITY img
 LOOP
$new$),
  jsonb_build_array($old$  -- A withdrawal's optional BEFORE attempt has no AFTER journal obligation.
  IF image_value->>'table'='roles' AND image_value->>'operation'='UPDATE'
   AND image_value->'required'='false'::jsonb
   AND image_value#>'{new,is_system}'='null'::jsonb AND image_value#>'{new,owner_module_live}'='null'::jsonb
   AND kaname._authority_unregister_role_runtime_v1(kaname.authority_protocol_attestation(),false)
   AND kaname._authority_unregister_role_order_storage_v1(false) IS NOT NULL THEN CONTINUE; END IF;
$old$,$new$  -- The optional BEFORE attempt has no journal slot. Its required AFTER
  -- partner keeps its position and goes through the normal journal consumer.
  IF image_value->>'table'='roles' AND image_value->>'operation'='UPDATE'
   AND image_value->'required'='false'::jsonb
   AND image_value#>'{new,is_system}'='null'::jsonb AND image_value#>'{new,owner_module_live}'='null'::jsonb THEN
   IF proof IS NULL THEN proof:=kaname.authority_protocol_attestation();END IF;
   IF kaname._authority_unregister_role_runtime_v1(proof,false)
    AND kaname._authority_unregister_role_order_storage_v1(false) IS NOT NULL THEN CONTINUE;END IF;
   IF p_action=2 AND proof->>'writer_contract'='2' AND proof->>'kind'='resource'
    AND proof->>'purpose'='participant' AND proof->>'consumer_abi'='2'
    AND proof->>'consumer_profile'='resource_source_pending' AND proof->'consumer_finalized'='false'::jsonb
    AND jsonb_typeof(image_value->'command')='number' AND image_value->>'command' ~ '^[1-9][0-9]{0,5}$' THEN
    IF physical_commands IS NULL THEN physical_commands:=p_body#>'{physical,commands}';END IF;
    role_command:=physical_commands->((image_value->>'command')::integer-1);
    after_image:=physical_images->image_ordinal;
    IF role_command->>'kind'='withdrawal_role' AND role_command->'operations'='{"roles":["UPDATE"]}'::jsonb
     AND jsonb_typeof(role_command->'before')='object' AND jsonb_typeof(role_command->'row')='object'
     AND role_command->'before'<>role_command->'row'
     AND image_value->'old'=role_command->'before'
     AND image_value->'new'=((role_command->'row')||jsonb_build_object('is_system',NULL,'owner_module_live',NULL))
     AND after_image=(image_value||jsonb_build_object('required',true,'new',role_command->'row'))
     AND role_command->'images'=jsonb_build_array(image_value-'command',after_image-'command') THEN
     CONTINUE;
    END IF;
   END IF;
  END IF;
$new$)
 )),
 ('_authority_resource_registration_sequence_final_v3(jsonb,timestamptz)',
 '817f58544228e4255ed4da5493081219aa412e01d5d1136c7984f25370c57d5c',
 '742852cff46b9ea1acb1d6b5dd94b4d7a2a0472da76a2abaceb6df12d6349fb0',jsonb_build_array(
  jsonb_build_array($old$BEGIN
$old$,$new$ proof jsonb;role_command jsonb;after_image jsonb;image_ordinal integer;
 physical_images jsonb:=p_body#>'{physical,images}';physical_commands jsonb;
BEGIN
$new$),
  jsonb_build_array($old$ FOR image_value IN SELECT value FROM jsonb_array_elements(p_body#>'{physical,images}') LOOP
$old$,$new$ FOR image_value,image_ordinal IN
  SELECT img.value,img.ordinality FROM jsonb_array_elements(physical_images) WITH ORDINALITY img
 LOOP
$new$),
  jsonb_build_array($old$  -- A withdrawal's optional BEFORE attempt has no AFTER journal obligation.
  IF image_value->>'table'='roles' AND image_value->>'operation'='UPDATE'
   AND image_value->'required'='false'::jsonb
   AND image_value#>'{new,is_system}'='null'::jsonb AND image_value#>'{new,owner_module_live}'='null'::jsonb
   AND kaname._authority_unregister_role_runtime_v1(kaname.authority_protocol_attestation(),false)
   AND kaname._authority_unregister_role_order_storage_v1(false) IS NOT NULL THEN CONTINUE; END IF;
$old$,$new$  -- The optional BEFORE attempt has no journal slot. Its required AFTER
  -- partner keeps its position and goes through the normal journal consumer.
  IF image_value->>'table'='roles' AND image_value->>'operation'='UPDATE'
   AND image_value->'required'='false'::jsonb
   AND image_value#>'{new,is_system}'='null'::jsonb AND image_value#>'{new,owner_module_live}'='null'::jsonb THEN
   IF proof IS NULL THEN proof:=kaname.authority_protocol_attestation();END IF;
   IF kaname._authority_unregister_role_runtime_v1(proof,false)
    AND kaname._authority_unregister_role_order_storage_v1(false) IS NOT NULL THEN CONTINUE;END IF;
   IF program#>'{frozen,action}'='2'::jsonb AND proof->>'writer_contract'='2' AND proof->>'kind'='resource'
    AND proof->>'purpose'='participant' AND proof->>'consumer_abi'='2'
    AND proof->>'consumer_profile'='resource_source_pending' AND proof->'consumer_finalized'='false'::jsonb
    AND jsonb_typeof(image_value->'command')='number' AND image_value->>'command' ~ '^[1-9][0-9]{0,5}$' THEN
    IF physical_commands IS NULL THEN physical_commands:=p_body#>'{physical,commands}';END IF;
    role_command:=physical_commands->((image_value->>'command')::integer-1);
    after_image:=physical_images->image_ordinal;
    IF role_command->>'kind'='withdrawal_role' AND role_command->'operations'='{"roles":["UPDATE"]}'::jsonb
     AND jsonb_typeof(role_command->'before')='object' AND jsonb_typeof(role_command->'row')='object'
     AND role_command->'before'<>role_command->'row'
     AND image_value->'old'=role_command->'before'
     AND image_value->'new'=((role_command->'row')||jsonb_build_object('is_system',NULL,'owner_module_live',NULL))
     AND after_image=(image_value||jsonb_build_object('required',true,'new',role_command->'row'))
     AND role_command->'images'=jsonb_build_array(image_value-'command',after_image-'command') THEN
     CONTINUE;
    END IF;
   END IF;
  END IF;
$new$)
 )),
 ('_authority_crud_storage_v3()',
 '18342f0e9a00439c083855f7b098e5f052b9e70a04caf7985f758f0c420c246f',
 'fa99f36790b646a63033f0edffbec4c6426552ddbf15a7d2f429f2f48a27a55b',$changes$[["851d9e5fca1d2f7dc8a03c2fcfc62da5e9db60590a3f8a4b2e4fa71bc8733902", "975156aaca52141691a945ecd187c03c32f8880ae869ec3d8bda24d2791086ef"], ["817f58544228e4255ed4da5493081219aa412e01d5d1136c7984f25370c57d5c", "742852cff46b9ea1acb1d6b5dd94b4d7a2a0472da76a2abaceb6df12d6349fb0"]]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
 '609aee59561edc104a2eac0d8b243f53139ba169a2e9692fbf0e1e5e9f34acd3',
 '46feb5b767c08cc80b6a63721fa2adf292a2b04fd73875e222e58cb43cbd8379',$changes$[["18342f0e9a00439c083855f7b098e5f052b9e70a04caf7985f758f0c420c246f", "fa99f36790b646a63033f0edffbec4c6426552ddbf15a7d2f429f2f48a27a55b"]]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
 '73fdbbb0ea9561188d74425566126d404713c9413ef15dea7e251da3ac581a87',
 '86ce472ae074178aa268ef18d5807810265586df1ff640c6293bac09a421ad30',$changes$[["18342f0e9a00439c083855f7b098e5f052b9e70a04caf7985f758f0c420c246f", "fa99f36790b646a63033f0edffbec4c6426552ddbf15a7d2f429f2f48a27a55b"], ["609aee59561edc104a2eac0d8b243f53139ba169a2e9692fbf0e1e5e9f34acd3", "46feb5b767c08cc80b6a63721fa2adf292a2b04fd73875e222e58cb43cbd8379"]]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
 '115e996106ac2fe187a140c4b1e4df135d71c62e2a485809e9bfa14cf40f6e0e',
 '7cb5966190f8ec12052b1b902648dd34a78846a84999f5c93b39770ab3cd766e',$changes$[["609aee59561edc104a2eac0d8b243f53139ba169a2e9692fbf0e1e5e9f34acd3", "46feb5b767c08cc80b6a63721fa2adf292a2b04fd73875e222e58cb43cbd8379"]]$changes$::jsonb),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
 '8d3ecc9ad6e83d43a66d66107fa0c7aaf02612aa5c3ceff5ebdc97286543c34f',
 'cb7c0212c33473bab579a1f9a11fe8abc53a016e6ba290f4609f693fd3305fc9',$changes$[["115e996106ac2fe187a140c4b1e4df135d71c62e2a485809e9bfa14cf40f6e0e", "7cb5966190f8ec12052b1b902648dd34a78846a84999f5c93b39770ab3cd766e"]]$changes$::jsonb)
 ) AS expected(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
  OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'FULL Role withdrawal predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(after_body)-octet_length(replace(after_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'FULL Role withdrawal replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||before_body||marker)=0
  OR encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'FULL Role withdrawal body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
     IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'FULL Role withdrawal installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'FULL Role withdrawal storage seal failed' USING ERRCODE='55000';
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
DECLARE item record;edit jsonb;fn regprocedure;before_body text;after_body text;definition text;marker text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'FULL Role withdrawal requires intact storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
 'cb7c0212c33473bab579a1f9a11fe8abc53a016e6ba290f4609f693fd3305fc9',
 '8d3ecc9ad6e83d43a66d66107fa0c7aaf02612aa5c3ceff5ebdc97286543c34f',$changes$[["7cb5966190f8ec12052b1b902648dd34a78846a84999f5c93b39770ab3cd766e", "115e996106ac2fe187a140c4b1e4df135d71c62e2a485809e9bfa14cf40f6e0e"]]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
 '7cb5966190f8ec12052b1b902648dd34a78846a84999f5c93b39770ab3cd766e',
 '115e996106ac2fe187a140c4b1e4df135d71c62e2a485809e9bfa14cf40f6e0e',$changes$[["46feb5b767c08cc80b6a63721fa2adf292a2b04fd73875e222e58cb43cbd8379", "609aee59561edc104a2eac0d8b243f53139ba169a2e9692fbf0e1e5e9f34acd3"]]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
 '86ce472ae074178aa268ef18d5807810265586df1ff640c6293bac09a421ad30',
 '73fdbbb0ea9561188d74425566126d404713c9413ef15dea7e251da3ac581a87',$changes$[["46feb5b767c08cc80b6a63721fa2adf292a2b04fd73875e222e58cb43cbd8379", "609aee59561edc104a2eac0d8b243f53139ba169a2e9692fbf0e1e5e9f34acd3"], ["fa99f36790b646a63033f0edffbec4c6426552ddbf15a7d2f429f2f48a27a55b", "18342f0e9a00439c083855f7b098e5f052b9e70a04caf7985f758f0c420c246f"]]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
 '46feb5b767c08cc80b6a63721fa2adf292a2b04fd73875e222e58cb43cbd8379',
 '609aee59561edc104a2eac0d8b243f53139ba169a2e9692fbf0e1e5e9f34acd3',$changes$[["fa99f36790b646a63033f0edffbec4c6426552ddbf15a7d2f429f2f48a27a55b", "18342f0e9a00439c083855f7b098e5f052b9e70a04caf7985f758f0c420c246f"]]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
 'fa99f36790b646a63033f0edffbec4c6426552ddbf15a7d2f429f2f48a27a55b',
 '18342f0e9a00439c083855f7b098e5f052b9e70a04caf7985f758f0c420c246f',$changes$[["742852cff46b9ea1acb1d6b5dd94b4d7a2a0472da76a2abaceb6df12d6349fb0", "817f58544228e4255ed4da5493081219aa412e01d5d1136c7984f25370c57d5c"], ["975156aaca52141691a945ecd187c03c32f8880ae869ec3d8bda24d2791086ef", "851d9e5fca1d2f7dc8a03c2fcfc62da5e9db60590a3f8a4b2e4fa71bc8733902"]]$changes$::jsonb),
 ('_authority_resource_registration_sequence_final_v3(jsonb,timestamptz)',
 '742852cff46b9ea1acb1d6b5dd94b4d7a2a0472da76a2abaceb6df12d6349fb0',
 '817f58544228e4255ed4da5493081219aa412e01d5d1136c7984f25370c57d5c',jsonb_build_array(
  jsonb_build_array($old$  -- The optional BEFORE attempt has no journal slot. Its required AFTER
  -- partner keeps its position and goes through the normal journal consumer.
  IF image_value->>'table'='roles' AND image_value->>'operation'='UPDATE'
   AND image_value->'required'='false'::jsonb
   AND image_value#>'{new,is_system}'='null'::jsonb AND image_value#>'{new,owner_module_live}'='null'::jsonb THEN
   IF proof IS NULL THEN proof:=kaname.authority_protocol_attestation();END IF;
   IF kaname._authority_unregister_role_runtime_v1(proof,false)
    AND kaname._authority_unregister_role_order_storage_v1(false) IS NOT NULL THEN CONTINUE;END IF;
   IF program#>'{frozen,action}'='2'::jsonb AND proof->>'writer_contract'='2' AND proof->>'kind'='resource'
    AND proof->>'purpose'='participant' AND proof->>'consumer_abi'='2'
    AND proof->>'consumer_profile'='resource_source_pending' AND proof->'consumer_finalized'='false'::jsonb
    AND jsonb_typeof(image_value->'command')='number' AND image_value->>'command' ~ '^[1-9][0-9]{0,5}$' THEN
    IF physical_commands IS NULL THEN physical_commands:=p_body#>'{physical,commands}';END IF;
    role_command:=physical_commands->((image_value->>'command')::integer-1);
    after_image:=physical_images->image_ordinal;
    IF role_command->>'kind'='withdrawal_role' AND role_command->'operations'='{"roles":["UPDATE"]}'::jsonb
     AND jsonb_typeof(role_command->'before')='object' AND jsonb_typeof(role_command->'row')='object'
     AND role_command->'before'<>role_command->'row'
     AND image_value->'old'=role_command->'before'
     AND image_value->'new'=((role_command->'row')||jsonb_build_object('is_system',NULL,'owner_module_live',NULL))
     AND after_image=(image_value||jsonb_build_object('required',true,'new',role_command->'row'))
     AND role_command->'images'=jsonb_build_array(image_value-'command',after_image-'command') THEN
     CONTINUE;
    END IF;
   END IF;
  END IF;
$old$,$new$  -- A withdrawal's optional BEFORE attempt has no AFTER journal obligation.
  IF image_value->>'table'='roles' AND image_value->>'operation'='UPDATE'
   AND image_value->'required'='false'::jsonb
   AND image_value#>'{new,is_system}'='null'::jsonb AND image_value#>'{new,owner_module_live}'='null'::jsonb
   AND kaname._authority_unregister_role_runtime_v1(kaname.authority_protocol_attestation(),false)
   AND kaname._authority_unregister_role_order_storage_v1(false) IS NOT NULL THEN CONTINUE; END IF;
$new$),
  jsonb_build_array($old$ FOR image_value,image_ordinal IN
  SELECT img.value,img.ordinality FROM jsonb_array_elements(physical_images) WITH ORDINALITY img
 LOOP
$old$,$new$ FOR image_value IN SELECT value FROM jsonb_array_elements(p_body#>'{physical,images}') LOOP
$new$),
  jsonb_build_array($old$ proof jsonb;role_command jsonb;after_image jsonb;image_ordinal integer;
 physical_images jsonb:=p_body#>'{physical,images}';physical_commands jsonb;
BEGIN
$old$,$new$BEGIN
$new$)
 )),
 ('_authority_resource_registration_sequence_prepare_v3(jsonb,integer,integer)',
 '975156aaca52141691a945ecd187c03c32f8880ae869ec3d8bda24d2791086ef',
 '851d9e5fca1d2f7dc8a03c2fcfc62da5e9db60590a3f8a4b2e4fa71bc8733902',jsonb_build_array(
  jsonb_build_array($old$  -- The optional BEFORE attempt has no journal slot. Its required AFTER
  -- partner keeps its position and goes through the normal journal consumer.
  IF image_value->>'table'='roles' AND image_value->>'operation'='UPDATE'
   AND image_value->'required'='false'::jsonb
   AND image_value#>'{new,is_system}'='null'::jsonb AND image_value#>'{new,owner_module_live}'='null'::jsonb THEN
   IF proof IS NULL THEN proof:=kaname.authority_protocol_attestation();END IF;
   IF kaname._authority_unregister_role_runtime_v1(proof,false)
    AND kaname._authority_unregister_role_order_storage_v1(false) IS NOT NULL THEN CONTINUE;END IF;
   IF p_action=2 AND proof->>'writer_contract'='2' AND proof->>'kind'='resource'
    AND proof->>'purpose'='participant' AND proof->>'consumer_abi'='2'
    AND proof->>'consumer_profile'='resource_source_pending' AND proof->'consumer_finalized'='false'::jsonb
    AND jsonb_typeof(image_value->'command')='number' AND image_value->>'command' ~ '^[1-9][0-9]{0,5}$' THEN
    IF physical_commands IS NULL THEN physical_commands:=p_body#>'{physical,commands}';END IF;
    role_command:=physical_commands->((image_value->>'command')::integer-1);
    after_image:=physical_images->image_ordinal;
    IF role_command->>'kind'='withdrawal_role' AND role_command->'operations'='{"roles":["UPDATE"]}'::jsonb
     AND jsonb_typeof(role_command->'before')='object' AND jsonb_typeof(role_command->'row')='object'
     AND role_command->'before'<>role_command->'row'
     AND image_value->'old'=role_command->'before'
     AND image_value->'new'=((role_command->'row')||jsonb_build_object('is_system',NULL,'owner_module_live',NULL))
     AND after_image=(image_value||jsonb_build_object('required',true,'new',role_command->'row'))
     AND role_command->'images'=jsonb_build_array(image_value-'command',after_image-'command') THEN
     CONTINUE;
    END IF;
   END IF;
  END IF;
$old$,$new$  -- A withdrawal's optional BEFORE attempt has no AFTER journal obligation.
  IF image_value->>'table'='roles' AND image_value->>'operation'='UPDATE'
   AND image_value->'required'='false'::jsonb
   AND image_value#>'{new,is_system}'='null'::jsonb AND image_value#>'{new,owner_module_live}'='null'::jsonb
   AND kaname._authority_unregister_role_runtime_v1(kaname.authority_protocol_attestation(),false)
   AND kaname._authority_unregister_role_order_storage_v1(false) IS NOT NULL THEN CONTINUE; END IF;
$new$),
  jsonb_build_array($old$ FOR image_value,image_ordinal IN
  SELECT img.value,img.ordinality FROM jsonb_array_elements(physical_images) WITH ORDINALITY img
 LOOP
$old$,$new$ FOR image_value IN SELECT value FROM jsonb_array_elements(p_body#>'{physical,images}') LOOP
$new$),
  jsonb_build_array($old$ proof jsonb;role_command jsonb;after_image jsonb;image_ordinal integer;
 physical_images jsonb:=p_body#>'{physical,images}';physical_commands jsonb;
BEGIN
$old$,$new$BEGIN
$new$)
 ))
 ) AS expected(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
  OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'FULL Role withdrawal predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(after_body)-octet_length(replace(after_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'FULL Role withdrawal replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||before_body||marker)=0
  OR encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'FULL Role withdrawal body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
     IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'FULL Role withdrawal installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'FULL Role withdrawal storage seal failed' USING ERRCODE='55000';
 END IF;
END;
$repin$;
-- +goose StatementEnd
