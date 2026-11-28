-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
-- AFTER STATEMENT epoch processing compares exact transition images by their
-- authority metadata. The required flag belongs to physical row consumption.
-- Reserve Action 2 FGA slots on the clock of their exact physical command:
-- publication uses transaction time and explicit journals use decision time.
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE item record;edit jsonb;fn regprocedure;before_body text;after_body text;definition text;marker text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource withdrawal clock migration requires intact storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('_authority_resource_side_v2(jsonb,text,text,text,jsonb)',
 '09f8a713bf8e2a59ec0051910a49f5df93dec5bc5c776271c2f1a54dbb1eb8f1',
 'a38b14726e06f500616f101649fc89da7be25a3a609a522aa8553cb84ead15b6',$changes$[["metadata:=w-ARRAY['old','new'];", "metadata:=w-ARRAY['old','new','required'];"]]$changes$::jsonb),
 ('_authority_resource_registration_sequence_prepare_v3(jsonb,integer,integer)',
 '975156aaca52141691a945ecd187c03c32f8880ae869ec3d8bda24d2791086ef',
 '17677129bb12159d47169ff7b05abedaa3e2f6b9797b1ff990e66b4749bc31d2',jsonb_build_array(
  jsonb_build_array($old$ physical_images jsonb:=p_body#>'{physical,images}';physical_commands jsonb;
BEGIN
$old$,$new$ physical_images jsonb:=p_body#>'{physical,images}';physical_commands jsonb;
 fga_command jsonb;stamp_value text;
BEGIN
$new$),
  jsonb_build_array($old$ FOR outbox IN SELECT value FROM jsonb_array_elements(p_body#>'{physical,outboxes}') LOOP
  slot:=slot+1;n:=n+1;row_value:=outbox->'row';
  origin:=jsonb_build_object('family','resource.registration','command',outbox->'command','ordinal',n);
  maximum:=maximum||jsonb_build_array(jsonb_build_object('table','fga_outbox','ordinal',slot,'origin',origin,
   'row','{}'::jsonb,'stamp',CASE p_action WHEN 2 THEN 'decision' ELSE 'transaction' END));
$old$,$new$ IF p_action=2 THEN physical_commands:=p_body#>'{physical,commands}';END IF;
 FOR outbox IN SELECT value FROM jsonb_array_elements(p_body#>'{physical,outboxes}') LOOP
  slot:=slot+1;n:=n+1;row_value:=outbox->'row';stamp_value:='transaction';
  IF p_action=2 THEN
   IF jsonb_typeof(physical_commands) IS DISTINCT FROM 'array'
   OR jsonb_typeof(outbox->'command') IS DISTINCT FROM 'number'
   OR coalesce(outbox->>'command','') !~ '^[1-9][0-9]{0,5}$' THEN
    RAISE EXCEPTION 'cleanup FGA slot lacks a physical command ordinal' USING ERRCODE='42501';END IF;
   fga_command:=physical_commands->((outbox->>'command')::integer-1);
   CASE fga_command->>'kind'
    WHEN 'cleanup_publication' THEN
     IF fga_command->'journal' IS DISTINCT FROM row_value THEN
      RAISE EXCEPTION 'cleanup publication FGA slot differs from its command journal' USING ERRCODE='42501';END IF;
    WHEN 'cleanup_journals','withdrawal_journals' THEN stamp_value:='decision';
    ELSE RAISE EXCEPTION 'cleanup FGA slot has an unexpected physical command' USING ERRCODE='42501';
   END CASE;
  END IF;
  origin:=jsonb_build_object('family','resource.registration','command',outbox->'command','ordinal',n);
  maximum:=maximum||jsonb_build_array(jsonb_build_object('table','fga_outbox','ordinal',slot,'origin',origin,
   'row','{}'::jsonb,'stamp',stamp_value));
$new$)
 )),
 ('_authority_resource_registration_sequence_final_v3(jsonb,timestamptz)',
 '742852cff46b9ea1acb1d6b5dd94b4d7a2a0472da76a2abaceb6df12d6349fb0',
 'e14dadb154e77141d7d8b04d892e84b29b1a18baa32997233b0b180de0dfb35c',jsonb_build_array(
  jsonb_build_array($old$ physical_images jsonb:=p_body#>'{physical,images}';physical_commands jsonb;
BEGIN
$old$,$new$ physical_images jsonb:=p_body#>'{physical,images}';physical_commands jsonb;
 slot_clock text;
BEGIN
$new$),
  jsonb_build_array($old$   RAISE EXCEPTION 'registration FGA origin/row/multiplicity changed after maximum' USING ERRCODE='42501';END IF;
  chosen:=chosen||jsonb_build_array(jsonb_build_object('ordinal',expected->'slot','origin',expected->'origin','row',expected->'row'));
$old$,$new$   RAISE EXCEPTION 'registration FGA origin/row/multiplicity changed after maximum' USING ERRCODE='42501';END IF;
  IF program#>'{frozen,action}'='2'::jsonb THEN
   slot_clock:=program->'maximum'->((expected->>'slot')::integer-1)->>'stamp';
   IF slot_clock IS NULL OR slot_clock NOT IN ('transaction','decision')
   OR outbox#>'{row,created_at}' IS DISTINCT FROM to_jsonb(
     CASE slot_clock WHEN 'transaction' THEN transaction_timestamp() ELSE p_at END) THEN
    RAISE EXCEPTION 'cleanup FGA row clock differs from its reserved slot' USING ERRCODE='42501';END IF;
  END IF;
  chosen:=chosen||jsonb_build_array(jsonb_build_object('ordinal',expected->'slot','origin',expected->'origin','row',expected->'row'));
$new$)
 )),
 ('_authority_crud_storage_v3()',
 '01406d7640b7ff03d0c21f0787c5f951c606db006fb8b81571cfc0c060efbd13',
 'e98cf7e70629cbf217499598e6e81563c2ac9e3640af24b293751f90e9be4507',$changes$[["09f8a713bf8e2a59ec0051910a49f5df93dec5bc5c776271c2f1a54dbb1eb8f1", "a38b14726e06f500616f101649fc89da7be25a3a609a522aa8553cb84ead15b6"], ["975156aaca52141691a945ecd187c03c32f8880ae869ec3d8bda24d2791086ef", "17677129bb12159d47169ff7b05abedaa3e2f6b9797b1ff990e66b4749bc31d2"], ["742852cff46b9ea1acb1d6b5dd94b4d7a2a0472da76a2abaceb6df12d6349fb0", "e14dadb154e77141d7d8b04d892e84b29b1a18baa32997233b0b180de0dfb35c"]]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
 '2666a039201a94fb6f5b85e8e83ebadea72271b7a46dd6b67a80fd3b8948b399',
 '76606adb81fe2b24fb39657d1547039756b412375dbfc5fd4557725abf1b017c',$changes$[["01406d7640b7ff03d0c21f0787c5f951c606db006fb8b81571cfc0c060efbd13", "e98cf7e70629cbf217499598e6e81563c2ac9e3640af24b293751f90e9be4507"]]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
 'ce674793dc74a25215270e6215ed0c805d7489462859af42a2001bfd8aaf8edf',
 'f40b3ea12e7aefe9636f01d41dce80d1bd37e9b59cdc13e3d4274eb6ce04e6c4',$changes$[["01406d7640b7ff03d0c21f0787c5f951c606db006fb8b81571cfc0c060efbd13", "e98cf7e70629cbf217499598e6e81563c2ac9e3640af24b293751f90e9be4507"], ["2666a039201a94fb6f5b85e8e83ebadea72271b7a46dd6b67a80fd3b8948b399", "76606adb81fe2b24fb39657d1547039756b412375dbfc5fd4557725abf1b017c"]]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
 '094d8c78bff13e7eca346dfd7b1ab0bcd6a118dd8ff3a677c6e65ba99b8aa5e1',
 '24419262a3c0ad0ed5590a61ce7a47eca2500cea998d34891a7e7f062ca2b2d8',$changes$[["2666a039201a94fb6f5b85e8e83ebadea72271b7a46dd6b67a80fd3b8948b399", "76606adb81fe2b24fb39657d1547039756b412375dbfc5fd4557725abf1b017c"]]$changes$::jsonb),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
 '1253f79d7f09696d171ed3bdcbe6737c955b52d5daa0b4ec43e9097ee796f6b9',
 'eeb084b6de9d3b126dd4159d4396ae0e94bc4abf7c44660391f5a4d6abefaae7',$changes$[["094d8c78bff13e7eca346dfd7b1ab0bcd6a118dd8ff3a677c6e65ba99b8aa5e1", "24419262a3c0ad0ed5590a61ce7a47eca2500cea998d34891a7e7f062ca2b2d8"]]$changes$::jsonb)
 ) AS expected(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
  OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'resource withdrawal clock migration predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(after_body)-octet_length(replace(after_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'resource withdrawal clock migration replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||before_body||marker)=0
  OR encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'resource withdrawal clock migration body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
     IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'resource withdrawal clock migration installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource withdrawal clock migration storage seal failed' USING ERRCODE='55000';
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
  RAISE EXCEPTION 'resource withdrawal clock migration requires intact storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
 'eeb084b6de9d3b126dd4159d4396ae0e94bc4abf7c44660391f5a4d6abefaae7',
 '1253f79d7f09696d171ed3bdcbe6737c955b52d5daa0b4ec43e9097ee796f6b9',$changes$[["24419262a3c0ad0ed5590a61ce7a47eca2500cea998d34891a7e7f062ca2b2d8", "094d8c78bff13e7eca346dfd7b1ab0bcd6a118dd8ff3a677c6e65ba99b8aa5e1"]]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
 '24419262a3c0ad0ed5590a61ce7a47eca2500cea998d34891a7e7f062ca2b2d8',
 '094d8c78bff13e7eca346dfd7b1ab0bcd6a118dd8ff3a677c6e65ba99b8aa5e1',$changes$[["76606adb81fe2b24fb39657d1547039756b412375dbfc5fd4557725abf1b017c", "2666a039201a94fb6f5b85e8e83ebadea72271b7a46dd6b67a80fd3b8948b399"]]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
 'f40b3ea12e7aefe9636f01d41dce80d1bd37e9b59cdc13e3d4274eb6ce04e6c4',
 'ce674793dc74a25215270e6215ed0c805d7489462859af42a2001bfd8aaf8edf',$changes$[["76606adb81fe2b24fb39657d1547039756b412375dbfc5fd4557725abf1b017c", "2666a039201a94fb6f5b85e8e83ebadea72271b7a46dd6b67a80fd3b8948b399"], ["e98cf7e70629cbf217499598e6e81563c2ac9e3640af24b293751f90e9be4507", "01406d7640b7ff03d0c21f0787c5f951c606db006fb8b81571cfc0c060efbd13"]]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
 '76606adb81fe2b24fb39657d1547039756b412375dbfc5fd4557725abf1b017c',
 '2666a039201a94fb6f5b85e8e83ebadea72271b7a46dd6b67a80fd3b8948b399',$changes$[["e98cf7e70629cbf217499598e6e81563c2ac9e3640af24b293751f90e9be4507", "01406d7640b7ff03d0c21f0787c5f951c606db006fb8b81571cfc0c060efbd13"]]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
 'e98cf7e70629cbf217499598e6e81563c2ac9e3640af24b293751f90e9be4507',
 '01406d7640b7ff03d0c21f0787c5f951c606db006fb8b81571cfc0c060efbd13',$changes$[["e14dadb154e77141d7d8b04d892e84b29b1a18baa32997233b0b180de0dfb35c", "742852cff46b9ea1acb1d6b5dd94b4d7a2a0472da76a2abaceb6df12d6349fb0"], ["17677129bb12159d47169ff7b05abedaa3e2f6b9797b1ff990e66b4749bc31d2", "975156aaca52141691a945ecd187c03c32f8880ae869ec3d8bda24d2791086ef"], ["a38b14726e06f500616f101649fc89da7be25a3a609a522aa8553cb84ead15b6", "09f8a713bf8e2a59ec0051910a49f5df93dec5bc5c776271c2f1a54dbb1eb8f1"]]$changes$::jsonb),
 ('_authority_resource_registration_sequence_final_v3(jsonb,timestamptz)',
 'e14dadb154e77141d7d8b04d892e84b29b1a18baa32997233b0b180de0dfb35c',
 '742852cff46b9ea1acb1d6b5dd94b4d7a2a0472da76a2abaceb6df12d6349fb0',jsonb_build_array(
  jsonb_build_array($old$   RAISE EXCEPTION 'registration FGA origin/row/multiplicity changed after maximum' USING ERRCODE='42501';END IF;
  IF program#>'{frozen,action}'='2'::jsonb THEN
   slot_clock:=program->'maximum'->((expected->>'slot')::integer-1)->>'stamp';
   IF slot_clock IS NULL OR slot_clock NOT IN ('transaction','decision')
   OR outbox#>'{row,created_at}' IS DISTINCT FROM to_jsonb(
     CASE slot_clock WHEN 'transaction' THEN transaction_timestamp() ELSE p_at END) THEN
    RAISE EXCEPTION 'cleanup FGA row clock differs from its reserved slot' USING ERRCODE='42501';END IF;
  END IF;
  chosen:=chosen||jsonb_build_array(jsonb_build_object('ordinal',expected->'slot','origin',expected->'origin','row',expected->'row'));
$old$,$new$   RAISE EXCEPTION 'registration FGA origin/row/multiplicity changed after maximum' USING ERRCODE='42501';END IF;
  chosen:=chosen||jsonb_build_array(jsonb_build_object('ordinal',expected->'slot','origin',expected->'origin','row',expected->'row'));
$new$),
  jsonb_build_array($old$ physical_images jsonb:=p_body#>'{physical,images}';physical_commands jsonb;
 slot_clock text;
BEGIN
$old$,$new$ physical_images jsonb:=p_body#>'{physical,images}';physical_commands jsonb;
BEGIN
$new$)
 )),
 ('_authority_resource_registration_sequence_prepare_v3(jsonb,integer,integer)',
 '17677129bb12159d47169ff7b05abedaa3e2f6b9797b1ff990e66b4749bc31d2',
 '975156aaca52141691a945ecd187c03c32f8880ae869ec3d8bda24d2791086ef',jsonb_build_array(
  jsonb_build_array($old$ IF p_action=2 THEN physical_commands:=p_body#>'{physical,commands}';END IF;
 FOR outbox IN SELECT value FROM jsonb_array_elements(p_body#>'{physical,outboxes}') LOOP
  slot:=slot+1;n:=n+1;row_value:=outbox->'row';stamp_value:='transaction';
  IF p_action=2 THEN
   IF jsonb_typeof(physical_commands) IS DISTINCT FROM 'array'
   OR jsonb_typeof(outbox->'command') IS DISTINCT FROM 'number'
   OR coalesce(outbox->>'command','') !~ '^[1-9][0-9]{0,5}$' THEN
    RAISE EXCEPTION 'cleanup FGA slot lacks a physical command ordinal' USING ERRCODE='42501';END IF;
   fga_command:=physical_commands->((outbox->>'command')::integer-1);
   CASE fga_command->>'kind'
    WHEN 'cleanup_publication' THEN
     IF fga_command->'journal' IS DISTINCT FROM row_value THEN
      RAISE EXCEPTION 'cleanup publication FGA slot differs from its command journal' USING ERRCODE='42501';END IF;
    WHEN 'cleanup_journals','withdrawal_journals' THEN stamp_value:='decision';
    ELSE RAISE EXCEPTION 'cleanup FGA slot has an unexpected physical command' USING ERRCODE='42501';
   END CASE;
  END IF;
  origin:=jsonb_build_object('family','resource.registration','command',outbox->'command','ordinal',n);
  maximum:=maximum||jsonb_build_array(jsonb_build_object('table','fga_outbox','ordinal',slot,'origin',origin,
   'row','{}'::jsonb,'stamp',stamp_value));
$old$,$new$ FOR outbox IN SELECT value FROM jsonb_array_elements(p_body#>'{physical,outboxes}') LOOP
  slot:=slot+1;n:=n+1;row_value:=outbox->'row';
  origin:=jsonb_build_object('family','resource.registration','command',outbox->'command','ordinal',n);
  maximum:=maximum||jsonb_build_array(jsonb_build_object('table','fga_outbox','ordinal',slot,'origin',origin,
   'row','{}'::jsonb,'stamp',CASE p_action WHEN 2 THEN 'decision' ELSE 'transaction' END));
$new$),
  jsonb_build_array($old$ physical_images jsonb:=p_body#>'{physical,images}';physical_commands jsonb;
 fga_command jsonb;stamp_value text;
BEGIN
$old$,$new$ physical_images jsonb:=p_body#>'{physical,images}';physical_commands jsonb;
BEGIN
$new$)
 )),
 ('_authority_resource_side_v2(jsonb,text,text,text,jsonb)',
 'a38b14726e06f500616f101649fc89da7be25a3a609a522aa8553cb84ead15b6',
 '09f8a713bf8e2a59ec0051910a49f5df93dec5bc5c776271c2f1a54dbb1eb8f1',$changes$[["metadata:=w-ARRAY['old','new','required'];", "metadata:=w-ARRAY['old','new'];"]]$changes$::jsonb)
 ) AS expected(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
  OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'resource withdrawal clock migration predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(after_body)-octet_length(replace(after_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'resource withdrawal clock migration replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||before_body||marker)=0
  OR encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'resource withdrawal clock migration body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
     IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'resource withdrawal clock migration installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource withdrawal clock migration storage seal failed' USING ERRCODE='55000';
 END IF;
END;
$repin$;
-- +goose StatementEnd
