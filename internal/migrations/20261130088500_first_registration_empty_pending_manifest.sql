-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The pending Grant manifest accepts an empty protected-label object for
-- ordinary FULL registration. The intent and certificate must still agree.

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE item record;edit jsonb;fn regprocedure;before_body text;after_body text;definition text;marker text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration pending manifest requires intact storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('_authority_resource_manifest_v2()',
  '3f336c4be4aa7087f596d2ebe467883c7d557ecd1d2727a185b9f0adb98425c2',
  'f1a145d022c58cd8ec8ca1403fcb5476ef49ee5d2f6670b7a844c91bb159846b',
  jsonb_build_array(jsonb_build_array($old$  OR jsonb_typeof(manifest#>'{registration_certificate,initial_access_labels}') IS DISTINCT FROM 'object'
  OR manifest#>'{registration_certificate,initial_access_labels}'='{}'::jsonb
  OR manifest#>'{intent,InitialAccessLabels}' IS DISTINCT FROM manifest#>'{registration_certificate,initial_access_labels}'$old$,$new$  OR jsonb_typeof(manifest#>'{registration_certificate,initial_access_labels}') IS DISTINCT FROM 'object'
  OR manifest#>'{intent,InitialAccessLabels}' IS DISTINCT FROM manifest#>'{registration_certificate,initial_access_labels}'$new$))),
 ('_authority_crud_storage_v3()',
  'f01da61a32ef952656ef09f8e12765c4df2ea7b70ca89b1b6e2fb4747f1a7dc0',
  '01406d7640b7ff03d0c21f0787c5f951c606db006fb8b81571cfc0c060efbd13',
  $changes$[["3f336c4be4aa7087f596d2ebe467883c7d557ecd1d2727a185b9f0adb98425c2", "f1a145d022c58cd8ec8ca1403fcb5476ef49ee5d2f6670b7a844c91bb159846b"]]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
  'd06e74afb17075c5cf63d852e8d7c1421f4804dfaa4425357ec52f5fc2b7e25c',
  '2666a039201a94fb6f5b85e8e83ebadea72271b7a46dd6b67a80fd3b8948b399',
  $changes$[["f01da61a32ef952656ef09f8e12765c4df2ea7b70ca89b1b6e2fb4747f1a7dc0", "01406d7640b7ff03d0c21f0787c5f951c606db006fb8b81571cfc0c060efbd13"]]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
  'f874d7c7083359040bb62f850d14c78acbe0e58a11f41a5ddd2e2ef46f596db9',
  'ce674793dc74a25215270e6215ed0c805d7489462859af42a2001bfd8aaf8edf',
  $changes$[["f01da61a32ef952656ef09f8e12765c4df2ea7b70ca89b1b6e2fb4747f1a7dc0", "01406d7640b7ff03d0c21f0787c5f951c606db006fb8b81571cfc0c060efbd13"], ["d06e74afb17075c5cf63d852e8d7c1421f4804dfaa4425357ec52f5fc2b7e25c", "2666a039201a94fb6f5b85e8e83ebadea72271b7a46dd6b67a80fd3b8948b399"]]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '4c13852671224ca10e61080d3ddb4a67cb75a99cd57d9a0c32e037babcca7582',
  '094d8c78bff13e7eca346dfd7b1ab0bcd6a118dd8ff3a677c6e65ba99b8aa5e1',
  $changes$[["d06e74afb17075c5cf63d852e8d7c1421f4804dfaa4425357ec52f5fc2b7e25c", "2666a039201a94fb6f5b85e8e83ebadea72271b7a46dd6b67a80fd3b8948b399"]]$changes$::jsonb),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  'a6546a26db769dbe737d85f5c1705dfa578cc9bb12c8b9d5fa452b673b4e9697',
  '1253f79d7f09696d171ed3bdcbe6737c955b52d5daa0b4ec43e9097ee796f6b9',
  $changes$[["4c13852671224ca10e61080d3ddb4a67cb75a99cd57d9a0c32e037babcca7582", "094d8c78bff13e7eca346dfd7b1ab0bcd6a118dd8ff3a677c6e65ba99b8aa5e1"]]$changes$::jsonb)
 ) AS expected(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
  OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'first registration pending manifest predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(after_body)-octet_length(replace(after_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'first registration pending manifest replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||before_body||marker)=0
  OR encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'first registration pending manifest body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
     IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'first registration pending manifest installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration pending manifest storage seal failed' USING ERRCODE='55000';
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
  RAISE EXCEPTION 'first registration pending manifest requires intact storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  '1253f79d7f09696d171ed3bdcbe6737c955b52d5daa0b4ec43e9097ee796f6b9',
  'a6546a26db769dbe737d85f5c1705dfa578cc9bb12c8b9d5fa452b673b4e9697',
  $changes$[["094d8c78bff13e7eca346dfd7b1ab0bcd6a118dd8ff3a677c6e65ba99b8aa5e1", "4c13852671224ca10e61080d3ddb4a67cb75a99cd57d9a0c32e037babcca7582"]]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '094d8c78bff13e7eca346dfd7b1ab0bcd6a118dd8ff3a677c6e65ba99b8aa5e1',
  '4c13852671224ca10e61080d3ddb4a67cb75a99cd57d9a0c32e037babcca7582',
  $changes$[["2666a039201a94fb6f5b85e8e83ebadea72271b7a46dd6b67a80fd3b8948b399", "d06e74afb17075c5cf63d852e8d7c1421f4804dfaa4425357ec52f5fc2b7e25c"]]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
  'ce674793dc74a25215270e6215ed0c805d7489462859af42a2001bfd8aaf8edf',
  'f874d7c7083359040bb62f850d14c78acbe0e58a11f41a5ddd2e2ef46f596db9',
  $changes$[["2666a039201a94fb6f5b85e8e83ebadea72271b7a46dd6b67a80fd3b8948b399", "d06e74afb17075c5cf63d852e8d7c1421f4804dfaa4425357ec52f5fc2b7e25c"], ["01406d7640b7ff03d0c21f0787c5f951c606db006fb8b81571cfc0c060efbd13", "f01da61a32ef952656ef09f8e12765c4df2ea7b70ca89b1b6e2fb4747f1a7dc0"]]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
  '2666a039201a94fb6f5b85e8e83ebadea72271b7a46dd6b67a80fd3b8948b399',
  'd06e74afb17075c5cf63d852e8d7c1421f4804dfaa4425357ec52f5fc2b7e25c',
  $changes$[["01406d7640b7ff03d0c21f0787c5f951c606db006fb8b81571cfc0c060efbd13", "f01da61a32ef952656ef09f8e12765c4df2ea7b70ca89b1b6e2fb4747f1a7dc0"]]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
  '01406d7640b7ff03d0c21f0787c5f951c606db006fb8b81571cfc0c060efbd13',
  'f01da61a32ef952656ef09f8e12765c4df2ea7b70ca89b1b6e2fb4747f1a7dc0',
  $changes$[["f1a145d022c58cd8ec8ca1403fcb5476ef49ee5d2f6670b7a844c91bb159846b", "3f336c4be4aa7087f596d2ebe467883c7d557ecd1d2727a185b9f0adb98425c2"]]$changes$::jsonb),
 ('_authority_resource_manifest_v2()',
  'f1a145d022c58cd8ec8ca1403fcb5476ef49ee5d2f6670b7a844c91bb159846b',
  '3f336c4be4aa7087f596d2ebe467883c7d557ecd1d2727a185b9f0adb98425c2',
  jsonb_build_array(jsonb_build_array($old$  OR jsonb_typeof(manifest#>'{registration_certificate,initial_access_labels}') IS DISTINCT FROM 'object'
  OR manifest#>'{intent,InitialAccessLabels}' IS DISTINCT FROM manifest#>'{registration_certificate,initial_access_labels}'$old$,$new$  OR jsonb_typeof(manifest#>'{registration_certificate,initial_access_labels}') IS DISTINCT FROM 'object'
  OR manifest#>'{registration_certificate,initial_access_labels}'='{}'::jsonb
  OR manifest#>'{intent,InitialAccessLabels}' IS DISTINCT FROM manifest#>'{registration_certificate,initial_access_labels}'$new$)))
 ) AS expected(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
  OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'first registration pending manifest predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(after_body)-octet_length(replace(after_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'first registration pending manifest replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||before_body||marker)=0
  OR encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'first registration pending manifest body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
     IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'first registration pending manifest installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration pending manifest storage seal failed' USING ERRCODE='55000';
 END IF;
END;
$repin$;
-- +goose StatementEnd
