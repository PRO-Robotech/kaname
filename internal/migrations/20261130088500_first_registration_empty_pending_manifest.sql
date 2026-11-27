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
  'fa99f36790b646a63033f0edffbec4c6426552ddbf15a7d2f429f2f48a27a55b',
  'b2fdcb34fed84f80e08a970cf3503812395ce59f929b60904bf95fb6d0ff0dca',
  $changes$[["3f336c4be4aa7087f596d2ebe467883c7d557ecd1d2727a185b9f0adb98425c2", "f1a145d022c58cd8ec8ca1403fcb5476ef49ee5d2f6670b7a844c91bb159846b"]]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
  '46feb5b767c08cc80b6a63721fa2adf292a2b04fd73875e222e58cb43cbd8379',
  'f68b72ff0907ecf5f50658be812c7fff836d7bb0c3e97808e167bf8acb1723c8',
  $changes$[["fa99f36790b646a63033f0edffbec4c6426552ddbf15a7d2f429f2f48a27a55b", "b2fdcb34fed84f80e08a970cf3503812395ce59f929b60904bf95fb6d0ff0dca"]]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
  '86ce472ae074178aa268ef18d5807810265586df1ff640c6293bac09a421ad30',
  'b01fc1e1e6a8c8af68e95bf253bcc123fb14b99fafaaf13eab9207e7a7e6dc97',
  $changes$[["fa99f36790b646a63033f0edffbec4c6426552ddbf15a7d2f429f2f48a27a55b", "b2fdcb34fed84f80e08a970cf3503812395ce59f929b60904bf95fb6d0ff0dca"], ["46feb5b767c08cc80b6a63721fa2adf292a2b04fd73875e222e58cb43cbd8379", "f68b72ff0907ecf5f50658be812c7fff836d7bb0c3e97808e167bf8acb1723c8"]]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '7cb5966190f8ec12052b1b902648dd34a78846a84999f5c93b39770ab3cd766e',
  '055d6f46342bc50083e4819c250db123f24038f7f814910f850e25c377fe9b91',
  $changes$[["46feb5b767c08cc80b6a63721fa2adf292a2b04fd73875e222e58cb43cbd8379", "f68b72ff0907ecf5f50658be812c7fff836d7bb0c3e97808e167bf8acb1723c8"]]$changes$::jsonb),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  'cb7c0212c33473bab579a1f9a11fe8abc53a016e6ba290f4609f693fd3305fc9',
  '7e450a7d43226980ee264dbfa5479c26cbc561c7fb62b5ef37d7443c7abbde22',
  $changes$[["7cb5966190f8ec12052b1b902648dd34a78846a84999f5c93b39770ab3cd766e", "055d6f46342bc50083e4819c250db123f24038f7f814910f850e25c377fe9b91"]]$changes$::jsonb)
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
  '7e450a7d43226980ee264dbfa5479c26cbc561c7fb62b5ef37d7443c7abbde22',
  'cb7c0212c33473bab579a1f9a11fe8abc53a016e6ba290f4609f693fd3305fc9',
  $changes$[["055d6f46342bc50083e4819c250db123f24038f7f814910f850e25c377fe9b91", "7cb5966190f8ec12052b1b902648dd34a78846a84999f5c93b39770ab3cd766e"]]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '055d6f46342bc50083e4819c250db123f24038f7f814910f850e25c377fe9b91',
  '7cb5966190f8ec12052b1b902648dd34a78846a84999f5c93b39770ab3cd766e',
  $changes$[["f68b72ff0907ecf5f50658be812c7fff836d7bb0c3e97808e167bf8acb1723c8", "46feb5b767c08cc80b6a63721fa2adf292a2b04fd73875e222e58cb43cbd8379"]]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
  'b01fc1e1e6a8c8af68e95bf253bcc123fb14b99fafaaf13eab9207e7a7e6dc97',
  '86ce472ae074178aa268ef18d5807810265586df1ff640c6293bac09a421ad30',
  $changes$[["f68b72ff0907ecf5f50658be812c7fff836d7bb0c3e97808e167bf8acb1723c8", "46feb5b767c08cc80b6a63721fa2adf292a2b04fd73875e222e58cb43cbd8379"], ["b2fdcb34fed84f80e08a970cf3503812395ce59f929b60904bf95fb6d0ff0dca", "fa99f36790b646a63033f0edffbec4c6426552ddbf15a7d2f429f2f48a27a55b"]]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
  'f68b72ff0907ecf5f50658be812c7fff836d7bb0c3e97808e167bf8acb1723c8',
  '46feb5b767c08cc80b6a63721fa2adf292a2b04fd73875e222e58cb43cbd8379',
  $changes$[["b2fdcb34fed84f80e08a970cf3503812395ce59f929b60904bf95fb6d0ff0dca", "fa99f36790b646a63033f0edffbec4c6426552ddbf15a7d2f429f2f48a27a55b"]]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
  'b2fdcb34fed84f80e08a970cf3503812395ce59f929b60904bf95fb6d0ff0dca',
  'fa99f36790b646a63033f0edffbec4c6426552ddbf15a7d2f429f2f48a27a55b',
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
