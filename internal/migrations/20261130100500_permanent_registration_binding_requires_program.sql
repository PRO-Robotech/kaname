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
  RAISE EXCEPTION 'registration binding storage predecessor differs' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('authority_registration_binding_guard_v2()','3419906be522c12cb827ee2ae9a7a76a86062643efc34f4148b2e15b9537f95f',
  'bf6427e04e1ea50d3f56d18dbaa54d9b9b9c35abdc07d71be989c84e4d28f777',jsonb_build_array(
  jsonb_build_array($change$ IF manifest IS NULL THEN
$change$,$change$ IF manifest IS NULL THEN
  -- Only the genuine schema owner can seed a binding without a signed
  -- registration program. A SECURITY DEFINER caller retains its own session.
  IF session_user IS DISTINCT FROM current_user
   OR current_setting('role') NOT IN ('none',session_user) THEN
   RAISE EXCEPTION 'registration binding requires a signed write program' USING ERRCODE='42501';
  END IF;
$change$))),
 ('_authority_access_label_generation_binding_read_hold_v1(jsonb,jsonb,jsonb,integer,integer,integer)','9dc26f010aaac554fd6a0d3aae5718c39504ebb85e07f2a5f6192e32b5db4bc3',
  '6546b60287dcf0160f84b5d53dad4da892bd6cd064dd47a5288bd70a1dc771ab',jsonb_build_array(
  jsonb_build_array($change$3419906be522c12cb827ee2ae9a7a76a86062643efc34f4148b2e15b9537f95f$change$,$change$bf6427e04e1ea50d3f56d18dbaa54d9b9b9c35abdc07d71be989c84e4d28f777$change$))),
 ('_authority_crud_storage_v3()','db29bad7b7c09b2c638573888ef7f8bb72907877aeb50d7665fbe96bef337756',
  '7244574f7c01a5de8b7ddeff277bbf2a6563b6293f81f6a29f1f228c7dd2f387',jsonb_build_array(
  jsonb_build_array($change$9dc26f010aaac554fd6a0d3aae5718c39504ebb85e07f2a5f6192e32b5db4bc3$change$,$change$6546b60287dcf0160f84b5d53dad4da892bd6cd064dd47a5288bd70a1dc771ab$change$))),
 ('_authority_full_contract_storage_v3()','1768f4ba7aadafb186c4074d3fda2af9b3a505f152666ce4db44194e755d84b1',
  '7e5c7b2fd3599fc5b7739a51883688c12dc1dfee9129d94011538c764f9d91b2',jsonb_build_array(
  jsonb_build_array($change$db29bad7b7c09b2c638573888ef7f8bb72907877aeb50d7665fbe96bef337756$change$,$change$7244574f7c01a5de8b7ddeff277bbf2a6563b6293f81f6a29f1f228c7dd2f387$change$))),
 ('authority_metadata_service_account_access_label_ready_v1()','6e3cc524879f6ac8e98d6963abffdd03ef734e33bba3936a272e5c1c720dd59d',
  '16fff54aef38282315ef7ab56dd4efff2e45bb32882813f760d424fcd7dc75ee',jsonb_build_array(
  jsonb_build_array($change$db29bad7b7c09b2c638573888ef7f8bb72907877aeb50d7665fbe96bef337756$change$,$change$7244574f7c01a5de8b7ddeff277bbf2a6563b6293f81f6a29f1f228c7dd2f387$change$),
  jsonb_build_array($change$1768f4ba7aadafb186c4074d3fda2af9b3a505f152666ce4db44194e755d84b1$change$,$change$7e5c7b2fd3599fc5b7739a51883688c12dc1dfee9129d94011538c764f9d91b2$change$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)','cd2995e4c201bae997710d1b83e433bb3f74d4af26489d38ea44673aa69f0612',
  '2571270646770f81dd4d06af09a8681cf36baf973eec6b8b4f87abe21c99c4f8',jsonb_build_array(
  jsonb_build_array($change$1768f4ba7aadafb186c4074d3fda2af9b3a505f152666ce4db44194e755d84b1$change$,$change$7e5c7b2fd3599fc5b7739a51883688c12dc1dfee9129d94011538c764f9d91b2$change$))),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)','62efa7f6ce979cebd387760bee19b6ddc6807ccd0f820e1e92624ff36fb6f5b5',
  '66240b4b2737d4ffbcfaf6f1870f06afbe6298f2d12902cc0a3f9477c9f25a69',jsonb_build_array(
  jsonb_build_array($change$cd2995e4c201bae997710d1b83e433bb3f74d4af26489d38ea44673aa69f0612$change$,$change$2571270646770f81dd4d06af09a8681cf36baf973eec6b8b4f87abe21c99c4f8$change$)))
 ) AS expected(signature,prior,installed,changes) LOOP
  target:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
  FROM pg_catalog.pg_proc p WHERE p.oid=target AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior THEN
   RAISE EXCEPTION 'registration binding predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR change IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
   IF length(change->>0)=0 OR length(body)-length(replace(body,change->>0,''))<>length(change->>0) THEN
    RAISE EXCEPTION 'registration binding replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,change->>0,change->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR length(definition)-length(replace(definition,marker||original||marker,''))<>length(marker||original||marker)
   OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'registration binding replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(body));
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=target)
   IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'registration binding installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'registration binding storage graph differs' USING ERRCODE='55000';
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
  RAISE EXCEPTION 'registration binding storage predecessor differs' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)','66240b4b2737d4ffbcfaf6f1870f06afbe6298f2d12902cc0a3f9477c9f25a69',
  '62efa7f6ce979cebd387760bee19b6ddc6807ccd0f820e1e92624ff36fb6f5b5',jsonb_build_array(
  jsonb_build_array($change$2571270646770f81dd4d06af09a8681cf36baf973eec6b8b4f87abe21c99c4f8$change$,$change$cd2995e4c201bae997710d1b83e433bb3f74d4af26489d38ea44673aa69f0612$change$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)','2571270646770f81dd4d06af09a8681cf36baf973eec6b8b4f87abe21c99c4f8',
  'cd2995e4c201bae997710d1b83e433bb3f74d4af26489d38ea44673aa69f0612',jsonb_build_array(
  jsonb_build_array($change$7e5c7b2fd3599fc5b7739a51883688c12dc1dfee9129d94011538c764f9d91b2$change$,$change$1768f4ba7aadafb186c4074d3fda2af9b3a505f152666ce4db44194e755d84b1$change$))),
 ('authority_metadata_service_account_access_label_ready_v1()','16fff54aef38282315ef7ab56dd4efff2e45bb32882813f760d424fcd7dc75ee',
  '6e3cc524879f6ac8e98d6963abffdd03ef734e33bba3936a272e5c1c720dd59d',jsonb_build_array(
  jsonb_build_array($change$7e5c7b2fd3599fc5b7739a51883688c12dc1dfee9129d94011538c764f9d91b2$change$,$change$1768f4ba7aadafb186c4074d3fda2af9b3a505f152666ce4db44194e755d84b1$change$),
  jsonb_build_array($change$7244574f7c01a5de8b7ddeff277bbf2a6563b6293f81f6a29f1f228c7dd2f387$change$,$change$db29bad7b7c09b2c638573888ef7f8bb72907877aeb50d7665fbe96bef337756$change$))),
 ('_authority_full_contract_storage_v3()','7e5c7b2fd3599fc5b7739a51883688c12dc1dfee9129d94011538c764f9d91b2',
  '1768f4ba7aadafb186c4074d3fda2af9b3a505f152666ce4db44194e755d84b1',jsonb_build_array(
  jsonb_build_array($change$7244574f7c01a5de8b7ddeff277bbf2a6563b6293f81f6a29f1f228c7dd2f387$change$,$change$db29bad7b7c09b2c638573888ef7f8bb72907877aeb50d7665fbe96bef337756$change$))),
 ('_authority_crud_storage_v3()','7244574f7c01a5de8b7ddeff277bbf2a6563b6293f81f6a29f1f228c7dd2f387',
  'db29bad7b7c09b2c638573888ef7f8bb72907877aeb50d7665fbe96bef337756',jsonb_build_array(
  jsonb_build_array($change$6546b60287dcf0160f84b5d53dad4da892bd6cd064dd47a5288bd70a1dc771ab$change$,$change$9dc26f010aaac554fd6a0d3aae5718c39504ebb85e07f2a5f6192e32b5db4bc3$change$))),
 ('_authority_access_label_generation_binding_read_hold_v1(jsonb,jsonb,jsonb,integer,integer,integer)','6546b60287dcf0160f84b5d53dad4da892bd6cd064dd47a5288bd70a1dc771ab',
  '9dc26f010aaac554fd6a0d3aae5718c39504ebb85e07f2a5f6192e32b5db4bc3',jsonb_build_array(
  jsonb_build_array($change$bf6427e04e1ea50d3f56d18dbaa54d9b9b9c35abdc07d71be989c84e4d28f777$change$,$change$3419906be522c12cb827ee2ae9a7a76a86062643efc34f4148b2e15b9537f95f$change$))),
 ('authority_registration_binding_guard_v2()','bf6427e04e1ea50d3f56d18dbaa54d9b9b9c35abdc07d71be989c84e4d28f777',
  '3419906be522c12cb827ee2ae9a7a76a86062643efc34f4148b2e15b9537f95f',jsonb_build_array(
  jsonb_build_array($change$ IF manifest IS NULL THEN
  -- Only the genuine schema owner can seed a binding without a signed
  -- registration program. A SECURITY DEFINER caller retains its own session.
  IF session_user IS DISTINCT FROM current_user
   OR current_setting('role') NOT IN ('none',session_user) THEN
   RAISE EXCEPTION 'registration binding requires a signed write program' USING ERRCODE='42501';
  END IF;
$change$,$change$ IF manifest IS NULL THEN
$change$)))
 ) AS expected(signature,prior,installed,changes) LOOP
  target:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
  FROM pg_catalog.pg_proc p WHERE p.oid=target AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior THEN
   RAISE EXCEPTION 'registration binding predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR change IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
   IF length(change->>0)=0 OR length(body)-length(replace(body,change->>0,''))<>length(change->>0) THEN
    RAISE EXCEPTION 'registration binding replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,change->>0,change->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR length(definition)-length(replace(definition,marker||original||marker,''))<>length(marker||original||marker)
   OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'registration binding replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(body));
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=target)
   IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'registration binding installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'registration binding storage graph differs' USING ERRCODE='55000';
 END IF;
END;
$registration_storage$;
-- +goose StatementEnd
