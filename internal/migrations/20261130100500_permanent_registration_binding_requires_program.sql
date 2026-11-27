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
 ('_authority_crud_storage_v3()','c3b53c62044c2e482b61c816b703247c8dc5082063c707c5c5523fee636e0b0f',
  '53e817d5c74aa1092ab4a3c37a1b244095f3dd22b679e06eb6af957f7b40566d',jsonb_build_array(
  jsonb_build_array($change$9dc26f010aaac554fd6a0d3aae5718c39504ebb85e07f2a5f6192e32b5db4bc3$change$,$change$6546b60287dcf0160f84b5d53dad4da892bd6cd064dd47a5288bd70a1dc771ab$change$))),
 ('_authority_full_contract_storage_v3()','5d71f9ed5469a0a17ba51a4beaf7d09bb0a97c3907bc87d1017e579d13acc242',
  '4fa49c330d6eea213da4d713cbb0b76e1ff12095444f95a6872b9a636947a27b',jsonb_build_array(
  jsonb_build_array($change$c3b53c62044c2e482b61c816b703247c8dc5082063c707c5c5523fee636e0b0f$change$,$change$53e817d5c74aa1092ab4a3c37a1b244095f3dd22b679e06eb6af957f7b40566d$change$))),
 ('authority_metadata_service_account_access_label_ready_v1()','f906a0ae9d1d91a2a382be0b0b5bf4a972e26cf0de7a81bc202db78a629bdd21',
  'aa11ef774862854fa15805a2ae3cc48c0b1d832b26c648b2870c59e725f0b1db',jsonb_build_array(
  jsonb_build_array($change$c3b53c62044c2e482b61c816b703247c8dc5082063c707c5c5523fee636e0b0f$change$,$change$53e817d5c74aa1092ab4a3c37a1b244095f3dd22b679e06eb6af957f7b40566d$change$),
  jsonb_build_array($change$5d71f9ed5469a0a17ba51a4beaf7d09bb0a97c3907bc87d1017e579d13acc242$change$,$change$4fa49c330d6eea213da4d713cbb0b76e1ff12095444f95a6872b9a636947a27b$change$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)','316b43be0d08ef7dfcb168d59d9f4c1513880231fba779d22db73ddddd8cc484',
  '81277c0cbc728059a632a462bc204b8af0c0622a3bc2eeb7de47a83bf9865890',jsonb_build_array(
  jsonb_build_array($change$5d71f9ed5469a0a17ba51a4beaf7d09bb0a97c3907bc87d1017e579d13acc242$change$,$change$4fa49c330d6eea213da4d713cbb0b76e1ff12095444f95a6872b9a636947a27b$change$))),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)','ff85addef23cdde79057065368f203513a32a29615cd6625a9c2b9f118e503fb',
  '2b1ee24785195a4eb12614854a4b9e4679e9cba6fb3d2bf0aa7de6537c939b66',jsonb_build_array(
  jsonb_build_array($change$316b43be0d08ef7dfcb168d59d9f4c1513880231fba779d22db73ddddd8cc484$change$,$change$81277c0cbc728059a632a462bc204b8af0c0622a3bc2eeb7de47a83bf9865890$change$)))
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
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)','2b1ee24785195a4eb12614854a4b9e4679e9cba6fb3d2bf0aa7de6537c939b66',
  'ff85addef23cdde79057065368f203513a32a29615cd6625a9c2b9f118e503fb',jsonb_build_array(
  jsonb_build_array($change$81277c0cbc728059a632a462bc204b8af0c0622a3bc2eeb7de47a83bf9865890$change$,$change$316b43be0d08ef7dfcb168d59d9f4c1513880231fba779d22db73ddddd8cc484$change$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)','81277c0cbc728059a632a462bc204b8af0c0622a3bc2eeb7de47a83bf9865890',
  '316b43be0d08ef7dfcb168d59d9f4c1513880231fba779d22db73ddddd8cc484',jsonb_build_array(
  jsonb_build_array($change$4fa49c330d6eea213da4d713cbb0b76e1ff12095444f95a6872b9a636947a27b$change$,$change$5d71f9ed5469a0a17ba51a4beaf7d09bb0a97c3907bc87d1017e579d13acc242$change$))),
 ('authority_metadata_service_account_access_label_ready_v1()','aa11ef774862854fa15805a2ae3cc48c0b1d832b26c648b2870c59e725f0b1db',
  'f906a0ae9d1d91a2a382be0b0b5bf4a972e26cf0de7a81bc202db78a629bdd21',jsonb_build_array(
  jsonb_build_array($change$4fa49c330d6eea213da4d713cbb0b76e1ff12095444f95a6872b9a636947a27b$change$,$change$5d71f9ed5469a0a17ba51a4beaf7d09bb0a97c3907bc87d1017e579d13acc242$change$),
  jsonb_build_array($change$53e817d5c74aa1092ab4a3c37a1b244095f3dd22b679e06eb6af957f7b40566d$change$,$change$c3b53c62044c2e482b61c816b703247c8dc5082063c707c5c5523fee636e0b0f$change$))),
 ('_authority_full_contract_storage_v3()','4fa49c330d6eea213da4d713cbb0b76e1ff12095444f95a6872b9a636947a27b',
  '5d71f9ed5469a0a17ba51a4beaf7d09bb0a97c3907bc87d1017e579d13acc242',jsonb_build_array(
  jsonb_build_array($change$53e817d5c74aa1092ab4a3c37a1b244095f3dd22b679e06eb6af957f7b40566d$change$,$change$c3b53c62044c2e482b61c816b703247c8dc5082063c707c5c5523fee636e0b0f$change$))),
 ('_authority_crud_storage_v3()','53e817d5c74aa1092ab4a3c37a1b244095f3dd22b679e06eb6af957f7b40566d',
  'c3b53c62044c2e482b61c816b703247c8dc5082063c707c5c5523fee636e0b0f',jsonb_build_array(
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
