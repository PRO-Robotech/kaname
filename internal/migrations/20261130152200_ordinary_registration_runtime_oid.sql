-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Keep the attested runtime scalar distinct from the clocked executor column.
-- Update the dependent source pins in the same transaction.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $runtime_oid$
DECLARE patch record; edit jsonb; fn regprocedure; previous text; definition text; current_body text; needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ordinary registration runtime OID requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR patch IN SELECT * FROM (VALUES
  ('_authority_ordinary_registration_body_v1(jsonb,timestamptz,text,integer,integer)',
   '5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8',
   '9872e0386202b673d3b29aa5f44ef956271b02f193fb2a7d3ed8fc891a3840c9',
   jsonb_build_array(jsonb_build_array($before$relation_oid oid; runtime_oid oid;$before$,$after$relation_oid oid; linked_runtime_oid oid;$after$),
    jsonb_build_array($before$ runtime_oid:=kaname._authority_ordinary_registration_runtime_oid_v1(proof,'clocked');
 IF runtime_oid IS NULL OR runtime_oid=(proof->>'invoker_oid')::oid THEN$before$,$after$ linked_runtime_oid:=kaname._authority_ordinary_registration_runtime_oid_v1(proof,'clocked');
 IF linked_runtime_oid IS NULL OR linked_runtime_oid=(proof->>'invoker_oid')::oid THEN$after$),
    jsonb_build_array($before$e.runtime_oid=runtime_oid$before$,$after$e.runtime_oid=linked_runtime_oid$after$),
    jsonb_build_array($before$has_column_privilege(runtime_oid,command_view,field,'INSERT')$before$,$after$has_column_privilege(linked_runtime_oid,command_view,field,'INSERT')$after$),
    jsonb_build_array($before$has_column_privilege(runtime_oid,command_view,field,'SELECT')$before$,$after$has_column_privilege(linked_runtime_oid,command_view,field,'SELECT')$after$),
    jsonb_build_array($before$has_schema_privilege(runtime_oid,'kaname','USAGE')$before$,$after$has_schema_privilege(linked_runtime_oid,'kaname','USAGE')$after$),
    jsonb_build_array($before$has_table_privilege(runtime_oid,'kaname.object_project_binding','SELECT')$before$,$after$has_table_privilege(linked_runtime_oid,'kaname.object_project_binding','SELECT')$after$),
    jsonb_build_array($before$has_table_privilege(runtime_oid,relation_oid,field)$before$,$after$has_table_privilege(linked_runtime_oid,relation_oid,field)$after$),
    jsonb_build_array($before$has_sequence_privilege(runtime_oid,$before$,$after$has_sequence_privilege(linked_runtime_oid,$after$))),
  ('_authority_crud_storage_v3()',
   '74f3662c5fdd5be938f803f90591238362cb848bb7261c30a50041409a4d20af',
   '804004ac2ef8e2937a5cb39d7d94efa95f406b180a1a7e6f3409d2b0fb837052',
   jsonb_build_array(jsonb_build_array($before$5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8$before$,$after$9872e0386202b673d3b29aa5f44ef956271b02f193fb2a7d3ed8fc891a3840c9$after$))),
  ('_authority_full_contract_storage_v3()',
   '715878491e9b4687bc5b7fbf4330eb4bf4efbc07e4e6b2a87b90a2d5761299b6',
   '15e77fadce3f10bea4ae18e95f5370b04f6fea72a1878606b19642edc5618865',
   jsonb_build_array(jsonb_build_array($before$74f3662c5fdd5be938f803f90591238362cb848bb7261c30a50041409a4d20af$before$,$after$804004ac2ef8e2937a5cb39d7d94efa95f406b180a1a7e6f3409d2b0fb837052$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   '0e76c53e35389638daef1cb0574e9a691ab3fdaed494457f42bcd44447a2fbf8',
   'bbd46bc62039ffa4dd8b3bb8d89400c6fd548b78815b7ae9f6ece0ae5dee4c63',
   jsonb_build_array(jsonb_build_array($before$74f3662c5fdd5be938f803f90591238362cb848bb7261c30a50041409a4d20af$before$,$after$804004ac2ef8e2937a5cb39d7d94efa95f406b180a1a7e6f3409d2b0fb837052$after$),
    jsonb_build_array($before$715878491e9b4687bc5b7fbf4330eb4bf4efbc07e4e6b2a87b90a2d5761299b6$before$,$after$15e77fadce3f10bea4ae18e95f5370b04f6fea72a1878606b19642edc5618865$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   '0dccae0aefc06bb13f0d7b90e53b33dc4858a1f23ad96c465c99beb30a1bf490',
   '20f9003c4afc5757f04616cb618ab4b3cb5bb56373a1f4ae52406e7e9b0fb787',
   jsonb_build_array(jsonb_build_array($before$715878491e9b4687bc5b7fbf4330eb4bf4efbc07e4e6b2a87b90a2d5761299b6$before$,$after$15e77fadce3f10bea4ae18e95f5370b04f6fea72a1878606b19642edc5618865$after$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
   '9c054950312b64ccfd660c5f6646f7912752039ad86262ec0d9a86928d6303d2',
   '1aa90dc92fac38e12811f1c8e1d108dfb2083b1ea50269cc0a7f74ae7c29502a',
   jsonb_build_array(jsonb_build_array($before$0dccae0aefc06bb13f0d7b90e53b33dc4858a1f23ad96c465c99beb30a1bf490$before$,$after$20f9003c4afc5757f04616cb618ab4b3cb5bb56373a1f4ae52406e7e9b0fb787$after$)))
 ) AS rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'ordinary registration runtime OID predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'ordinary registration runtime OID edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'ordinary registration runtime OID replacement differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'ordinary registration runtime OID installed body differs for %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ordinary registration runtime OID FULL storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$runtime_oid$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $runtime_oid$
DECLARE patch record; edit jsonb; fn regprocedure; previous text; definition text; current_body text; needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ordinary registration runtime OID requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR patch IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
   '1aa90dc92fac38e12811f1c8e1d108dfb2083b1ea50269cc0a7f74ae7c29502a',
   '9c054950312b64ccfd660c5f6646f7912752039ad86262ec0d9a86928d6303d2',
   jsonb_build_array(jsonb_build_array($before$20f9003c4afc5757f04616cb618ab4b3cb5bb56373a1f4ae52406e7e9b0fb787$before$,$after$0dccae0aefc06bb13f0d7b90e53b33dc4858a1f23ad96c465c99beb30a1bf490$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   '20f9003c4afc5757f04616cb618ab4b3cb5bb56373a1f4ae52406e7e9b0fb787',
   '0dccae0aefc06bb13f0d7b90e53b33dc4858a1f23ad96c465c99beb30a1bf490',
   jsonb_build_array(jsonb_build_array($before$15e77fadce3f10bea4ae18e95f5370b04f6fea72a1878606b19642edc5618865$before$,$after$715878491e9b4687bc5b7fbf4330eb4bf4efbc07e4e6b2a87b90a2d5761299b6$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   'bbd46bc62039ffa4dd8b3bb8d89400c6fd548b78815b7ae9f6ece0ae5dee4c63',
   '0e76c53e35389638daef1cb0574e9a691ab3fdaed494457f42bcd44447a2fbf8',
   jsonb_build_array(jsonb_build_array($before$15e77fadce3f10bea4ae18e95f5370b04f6fea72a1878606b19642edc5618865$before$,$after$715878491e9b4687bc5b7fbf4330eb4bf4efbc07e4e6b2a87b90a2d5761299b6$after$),
    jsonb_build_array($before$804004ac2ef8e2937a5cb39d7d94efa95f406b180a1a7e6f3409d2b0fb837052$before$,$after$74f3662c5fdd5be938f803f90591238362cb848bb7261c30a50041409a4d20af$after$))),
  ('_authority_full_contract_storage_v3()',
   '15e77fadce3f10bea4ae18e95f5370b04f6fea72a1878606b19642edc5618865',
   '715878491e9b4687bc5b7fbf4330eb4bf4efbc07e4e6b2a87b90a2d5761299b6',
   jsonb_build_array(jsonb_build_array($before$804004ac2ef8e2937a5cb39d7d94efa95f406b180a1a7e6f3409d2b0fb837052$before$,$after$74f3662c5fdd5be938f803f90591238362cb848bb7261c30a50041409a4d20af$after$))),
  ('_authority_crud_storage_v3()',
   '804004ac2ef8e2937a5cb39d7d94efa95f406b180a1a7e6f3409d2b0fb837052',
   '74f3662c5fdd5be938f803f90591238362cb848bb7261c30a50041409a4d20af',
   jsonb_build_array(jsonb_build_array($before$9872e0386202b673d3b29aa5f44ef956271b02f193fb2a7d3ed8fc891a3840c9$before$,$after$5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8$after$))),
  ('_authority_ordinary_registration_body_v1(jsonb,timestamptz,text,integer,integer)',
   '9872e0386202b673d3b29aa5f44ef956271b02f193fb2a7d3ed8fc891a3840c9',
   '5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8',
   jsonb_build_array(jsonb_build_array($before$has_sequence_privilege(linked_runtime_oid,$before$,$after$has_sequence_privilege(runtime_oid,$after$),
    jsonb_build_array($before$has_table_privilege(linked_runtime_oid,relation_oid,field)$before$,$after$has_table_privilege(runtime_oid,relation_oid,field)$after$),
    jsonb_build_array($before$has_table_privilege(linked_runtime_oid,'kaname.object_project_binding','SELECT')$before$,$after$has_table_privilege(runtime_oid,'kaname.object_project_binding','SELECT')$after$),
    jsonb_build_array($before$has_schema_privilege(linked_runtime_oid,'kaname','USAGE')$before$,$after$has_schema_privilege(runtime_oid,'kaname','USAGE')$after$),
    jsonb_build_array($before$has_column_privilege(linked_runtime_oid,command_view,field,'SELECT')$before$,$after$has_column_privilege(runtime_oid,command_view,field,'SELECT')$after$),
    jsonb_build_array($before$has_column_privilege(linked_runtime_oid,command_view,field,'INSERT')$before$,$after$has_column_privilege(runtime_oid,command_view,field,'INSERT')$after$),
    jsonb_build_array($before$e.runtime_oid=linked_runtime_oid$before$,$after$e.runtime_oid=runtime_oid$after$),
    jsonb_build_array($before$ linked_runtime_oid:=kaname._authority_ordinary_registration_runtime_oid_v1(proof,'clocked');
 IF linked_runtime_oid IS NULL OR linked_runtime_oid=(proof->>'invoker_oid')::oid THEN$before$,$after$ runtime_oid:=kaname._authority_ordinary_registration_runtime_oid_v1(proof,'clocked');
 IF runtime_oid IS NULL OR runtime_oid=(proof->>'invoker_oid')::oid THEN$after$),
    jsonb_build_array($before$relation_oid oid; linked_runtime_oid oid;$before$,$after$relation_oid oid; runtime_oid oid;$after$)))
 ) AS rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'ordinary registration runtime OID predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'ordinary registration runtime OID edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'ordinary registration runtime OID replacement differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'ordinary registration runtime OID installed body differs for %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ordinary registration runtime OID FULL storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$runtime_oid$;
-- +goose StatementEnd
