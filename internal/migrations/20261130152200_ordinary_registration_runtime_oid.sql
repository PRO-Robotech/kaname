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
   '1fd491e182b1d5fc14ef437d5a68e118cb1260e2695287c42437457301b3a4ce',
   '17fe9a299d081276a1e9b22eb37097e0ae7a22fffc882dac8a16012b40997fc4',
   jsonb_build_array(jsonb_build_array($before$5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8$before$,$after$9872e0386202b673d3b29aa5f44ef956271b02f193fb2a7d3ed8fc891a3840c9$after$))),
  ('_authority_full_contract_storage_v3()',
   'efa86ff89e8f11ccb6a7174c28df0026657d1f66cbaf6392d4ea71f5563fb5e3',
   '7f53c37dbb56f05efab661aae54700bc588878c4c6929ea90b59801bf8881113',
   jsonb_build_array(jsonb_build_array($before$1fd491e182b1d5fc14ef437d5a68e118cb1260e2695287c42437457301b3a4ce$before$,$after$17fe9a299d081276a1e9b22eb37097e0ae7a22fffc882dac8a16012b40997fc4$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   'd06b92fd7c68c022164c1c24e4102a1ace68c39b58b9c356748a4ff2f8a7ae71',
   '5550e3ae829d700e10471ba1b2d2218b679fd3437e9b20bacc99c8d811f2ebfd',
   jsonb_build_array(jsonb_build_array($before$1fd491e182b1d5fc14ef437d5a68e118cb1260e2695287c42437457301b3a4ce$before$,$after$17fe9a299d081276a1e9b22eb37097e0ae7a22fffc882dac8a16012b40997fc4$after$),
    jsonb_build_array($before$efa86ff89e8f11ccb6a7174c28df0026657d1f66cbaf6392d4ea71f5563fb5e3$before$,$after$7f53c37dbb56f05efab661aae54700bc588878c4c6929ea90b59801bf8881113$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   '869f9de920216746ac450e7f5f8a21f9f720232bd326896da86d08f47e405924',
   'f3194d8989c902b60e58be6fdbc6c0620a03d747ccf0473c7bf9b2262088d29a',
   jsonb_build_array(jsonb_build_array($before$efa86ff89e8f11ccb6a7174c28df0026657d1f66cbaf6392d4ea71f5563fb5e3$before$,$after$7f53c37dbb56f05efab661aae54700bc588878c4c6929ea90b59801bf8881113$after$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
   '594fc76ef1808a249b2814f86a1e608cfe7371da559b549109677b8bbc1a9b47',
   '265e382cd55a01e20a9096f5fbe557040e9aff1ef93e76d4693fd4ffc48f358e',
   jsonb_build_array(jsonb_build_array($before$869f9de920216746ac450e7f5f8a21f9f720232bd326896da86d08f47e405924$before$,$after$f3194d8989c902b60e58be6fdbc6c0620a03d747ccf0473c7bf9b2262088d29a$after$)))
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
   '265e382cd55a01e20a9096f5fbe557040e9aff1ef93e76d4693fd4ffc48f358e',
   '594fc76ef1808a249b2814f86a1e608cfe7371da559b549109677b8bbc1a9b47',
   jsonb_build_array(jsonb_build_array($before$f3194d8989c902b60e58be6fdbc6c0620a03d747ccf0473c7bf9b2262088d29a$before$,$after$869f9de920216746ac450e7f5f8a21f9f720232bd326896da86d08f47e405924$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   'f3194d8989c902b60e58be6fdbc6c0620a03d747ccf0473c7bf9b2262088d29a',
   '869f9de920216746ac450e7f5f8a21f9f720232bd326896da86d08f47e405924',
   jsonb_build_array(jsonb_build_array($before$7f53c37dbb56f05efab661aae54700bc588878c4c6929ea90b59801bf8881113$before$,$after$efa86ff89e8f11ccb6a7174c28df0026657d1f66cbaf6392d4ea71f5563fb5e3$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   '5550e3ae829d700e10471ba1b2d2218b679fd3437e9b20bacc99c8d811f2ebfd',
   'd06b92fd7c68c022164c1c24e4102a1ace68c39b58b9c356748a4ff2f8a7ae71',
   jsonb_build_array(jsonb_build_array($before$7f53c37dbb56f05efab661aae54700bc588878c4c6929ea90b59801bf8881113$before$,$after$efa86ff89e8f11ccb6a7174c28df0026657d1f66cbaf6392d4ea71f5563fb5e3$after$),
    jsonb_build_array($before$17fe9a299d081276a1e9b22eb37097e0ae7a22fffc882dac8a16012b40997fc4$before$,$after$1fd491e182b1d5fc14ef437d5a68e118cb1260e2695287c42437457301b3a4ce$after$))),
  ('_authority_full_contract_storage_v3()',
   '7f53c37dbb56f05efab661aae54700bc588878c4c6929ea90b59801bf8881113',
   'efa86ff89e8f11ccb6a7174c28df0026657d1f66cbaf6392d4ea71f5563fb5e3',
   jsonb_build_array(jsonb_build_array($before$17fe9a299d081276a1e9b22eb37097e0ae7a22fffc882dac8a16012b40997fc4$before$,$after$1fd491e182b1d5fc14ef437d5a68e118cb1260e2695287c42437457301b3a4ce$after$))),
  ('_authority_crud_storage_v3()',
   '17fe9a299d081276a1e9b22eb37097e0ae7a22fffc882dac8a16012b40997fc4',
   '1fd491e182b1d5fc14ef437d5a68e118cb1260e2695287c42437457301b3a4ce',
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
