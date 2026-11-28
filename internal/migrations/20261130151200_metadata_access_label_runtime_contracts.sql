-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The service account readiness checker must attest the installed FULL guard.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $runtime_contract$
DECLARE patch record; fn regprocedure; previous text; definition text; current_body text; edit jsonb; needle text;
BEGIN
 FOR patch IN SELECT * FROM (VALUES
  ('authority_metadata_service_account_access_label_ready_v1()','d574b9a3d20c87add0c88fa7485dee0a63728c2d603f590e292567e4e709b5a7','f65a3941dce270e3d0b2b00c365697a7c48a9b96651084549d277f978cb605e1',
   jsonb_build_array(jsonb_build_array($from$935df597df8f390dd9911606f5d7e1abf70819cee6abba0be1d22f1fd4e69120$from$,$to$d3a018de5fce1b1524e6ebdfb78c13704241166567dcd1a0cd9af90fceb30a6a$to$)))
 ) rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'access-label runtime verification predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'access-label runtime verification edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'access-label runtime verification result differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
 END LOOP;
END;
$runtime_contract$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $runtime_contract$
DECLARE patch record; fn regprocedure; previous text; definition text; current_body text; edit jsonb; needle text;
BEGIN
 FOR patch IN SELECT * FROM (VALUES
  ('authority_metadata_service_account_access_label_ready_v1()','f65a3941dce270e3d0b2b00c365697a7c48a9b96651084549d277f978cb605e1','d574b9a3d20c87add0c88fa7485dee0a63728c2d603f590e292567e4e709b5a7',
   jsonb_build_array(jsonb_build_array($from$d3a018de5fce1b1524e6ebdfb78c13704241166567dcd1a0cd9af90fceb30a6a$from$,$to$935df597df8f390dd9911606f5d7e1abf70819cee6abba0be1d22f1fd4e69120$to$)))
 ) rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'access-label runtime verification predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'access-label runtime verification edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'access-label runtime verification result differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
 END LOOP;
END;
$runtime_contract$;
-- +goose StatementEnd
