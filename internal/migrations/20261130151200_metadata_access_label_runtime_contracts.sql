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
  ('authority_metadata_service_account_access_label_ready_v1()','32b48a05fecebc234d25595c0b07a13bb3cdf7ecf656ed23f6470123f548be6f','3f6b3905dc5cd13858ae7316914aa99b07195f8c6417b09fbf3485aaadbd578c',
   jsonb_build_array(jsonb_build_array($from$d96e1fb3913e0b6f8da3e74500ff635aae21d566ba6872d240ce228dc5003be0$from$,$to$52886960258d6b1fa1187fd3ded98d6eb8df249544f36e44e33b32fc54d6f8ca$to$)))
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
  ('authority_metadata_service_account_access_label_ready_v1()','3f6b3905dc5cd13858ae7316914aa99b07195f8c6417b09fbf3485aaadbd578c','32b48a05fecebc234d25595c0b07a13bb3cdf7ecf656ed23f6470123f548be6f',
   jsonb_build_array(jsonb_build_array($from$52886960258d6b1fa1187fd3ded98d6eb8df249544f36e44e33b32fc54d6f8ca$from$,$to$d96e1fb3913e0b6f8da3e74500ff635aae21d566ba6872d240ce228dc5003be0$to$)))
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
