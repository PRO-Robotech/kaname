-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The binding hold parses CASE as an expression inside a PL/pgSQL IF.
-- The service account readiness checker must attest the installed FULL guard.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $runtime_contract$
DECLARE patch record; fn regprocedure; previous text; definition text; current_body text; edit jsonb; needle text;
BEGIN
 FOR patch IN SELECT * FROM (VALUES
  ('_authority_metadata_binding_target_hold_v1(text,text,integer,integer,integer)','b3c660331e579d57ba84e7965162d5b0e249865bf7a7f2305cc0841ecbe69392','8f6fdb662129e04dc7e3443b6d066c4e96ecc4d74199c77ae9f2a645fddbe4c2',
   jsonb_build_array(jsonb_build_array($from$IS DISTINCT FROM CASE WHEN v_account='' THEN 'write' ELSE 'share' END$from$,$to$IS DISTINCT FROM (CASE WHEN v_account='' THEN 'write' ELSE 'share' END)$to$))),
  ('_authority_crud_storage_v3()','db43d40d3b76afac0e1c66fea195673c2273ec9b4549b420b5d7ac2131870ec0','3325470fdb9ad9538f238f60b8d567d3db9572bf873d1dd858861165ec93c123',
   jsonb_build_array(jsonb_build_array($from$b3c660331e579d57ba84e7965162d5b0e249865bf7a7f2305cc0841ecbe69392$from$,$to$8f6fdb662129e04dc7e3443b6d066c4e96ecc4d74199c77ae9f2a645fddbe4c2$to$))),
  ('_authority_full_contract_storage_v3()','41bc2148f77e18940fd588e6c4d6d0c2d9eb389d39c2352ae931054fe13be8d4','d3a018de5fce1b1524e6ebdfb78c13704241166567dcd1a0cd9af90fceb30a6a',
   jsonb_build_array(jsonb_build_array($from$db43d40d3b76afac0e1c66fea195673c2273ec9b4549b420b5d7ac2131870ec0$from$,$to$3325470fdb9ad9538f238f60b8d567d3db9572bf873d1dd858861165ec93c123$to$))),
  ('authority_metadata_service_account_access_label_ready_v1()','71703540d3ddd62efbb051e1c830d57e29c028dc3b8d2df2509d91ed8827e5aa','f65a3941dce270e3d0b2b00c365697a7c48a9b96651084549d277f978cb605e1',
   jsonb_build_array(jsonb_build_array($from$db43d40d3b76afac0e1c66fea195673c2273ec9b4549b420b5d7ac2131870ec0$from$,$to$3325470fdb9ad9538f238f60b8d567d3db9572bf873d1dd858861165ec93c123$to$),
    jsonb_build_array($from$4c1a2f4491c6a1591e622ec4d2d7801a024cd203438124df0916431750218556$from$,$to$d3a018de5fce1b1524e6ebdfb78c13704241166567dcd1a0cd9af90fceb30a6a$to$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','6db0fc04ec10f9b0b47631ca79dfa967d65d4a13789277e2c39304e1bcab13be','6ab93d681c785836f6472706c26dad05b4017a91478b4b54f1510941e5ed8974',
   jsonb_build_array(jsonb_build_array($from$41bc2148f77e18940fd588e6c4d6d0c2d9eb389d39c2352ae931054fe13be8d4$from$,$to$d3a018de5fce1b1524e6ebdfb78c13704241166567dcd1a0cd9af90fceb30a6a$to$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','ad4ad6ebdabf31fad1bc32649ce6b1a5fb44f9e551bc851d020ef1600a0d375b','45aa83ce239fb78f655897d40aab3d1dc8ccecc82e992e43a3593221716f8c33',
   jsonb_build_array(jsonb_build_array($from$6db0fc04ec10f9b0b47631ca79dfa967d65d4a13789277e2c39304e1bcab13be$from$,$to$6ab93d681c785836f6472706c26dad05b4017a91478b4b54f1510941e5ed8974$to$)))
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
-- Restore the exact preceding draft, including its pre-existing lazy parse.
SET LOCAL check_function_bodies=off;

-- +goose StatementBegin
DO $runtime_contract$
DECLARE patch record; fn regprocedure; previous text; definition text; current_body text; edit jsonb; needle text;
BEGIN
 FOR patch IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','45aa83ce239fb78f655897d40aab3d1dc8ccecc82e992e43a3593221716f8c33','ad4ad6ebdabf31fad1bc32649ce6b1a5fb44f9e551bc851d020ef1600a0d375b',
   jsonb_build_array(jsonb_build_array($from$6ab93d681c785836f6472706c26dad05b4017a91478b4b54f1510941e5ed8974$from$,$to$6db0fc04ec10f9b0b47631ca79dfa967d65d4a13789277e2c39304e1bcab13be$to$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','6ab93d681c785836f6472706c26dad05b4017a91478b4b54f1510941e5ed8974','6db0fc04ec10f9b0b47631ca79dfa967d65d4a13789277e2c39304e1bcab13be',
   jsonb_build_array(jsonb_build_array($from$d3a018de5fce1b1524e6ebdfb78c13704241166567dcd1a0cd9af90fceb30a6a$from$,$to$41bc2148f77e18940fd588e6c4d6d0c2d9eb389d39c2352ae931054fe13be8d4$to$))),
  ('authority_metadata_service_account_access_label_ready_v1()','f65a3941dce270e3d0b2b00c365697a7c48a9b96651084549d277f978cb605e1','71703540d3ddd62efbb051e1c830d57e29c028dc3b8d2df2509d91ed8827e5aa',
   jsonb_build_array(jsonb_build_array($from$d3a018de5fce1b1524e6ebdfb78c13704241166567dcd1a0cd9af90fceb30a6a$from$,$to$4c1a2f4491c6a1591e622ec4d2d7801a024cd203438124df0916431750218556$to$),
    jsonb_build_array($from$3325470fdb9ad9538f238f60b8d567d3db9572bf873d1dd858861165ec93c123$from$,$to$db43d40d3b76afac0e1c66fea195673c2273ec9b4549b420b5d7ac2131870ec0$to$))),
  ('_authority_full_contract_storage_v3()','d3a018de5fce1b1524e6ebdfb78c13704241166567dcd1a0cd9af90fceb30a6a','41bc2148f77e18940fd588e6c4d6d0c2d9eb389d39c2352ae931054fe13be8d4',
   jsonb_build_array(jsonb_build_array($from$3325470fdb9ad9538f238f60b8d567d3db9572bf873d1dd858861165ec93c123$from$,$to$db43d40d3b76afac0e1c66fea195673c2273ec9b4549b420b5d7ac2131870ec0$to$))),
  ('_authority_crud_storage_v3()','3325470fdb9ad9538f238f60b8d567d3db9572bf873d1dd858861165ec93c123','db43d40d3b76afac0e1c66fea195673c2273ec9b4549b420b5d7ac2131870ec0',
   jsonb_build_array(jsonb_build_array($from$8f6fdb662129e04dc7e3443b6d066c4e96ecc4d74199c77ae9f2a645fddbe4c2$from$,$to$b3c660331e579d57ba84e7965162d5b0e249865bf7a7f2305cc0841ecbe69392$to$))),
  ('_authority_metadata_binding_target_hold_v1(text,text,integer,integer,integer)','8f6fdb662129e04dc7e3443b6d066c4e96ecc4d74199c77ae9f2a645fddbe4c2','b3c660331e579d57ba84e7965162d5b0e249865bf7a7f2305cc0841ecbe69392',
   jsonb_build_array(jsonb_build_array($from$IS DISTINCT FROM (CASE WHEN v_account='' THEN 'write' ELSE 'share' END)$from$,$to$IS DISTINCT FROM CASE WHEN v_account='' THEN 'write' ELSE 'share' END$to$)))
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
