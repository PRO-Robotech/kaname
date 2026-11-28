-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Signed withdrawal keeps the original project scope and a tuple watermark.
-- The ordinary registration seat can prove a new Grant to restore that mirror.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registration$
DECLARE patch record; edit jsonb; fn regprocedure; previous text; definition text; current_body text; needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource re-registration requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR patch IN SELECT * FROM (VALUES
  ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
   '832f7d3b0af051166c864f9d969032b72f992ce5f850d22b184728b2d0baa966',
   '06d9361d93ddb4242737ce1837f6da2711d49063c51ecb936f9c433b94dafdec',
   jsonb_build_array(jsonb_build_array($before$ -- Use the closed direct program and exact source reread. A first FULL
 -- project mirror insert must go through the enrolled first-registration
 -- certificate, including when the protected map is empty. An equal or stale
 -- program with no registration effect keeps its existing replay behavior.
 IF proof->>'writer_contract'='2' AND action_value=1
  AND certificate->>'module'<>'iam' AND certificate#>>'{tuple,Relation}'='project'
  AND split_part(certificate#>>'{tuple,User}',':',1)='project'
  AND sources#>'{before,mirror}'='null'::jsonb AND program->'changed'='true'::jsonb
  AND NOT (certificate ? 'initial_access_labels') THEN$before$,$after$ -- First FULL project registration requires the dedicated certificate
 -- even for an empty protected map. Withdrawal retains the canonical scope
 -- and tuple retirement. A newer registration with both rows can continue
 -- to ordinary classification, where recreating the mirror requires Grant.
 IF proof->>'writer_contract'='2' AND action_value=1
  AND certificate->>'module'<>'iam' AND certificate#>>'{tuple,Relation}'='project'
  AND split_part(certificate#>>'{tuple,User}',':',1)='project'
  AND sources#>'{before,mirror}'='null'::jsonb AND program->'changed'='true'::jsonb
  AND NOT (certificate ? 'initial_access_labels')
  AND (
   certificate->'versionless'='false'::jsonb AND program->'physical_applied'='true'::jsonb
   AND certificate#>>'{command,source_version}' NOT IN ('infinity','-infinity')
   AND EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,scopes}') AS saved(scope_row)
    JOIN jsonb_array_elements(certificate->'new_scopes') AS derived(new_scope)
     ON (scope_row->>'project_id',scope_row->>'account_id')=(new_scope->>'ProjectID',new_scope->>'AccountID')
    WHERE new_scope->'Registered'='true'::jsonb
     AND 'project:'||(scope_row->>'project_id')=certificate#>>'{tuple,User}'
   )
   AND EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,retirements}') AS retired(retirement_row)
    WHERE retirement_row->>'relation'='project'
     AND retirement_row->>'subject'=certificate#>>'{tuple,User}'
     AND kaname._authority_resource_registration_version_v2(certificate#>>'{command,source_version}')
      > kaname._authority_resource_registration_version_v2(retirement_row->>'delete_through')
   )
  ) IS DISTINCT FROM true THEN$after$))),
  ('_authority_crud_storage_v3()',
   '6e7c300eed4321b9b204c7f6ef692872f9b5e6b25bee827243b5282a86fba7ad',
   '165b37a5d5fa9d6380129e78669751bc01e6c36fc753ac2606a9d39e5ceaf5aa',
   jsonb_build_array(jsonb_build_array($before$832f7d3b0af051166c864f9d969032b72f992ce5f850d22b184728b2d0baa966$before$,$after$06d9361d93ddb4242737ce1837f6da2711d49063c51ecb936f9c433b94dafdec$after$))),
  ('_authority_full_contract_storage_v3()',
   'ae421377a0d95b308e69a80750864fc6fad60158146da18a08f51276d2591bdd',
   '80e378ccd4e62e017c22582ff82ca967d90c75d8e600cca0cc349e1a820fccf8',
   jsonb_build_array(jsonb_build_array($before$6e7c300eed4321b9b204c7f6ef692872f9b5e6b25bee827243b5282a86fba7ad$before$,$after$165b37a5d5fa9d6380129e78669751bc01e6c36fc753ac2606a9d39e5ceaf5aa$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   '8f0279f35a57a8d4597cd7b47a5b313a4fd665cf3efb8734d0db0ffa7ad0e9a5',
   'd0b3fa0ff916061953cee236e8466739b7d10a8c936bf6bc9c867537ab65d27c',
   jsonb_build_array(jsonb_build_array($before$6e7c300eed4321b9b204c7f6ef692872f9b5e6b25bee827243b5282a86fba7ad$before$,$after$165b37a5d5fa9d6380129e78669751bc01e6c36fc753ac2606a9d39e5ceaf5aa$after$),
    jsonb_build_array($before$ae421377a0d95b308e69a80750864fc6fad60158146da18a08f51276d2591bdd$before$,$after$80e378ccd4e62e017c22582ff82ca967d90c75d8e600cca0cc349e1a820fccf8$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   'a017cdae1723c538fc68f3f63dd21d1dba3e5e75e39be5b2708cb252df15f0a4',
   '48b6080d1017975f2c087cb019c5528a7dded1946e0f0ac7b48e4ff987559de0',
   jsonb_build_array(jsonb_build_array($before$ae421377a0d95b308e69a80750864fc6fad60158146da18a08f51276d2591bdd$before$,$after$80e378ccd4e62e017c22582ff82ca967d90c75d8e600cca0cc349e1a820fccf8$after$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
   '994676097631433e3d4361cf44af6f760c93af4ad210440ea80f5114413eaec8',
   'cf0a0dcd496719216a91d0946a0d81583fa963bd47d9e47a7182d8ce178a48f4',
   jsonb_build_array(jsonb_build_array($before$a017cdae1723c538fc68f3f63dd21d1dba3e5e75e39be5b2708cb252df15f0a4$before$,$after$48b6080d1017975f2c087cb019c5528a7dded1946e0f0ac7b48e4ff987559de0$after$)))
 ) AS rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'resource re-registration predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'resource re-registration edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'resource re-registration replacement differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'resource re-registration installed body differs for %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource re-registration FULL storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$registration$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registration$
DECLARE patch record; edit jsonb; fn regprocedure; previous text; definition text; current_body text; needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource re-registration requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR patch IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
   'cf0a0dcd496719216a91d0946a0d81583fa963bd47d9e47a7182d8ce178a48f4',
   '994676097631433e3d4361cf44af6f760c93af4ad210440ea80f5114413eaec8',
   jsonb_build_array(jsonb_build_array($before$48b6080d1017975f2c087cb019c5528a7dded1946e0f0ac7b48e4ff987559de0$before$,$after$a017cdae1723c538fc68f3f63dd21d1dba3e5e75e39be5b2708cb252df15f0a4$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   '48b6080d1017975f2c087cb019c5528a7dded1946e0f0ac7b48e4ff987559de0',
   'a017cdae1723c538fc68f3f63dd21d1dba3e5e75e39be5b2708cb252df15f0a4',
   jsonb_build_array(jsonb_build_array($before$80e378ccd4e62e017c22582ff82ca967d90c75d8e600cca0cc349e1a820fccf8$before$,$after$ae421377a0d95b308e69a80750864fc6fad60158146da18a08f51276d2591bdd$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   'd0b3fa0ff916061953cee236e8466739b7d10a8c936bf6bc9c867537ab65d27c',
   '8f0279f35a57a8d4597cd7b47a5b313a4fd665cf3efb8734d0db0ffa7ad0e9a5',
   jsonb_build_array(jsonb_build_array($before$80e378ccd4e62e017c22582ff82ca967d90c75d8e600cca0cc349e1a820fccf8$before$,$after$ae421377a0d95b308e69a80750864fc6fad60158146da18a08f51276d2591bdd$after$),
    jsonb_build_array($before$165b37a5d5fa9d6380129e78669751bc01e6c36fc753ac2606a9d39e5ceaf5aa$before$,$after$6e7c300eed4321b9b204c7f6ef692872f9b5e6b25bee827243b5282a86fba7ad$after$))),
  ('_authority_full_contract_storage_v3()',
   '80e378ccd4e62e017c22582ff82ca967d90c75d8e600cca0cc349e1a820fccf8',
   'ae421377a0d95b308e69a80750864fc6fad60158146da18a08f51276d2591bdd',
   jsonb_build_array(jsonb_build_array($before$165b37a5d5fa9d6380129e78669751bc01e6c36fc753ac2606a9d39e5ceaf5aa$before$,$after$6e7c300eed4321b9b204c7f6ef692872f9b5e6b25bee827243b5282a86fba7ad$after$))),
  ('_authority_crud_storage_v3()',
   '165b37a5d5fa9d6380129e78669751bc01e6c36fc753ac2606a9d39e5ceaf5aa',
   '6e7c300eed4321b9b204c7f6ef692872f9b5e6b25bee827243b5282a86fba7ad',
   jsonb_build_array(jsonb_build_array($before$06d9361d93ddb4242737ce1837f6da2711d49063c51ecb936f9c433b94dafdec$before$,$after$832f7d3b0af051166c864f9d969032b72f992ce5f850d22b184728b2d0baa966$after$))),
  ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
   '06d9361d93ddb4242737ce1837f6da2711d49063c51ecb936f9c433b94dafdec',
   '832f7d3b0af051166c864f9d969032b72f992ce5f850d22b184728b2d0baa966',
   jsonb_build_array(jsonb_build_array($before$ -- First FULL project registration requires the dedicated certificate
 -- even for an empty protected map. Withdrawal retains the canonical scope
 -- and tuple retirement. A newer registration with both rows can continue
 -- to ordinary classification, where recreating the mirror requires Grant.
 IF proof->>'writer_contract'='2' AND action_value=1
  AND certificate->>'module'<>'iam' AND certificate#>>'{tuple,Relation}'='project'
  AND split_part(certificate#>>'{tuple,User}',':',1)='project'
  AND sources#>'{before,mirror}'='null'::jsonb AND program->'changed'='true'::jsonb
  AND NOT (certificate ? 'initial_access_labels')
  AND (
   certificate->'versionless'='false'::jsonb AND program->'physical_applied'='true'::jsonb
   AND certificate#>>'{command,source_version}' NOT IN ('infinity','-infinity')
   AND EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,scopes}') AS saved(scope_row)
    JOIN jsonb_array_elements(certificate->'new_scopes') AS derived(new_scope)
     ON (scope_row->>'project_id',scope_row->>'account_id')=(new_scope->>'ProjectID',new_scope->>'AccountID')
    WHERE new_scope->'Registered'='true'::jsonb
     AND 'project:'||(scope_row->>'project_id')=certificate#>>'{tuple,User}'
   )
   AND EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,retirements}') AS retired(retirement_row)
    WHERE retirement_row->>'relation'='project'
     AND retirement_row->>'subject'=certificate#>>'{tuple,User}'
     AND kaname._authority_resource_registration_version_v2(certificate#>>'{command,source_version}')
      > kaname._authority_resource_registration_version_v2(retirement_row->>'delete_through')
   )
  ) IS DISTINCT FROM true THEN$before$,$after$ -- Use the closed direct program and exact source reread. A first FULL
 -- project mirror insert must go through the enrolled first-registration
 -- certificate, including when the protected map is empty. An equal or stale
 -- program with no registration effect keeps its existing replay behavior.
 IF proof->>'writer_contract'='2' AND action_value=1
  AND certificate->>'module'<>'iam' AND certificate#>>'{tuple,Relation}'='project'
  AND split_part(certificate#>>'{tuple,User}',':',1)='project'
  AND sources#>'{before,mirror}'='null'::jsonb AND program->'changed'='true'::jsonb
  AND NOT (certificate ? 'initial_access_labels') THEN$after$)))
 ) AS rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'resource re-registration predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'resource re-registration edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'resource re-registration replacement differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'resource re-registration installed body differs for %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource re-registration FULL storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$registration$;
-- +goose StatementEnd
