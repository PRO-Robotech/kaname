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
   '5d11f3881b051a4b51e763c256b0216081b970a195c93ecaacc5d26985e8082d',
   '8d8ce8260d1b29c900457bc92a157127b6b02322f04f35d4c32c00ed07c318d8',
   jsonb_build_array(jsonb_build_array($before$832f7d3b0af051166c864f9d969032b72f992ce5f850d22b184728b2d0baa966$before$,$after$06d9361d93ddb4242737ce1837f6da2711d49063c51ecb936f9c433b94dafdec$after$))),
  ('_authority_full_contract_storage_v3()',
   '97ef023bf48a9332ae0b33076f5c21d30d4b424e6eeee8efba789fbd0956b2b2',
   '19d9ae535eac5675a4ed832004648fa1f5359fd086f00451703687b02c538395',
   jsonb_build_array(jsonb_build_array($before$5d11f3881b051a4b51e763c256b0216081b970a195c93ecaacc5d26985e8082d$before$,$after$8d8ce8260d1b29c900457bc92a157127b6b02322f04f35d4c32c00ed07c318d8$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   '651d0e2234bfa006377710961ecc84f6718fc4bf62132da4ce39b1a6845e7df2',
   '0b05acf9141fc9fe9e37fe42d2e208c0faf9586ba819d96693c5f3ce1a26ac63',
   jsonb_build_array(jsonb_build_array($before$5d11f3881b051a4b51e763c256b0216081b970a195c93ecaacc5d26985e8082d$before$,$after$8d8ce8260d1b29c900457bc92a157127b6b02322f04f35d4c32c00ed07c318d8$after$),
    jsonb_build_array($before$97ef023bf48a9332ae0b33076f5c21d30d4b424e6eeee8efba789fbd0956b2b2$before$,$after$19d9ae535eac5675a4ed832004648fa1f5359fd086f00451703687b02c538395$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   'a363af5e16a282902d51d4944b8da27799203c2446a4b81bc817618d7322d16b',
   '210dfab05c9d54d62f32aa9b04c956875b7c4c380dfe397fcf8efe9d95fb3c5b',
   jsonb_build_array(jsonb_build_array($before$97ef023bf48a9332ae0b33076f5c21d30d4b424e6eeee8efba789fbd0956b2b2$before$,$after$19d9ae535eac5675a4ed832004648fa1f5359fd086f00451703687b02c538395$after$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
   '1ffc88370b697aa570498f90d6f935f4406397682811507b9458660dfcb5ee48',
   '12f33e9c0065f09bb2b61b95572cc158842488a06d8b1b8689805142233493f3',
   jsonb_build_array(jsonb_build_array($before$a363af5e16a282902d51d4944b8da27799203c2446a4b81bc817618d7322d16b$before$,$after$210dfab05c9d54d62f32aa9b04c956875b7c4c380dfe397fcf8efe9d95fb3c5b$after$)))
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
   '12f33e9c0065f09bb2b61b95572cc158842488a06d8b1b8689805142233493f3',
   '1ffc88370b697aa570498f90d6f935f4406397682811507b9458660dfcb5ee48',
   jsonb_build_array(jsonb_build_array($before$210dfab05c9d54d62f32aa9b04c956875b7c4c380dfe397fcf8efe9d95fb3c5b$before$,$after$a363af5e16a282902d51d4944b8da27799203c2446a4b81bc817618d7322d16b$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   '210dfab05c9d54d62f32aa9b04c956875b7c4c380dfe397fcf8efe9d95fb3c5b',
   'a363af5e16a282902d51d4944b8da27799203c2446a4b81bc817618d7322d16b',
   jsonb_build_array(jsonb_build_array($before$19d9ae535eac5675a4ed832004648fa1f5359fd086f00451703687b02c538395$before$,$after$97ef023bf48a9332ae0b33076f5c21d30d4b424e6eeee8efba789fbd0956b2b2$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   '0b05acf9141fc9fe9e37fe42d2e208c0faf9586ba819d96693c5f3ce1a26ac63',
   '651d0e2234bfa006377710961ecc84f6718fc4bf62132da4ce39b1a6845e7df2',
   jsonb_build_array(jsonb_build_array($before$19d9ae535eac5675a4ed832004648fa1f5359fd086f00451703687b02c538395$before$,$after$97ef023bf48a9332ae0b33076f5c21d30d4b424e6eeee8efba789fbd0956b2b2$after$),
    jsonb_build_array($before$8d8ce8260d1b29c900457bc92a157127b6b02322f04f35d4c32c00ed07c318d8$before$,$after$5d11f3881b051a4b51e763c256b0216081b970a195c93ecaacc5d26985e8082d$after$))),
  ('_authority_full_contract_storage_v3()',
   '19d9ae535eac5675a4ed832004648fa1f5359fd086f00451703687b02c538395',
   '97ef023bf48a9332ae0b33076f5c21d30d4b424e6eeee8efba789fbd0956b2b2',
   jsonb_build_array(jsonb_build_array($before$8d8ce8260d1b29c900457bc92a157127b6b02322f04f35d4c32c00ed07c318d8$before$,$after$5d11f3881b051a4b51e763c256b0216081b970a195c93ecaacc5d26985e8082d$after$))),
  ('_authority_crud_storage_v3()',
   '8d8ce8260d1b29c900457bc92a157127b6b02322f04f35d4c32c00ed07c318d8',
   '5d11f3881b051a4b51e763c256b0216081b970a195c93ecaacc5d26985e8082d',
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
