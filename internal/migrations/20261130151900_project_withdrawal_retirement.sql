-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A versioned project withdrawal records its cutoff with the root mirror DELETE.
-- The signed cleanup command keeps the existing FGA journal payload and mode.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $withdrawal$
DECLARE patch record; edit jsonb; fn regprocedure; previous text; definition text; current_body text; needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'project withdrawal retirement requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR patch IN SELECT * FROM (VALUES
  ('_authority_resource_unregistration_direct_program_v2(jsonb,jsonb,timestamptz)',
   '8e88012c6babe593a7203c818726d8c768e7f907015c731c1cf115aa59195e8b',
   'f0f6e4cd669c371aeac11b8707ee9925919b9757f61bbc75ddc2127483d54626',
   jsonb_build_array(jsonb_build_array($before$ direct jsonb;part jsonb;before_state jsonb;after_state jsonb;step jsonb;image_rows jsonb;$before$,$after$ direct jsonb;part jsonb;before_state jsonb;after_state jsonb;step jsonb;image_rows jsonb;scope_capture jsonb;$after$),
    jsonb_build_array($before$ object_index integer;work bigint:=0;$before$,$after$ object_index integer;work bigint:=0;retired_project boolean:=false;$after$),
    jsonb_build_array($before$  direct:=kaname._authority_resource_unregistration_mirror_images_v2(object_value,source_version::text);
  work:=work+(direct->>'work')::bigint;$before$,$after$  direct:=kaname._authority_resource_unregistration_mirror_images_v2(object_value,source_version::text);
  work:=work+(direct->>'work')::bigint;
  -- The historical scope row and the current owner certificate must agree.
  -- A journal tuple by itself does not prove that the mirror was withdrawn.
  IF object_index=0 AND direct->'deleted'='true'::jsonb
   AND certificate->>'module'<>'iam' AND certificate->'versionless'='false'::jsonb
   AND isfinite(source_version) AND certificate#>>'{tuple,Relation}'='project'
   AND certificate#>>'{tuple,Object}'=model||':'||identifier THEN
   scope_capture:=kaname._authority_resource_require_capture_v2(p_index,4,model,identifier);
   required:=required||jsonb_build_object(jsonb_build_array(4,model,identifier,'')::text,true);
   SELECT EXISTS (
    SELECT FROM jsonb_array_elements(scope_capture->'states') AS saved(state)
    JOIN jsonb_array_elements(certificate->'old_scopes') AS canonical(scope)
     ON (state->2->>'project_id',state->2->>'account_id')=(scope->>'ProjectID',scope->>'AccountID')
    WHERE scope->'Registered'='true'::jsonb
     AND 'project:'||(scope->>'ProjectID')=certificate#>>'{tuple,User}'
     AND before_state#>>'{mirror,parent_project_id}' IN ('',scope->>'ProjectID')
     AND before_state#>>'{mirror,parent_account_id}' IN ('',scope->>'AccountID')
   ) INTO retired_project;
   work:=work+jsonb_array_length(scope_capture->'states');
  END IF;$after$),
    jsonb_build_array($before$'write_keys',write_keys,'work',work);$before$,$after$'write_keys',write_keys,'work',work,'retired_project',retired_project);$after$))),
  ('_authority_resource_unregistration_journal_rows_v2(jsonb,jsonb)',
   '559ccb301f1c99a57f71910e7407a76e93f20393b88ef7f77c08d96f6bd211cf',
   '71b89727b53f67adc5d63371d92c5b7ece51cae6a50f39c9b5866b6b44688474',
   jsonb_build_array(jsonb_build_array($before$ named boolean:=false;incoming timestamptz;$before$,$after$ named boolean:=false;retire_project boolean:=false;incoming timestamptz;$after$),
    jsonb_build_array($before$   tuple_value:=jsonb_build_object('User',fact->>'subject','Relation',fact->>'relation','Object',target);
   IF NOT tuples$before$,$after$   tuple_value:=jsonb_build_object('User',fact->>'subject','Relation',fact->>'relation','Object',target);
   IF object_index=0 AND p_direct->'retired_project'='true'::jsonb AND tuple_value=p_certificate->'tuple'
    AND fact->>'condition_name'='' AND fact->'condition_params'='{}'::jsonb
    AND kaname._authority_resource_registration_version_v2(fact->>'source_version')<=incoming THEN
    retire_project:=true;
   END IF;
   IF NOT tuples$after$),
    jsonb_build_array($before$   row_value:=jsonb_build_object('tuple',tuple_value,'source_version',version_value,'current_removal',current_removal);
   batch_rows$before$,$after$   row_value:=jsonb_build_object('tuple',tuple_value,'source_version',version_value,'current_removal',current_removal);
   -- This marker belongs to the closed physical program, never the FGA payload.
   IF NOT named AND object_index=0 AND retire_project AND tuple_value=p_certificate->'tuple' THEN
    row_value:=row_value||'{"retire_project":true}'::jsonb;
   END IF;
   batch_rows$after$))),
  ('_authority_resource_unregistration_journal_images_v2(text,jsonb,jsonb,jsonb,jsonb,timestamptz)',
   'bd2c3a71cf82e7a55a4d0b3cd271c0114afd4d18bfa5d1196fb8425493c3fd48',
   '654cf3df1b158f0df82729230e7fce0b23bd1ff90009c86020a6ffee6e9badb6',
   jsonb_build_array(jsonb_build_array($before$ total bigint;work bigint:=0;$before$,$after$ total bigint;work bigint:=0;retire_project boolean;$after$),
    jsonb_build_array($before$item-ARRAY['tuple','source_version','current_removal']<>'{}'::jsonb$before$,$after$item-ARRAY['tuple','source_version','current_removal','retire_project']<>'{}'::jsonb$after$),
    jsonb_build_array($before$  item:=item||jsonb_build_object('source_version',version_value);
  IF p_mode='registration' THEN$before$,$after$  retire_project:=item ? 'retire_project';
  IF retire_project AND (
   p_mode IS DISTINCT FROM 'registration' OR item->'retire_project' IS DISTINCT FROM 'true'::jsonb
   OR tuple_value->>'Relation' IS DISTINCT FROM 'project' OR split_part(tuple_value->>'User',':',1)<>'project'
   OR coalesce(isfinite(version_value),false) IS DISTINCT FROM true OR item->'current_removal' IS DISTINCT FROM 'false'::jsonb
  ) THEN RAISE EXCEPTION 'invalid project withdrawal retirement' USING ERRCODE='42501';END IF;
  item:=(item-'retire_project')||jsonb_build_object('source_version',version_value);
  IF p_mode='registration' THEN$after$),
    jsonb_build_array($before$  IF p_mode<>'versioned' OR tuple_value->>'Relation' NOT IN ('project','parent','owner') THEN CONTINUE;END IF;$before$,$after$  IF (p_mode<>'versioned' AND NOT retire_project) OR tuple_value->>'Relation' NOT IN ('project','parent','owner') THEN CONTINUE;END IF;$after$))),
  ('_authority_resource_unregistration_operation_maximum_v2(jsonb,jsonb)',
   '6b3b5843f48860e9c8179d82ab9073776987df4e35499ea8673f6d1e2c645dfd',
   'cb226bbd718f6bd96a1c766068692f3d856037b803e330d92322c90dc64b2955',
   jsonb_build_array(jsonb_build_array($before$   IF batch->>'mode'='versioned' AND row_value#>>'{tuple,Relation}' IN ('project','parent','owner') THEN$before$,$after$   IF (batch->>'mode'='versioned' AND row_value#>>'{tuple,Relation}' IN ('project','parent','owner'))
    OR row_value->'retire_project'='true'::jsonb THEN$after$))),
  ('_authority_crud_storage_v3()',
   '8d8ce8260d1b29c900457bc92a157127b6b02322f04f35d4c32c00ed07c318d8',
   '76453610011328685219ecbd561be9efc22e7369cdade585c0178b0498ab3662',
   jsonb_build_array(jsonb_build_array($before$8e88012c6babe593a7203c818726d8c768e7f907015c731c1cf115aa59195e8b$before$,$after$f0f6e4cd669c371aeac11b8707ee9925919b9757f61bbc75ddc2127483d54626$after$),
    jsonb_build_array($before$559ccb301f1c99a57f71910e7407a76e93f20393b88ef7f77c08d96f6bd211cf$before$,$after$71b89727b53f67adc5d63371d92c5b7ece51cae6a50f39c9b5866b6b44688474$after$),
    jsonb_build_array($before$bd2c3a71cf82e7a55a4d0b3cd271c0114afd4d18bfa5d1196fb8425493c3fd48$before$,$after$654cf3df1b158f0df82729230e7fce0b23bd1ff90009c86020a6ffee6e9badb6$after$),
    jsonb_build_array($before$6b3b5843f48860e9c8179d82ab9073776987df4e35499ea8673f6d1e2c645dfd$before$,$after$cb226bbd718f6bd96a1c766068692f3d856037b803e330d92322c90dc64b2955$after$))),
  ('_authority_full_contract_storage_v3()',
   '19d9ae535eac5675a4ed832004648fa1f5359fd086f00451703687b02c538395',
   '1ccd5af38c3786496d374553b10fb0f51edd86c97db37aa86805da389ba876d5',
   jsonb_build_array(jsonb_build_array($before$8d8ce8260d1b29c900457bc92a157127b6b02322f04f35d4c32c00ed07c318d8$before$,$after$76453610011328685219ecbd561be9efc22e7369cdade585c0178b0498ab3662$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   '0b05acf9141fc9fe9e37fe42d2e208c0faf9586ba819d96693c5f3ce1a26ac63',
   '3fdbf7653da10a8f6f93c9857f7f59378adbfbfc5ac9741b4334b1489f597338',
   jsonb_build_array(jsonb_build_array($before$8d8ce8260d1b29c900457bc92a157127b6b02322f04f35d4c32c00ed07c318d8$before$,$after$76453610011328685219ecbd561be9efc22e7369cdade585c0178b0498ab3662$after$),
    jsonb_build_array($before$19d9ae535eac5675a4ed832004648fa1f5359fd086f00451703687b02c538395$before$,$after$1ccd5af38c3786496d374553b10fb0f51edd86c97db37aa86805da389ba876d5$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   '210dfab05c9d54d62f32aa9b04c956875b7c4c380dfe397fcf8efe9d95fb3c5b',
   '25c8ddea1ca68f01ab3d5d4466e6a5341ec657b151feac80b68c301285917e07',
   jsonb_build_array(jsonb_build_array($before$19d9ae535eac5675a4ed832004648fa1f5359fd086f00451703687b02c538395$before$,$after$1ccd5af38c3786496d374553b10fb0f51edd86c97db37aa86805da389ba876d5$after$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
   '12f33e9c0065f09bb2b61b95572cc158842488a06d8b1b8689805142233493f3',
   '7695d05fadf42cafe66e451ef065b61cf845cd64bb13cf3523946d4757354967',
   jsonb_build_array(jsonb_build_array($before$210dfab05c9d54d62f32aa9b04c956875b7c4c380dfe397fcf8efe9d95fb3c5b$before$,$after$25c8ddea1ca68f01ab3d5d4466e6a5341ec657b151feac80b68c301285917e07$after$)))
 ) AS rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'project withdrawal retirement predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'project withdrawal retirement edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'project withdrawal retirement replacement differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'project withdrawal retirement installed body differs for %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'project withdrawal retirement FULL storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$withdrawal$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $withdrawal$
DECLARE patch record; edit jsonb; fn regprocedure; previous text; definition text; current_body text; needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'project withdrawal retirement requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR patch IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
   '7695d05fadf42cafe66e451ef065b61cf845cd64bb13cf3523946d4757354967',
   '12f33e9c0065f09bb2b61b95572cc158842488a06d8b1b8689805142233493f3',
   jsonb_build_array(jsonb_build_array($before$25c8ddea1ca68f01ab3d5d4466e6a5341ec657b151feac80b68c301285917e07$before$,$after$210dfab05c9d54d62f32aa9b04c956875b7c4c380dfe397fcf8efe9d95fb3c5b$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   '25c8ddea1ca68f01ab3d5d4466e6a5341ec657b151feac80b68c301285917e07',
   '210dfab05c9d54d62f32aa9b04c956875b7c4c380dfe397fcf8efe9d95fb3c5b',
   jsonb_build_array(jsonb_build_array($before$1ccd5af38c3786496d374553b10fb0f51edd86c97db37aa86805da389ba876d5$before$,$after$19d9ae535eac5675a4ed832004648fa1f5359fd086f00451703687b02c538395$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   '3fdbf7653da10a8f6f93c9857f7f59378adbfbfc5ac9741b4334b1489f597338',
   '0b05acf9141fc9fe9e37fe42d2e208c0faf9586ba819d96693c5f3ce1a26ac63',
   jsonb_build_array(jsonb_build_array($before$1ccd5af38c3786496d374553b10fb0f51edd86c97db37aa86805da389ba876d5$before$,$after$19d9ae535eac5675a4ed832004648fa1f5359fd086f00451703687b02c538395$after$),
    jsonb_build_array($before$76453610011328685219ecbd561be9efc22e7369cdade585c0178b0498ab3662$before$,$after$8d8ce8260d1b29c900457bc92a157127b6b02322f04f35d4c32c00ed07c318d8$after$))),
  ('_authority_full_contract_storage_v3()',
   '1ccd5af38c3786496d374553b10fb0f51edd86c97db37aa86805da389ba876d5',
   '19d9ae535eac5675a4ed832004648fa1f5359fd086f00451703687b02c538395',
   jsonb_build_array(jsonb_build_array($before$76453610011328685219ecbd561be9efc22e7369cdade585c0178b0498ab3662$before$,$after$8d8ce8260d1b29c900457bc92a157127b6b02322f04f35d4c32c00ed07c318d8$after$))),
  ('_authority_crud_storage_v3()',
   '76453610011328685219ecbd561be9efc22e7369cdade585c0178b0498ab3662',
   '8d8ce8260d1b29c900457bc92a157127b6b02322f04f35d4c32c00ed07c318d8',
   jsonb_build_array(jsonb_build_array($before$cb226bbd718f6bd96a1c766068692f3d856037b803e330d92322c90dc64b2955$before$,$after$6b3b5843f48860e9c8179d82ab9073776987df4e35499ea8673f6d1e2c645dfd$after$),
    jsonb_build_array($before$654cf3df1b158f0df82729230e7fce0b23bd1ff90009c86020a6ffee6e9badb6$before$,$after$bd2c3a71cf82e7a55a4d0b3cd271c0114afd4d18bfa5d1196fb8425493c3fd48$after$),
    jsonb_build_array($before$71b89727b53f67adc5d63371d92c5b7ece51cae6a50f39c9b5866b6b44688474$before$,$after$559ccb301f1c99a57f71910e7407a76e93f20393b88ef7f77c08d96f6bd211cf$after$),
    jsonb_build_array($before$f0f6e4cd669c371aeac11b8707ee9925919b9757f61bbc75ddc2127483d54626$before$,$after$8e88012c6babe593a7203c818726d8c768e7f907015c731c1cf115aa59195e8b$after$))),
  ('_authority_resource_unregistration_operation_maximum_v2(jsonb,jsonb)',
   'cb226bbd718f6bd96a1c766068692f3d856037b803e330d92322c90dc64b2955',
   '6b3b5843f48860e9c8179d82ab9073776987df4e35499ea8673f6d1e2c645dfd',
   jsonb_build_array(jsonb_build_array($before$   IF (batch->>'mode'='versioned' AND row_value#>>'{tuple,Relation}' IN ('project','parent','owner'))
    OR row_value->'retire_project'='true'::jsonb THEN$before$,$after$   IF batch->>'mode'='versioned' AND row_value#>>'{tuple,Relation}' IN ('project','parent','owner') THEN$after$))),
  ('_authority_resource_unregistration_journal_images_v2(text,jsonb,jsonb,jsonb,jsonb,timestamptz)',
   '654cf3df1b158f0df82729230e7fce0b23bd1ff90009c86020a6ffee6e9badb6',
   'bd2c3a71cf82e7a55a4d0b3cd271c0114afd4d18bfa5d1196fb8425493c3fd48',
   jsonb_build_array(jsonb_build_array($before$  IF (p_mode<>'versioned' AND NOT retire_project) OR tuple_value->>'Relation' NOT IN ('project','parent','owner') THEN CONTINUE;END IF;$before$,$after$  IF p_mode<>'versioned' OR tuple_value->>'Relation' NOT IN ('project','parent','owner') THEN CONTINUE;END IF;$after$),
    jsonb_build_array($before$  retire_project:=item ? 'retire_project';
  IF retire_project AND (
   p_mode IS DISTINCT FROM 'registration' OR item->'retire_project' IS DISTINCT FROM 'true'::jsonb
   OR tuple_value->>'Relation' IS DISTINCT FROM 'project' OR split_part(tuple_value->>'User',':',1)<>'project'
   OR coalesce(isfinite(version_value),false) IS DISTINCT FROM true OR item->'current_removal' IS DISTINCT FROM 'false'::jsonb
  ) THEN RAISE EXCEPTION 'invalid project withdrawal retirement' USING ERRCODE='42501';END IF;
  item:=(item-'retire_project')||jsonb_build_object('source_version',version_value);
  IF p_mode='registration' THEN$before$,$after$  item:=item||jsonb_build_object('source_version',version_value);
  IF p_mode='registration' THEN$after$),
    jsonb_build_array($before$item-ARRAY['tuple','source_version','current_removal','retire_project']<>'{}'::jsonb$before$,$after$item-ARRAY['tuple','source_version','current_removal']<>'{}'::jsonb$after$),
    jsonb_build_array($before$ total bigint;work bigint:=0;retire_project boolean;$before$,$after$ total bigint;work bigint:=0;$after$))),
  ('_authority_resource_unregistration_journal_rows_v2(jsonb,jsonb)',
   '71b89727b53f67adc5d63371d92c5b7ece51cae6a50f39c9b5866b6b44688474',
   '559ccb301f1c99a57f71910e7407a76e93f20393b88ef7f77c08d96f6bd211cf',
   jsonb_build_array(jsonb_build_array($before$   row_value:=jsonb_build_object('tuple',tuple_value,'source_version',version_value,'current_removal',current_removal);
   -- This marker belongs to the closed physical program, never the FGA payload.
   IF NOT named AND object_index=0 AND retire_project AND tuple_value=p_certificate->'tuple' THEN
    row_value:=row_value||'{"retire_project":true}'::jsonb;
   END IF;
   batch_rows$before$,$after$   row_value:=jsonb_build_object('tuple',tuple_value,'source_version',version_value,'current_removal',current_removal);
   batch_rows$after$),
    jsonb_build_array($before$   tuple_value:=jsonb_build_object('User',fact->>'subject','Relation',fact->>'relation','Object',target);
   IF object_index=0 AND p_direct->'retired_project'='true'::jsonb AND tuple_value=p_certificate->'tuple'
    AND fact->>'condition_name'='' AND fact->'condition_params'='{}'::jsonb
    AND kaname._authority_resource_registration_version_v2(fact->>'source_version')<=incoming THEN
    retire_project:=true;
   END IF;
   IF NOT tuples$before$,$after$   tuple_value:=jsonb_build_object('User',fact->>'subject','Relation',fact->>'relation','Object',target);
   IF NOT tuples$after$),
    jsonb_build_array($before$ named boolean:=false;retire_project boolean:=false;incoming timestamptz;$before$,$after$ named boolean:=false;incoming timestamptz;$after$))),
  ('_authority_resource_unregistration_direct_program_v2(jsonb,jsonb,timestamptz)',
   'f0f6e4cd669c371aeac11b8707ee9925919b9757f61bbc75ddc2127483d54626',
   '8e88012c6babe593a7203c818726d8c768e7f907015c731c1cf115aa59195e8b',
   jsonb_build_array(jsonb_build_array($before$'write_keys',write_keys,'work',work,'retired_project',retired_project);$before$,$after$'write_keys',write_keys,'work',work);$after$),
    jsonb_build_array($before$  direct:=kaname._authority_resource_unregistration_mirror_images_v2(object_value,source_version::text);
  work:=work+(direct->>'work')::bigint;
  -- The historical scope row and the current owner certificate must agree.
  -- A journal tuple by itself does not prove that the mirror was withdrawn.
  IF object_index=0 AND direct->'deleted'='true'::jsonb
   AND certificate->>'module'<>'iam' AND certificate->'versionless'='false'::jsonb
   AND isfinite(source_version) AND certificate#>>'{tuple,Relation}'='project'
   AND certificate#>>'{tuple,Object}'=model||':'||identifier THEN
   scope_capture:=kaname._authority_resource_require_capture_v2(p_index,4,model,identifier);
   required:=required||jsonb_build_object(jsonb_build_array(4,model,identifier,'')::text,true);
   SELECT EXISTS (
    SELECT FROM jsonb_array_elements(scope_capture->'states') AS saved(state)
    JOIN jsonb_array_elements(certificate->'old_scopes') AS canonical(scope)
     ON (state->2->>'project_id',state->2->>'account_id')=(scope->>'ProjectID',scope->>'AccountID')
    WHERE scope->'Registered'='true'::jsonb
     AND 'project:'||(scope->>'ProjectID')=certificate#>>'{tuple,User}'
     AND before_state#>>'{mirror,parent_project_id}' IN ('',scope->>'ProjectID')
     AND before_state#>>'{mirror,parent_account_id}' IN ('',scope->>'AccountID')
   ) INTO retired_project;
   work:=work+jsonb_array_length(scope_capture->'states');
  END IF;$before$,$after$  direct:=kaname._authority_resource_unregistration_mirror_images_v2(object_value,source_version::text);
  work:=work+(direct->>'work')::bigint;$after$),
    jsonb_build_array($before$ object_index integer;work bigint:=0;retired_project boolean:=false;$before$,$after$ object_index integer;work bigint:=0;$after$),
    jsonb_build_array($before$ direct jsonb;part jsonb;before_state jsonb;after_state jsonb;step jsonb;image_rows jsonb;scope_capture jsonb;$before$,$after$ direct jsonb;part jsonb;before_state jsonb;after_state jsonb;step jsonb;image_rows jsonb;$after$)))
 ) AS rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'project withdrawal retirement predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'project withdrawal retirement edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'project withdrawal retirement replacement differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'project withdrawal retirement installed body differs for %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'project withdrawal retirement FULL storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$withdrawal$;
-- +goose StatementEnd
