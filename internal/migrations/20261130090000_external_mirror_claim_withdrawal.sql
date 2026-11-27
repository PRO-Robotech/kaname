-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Acceptance: docs/engineering/acceptance/unregistration-revokes-its-grants.md

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE
 item record;edit jsonb;changed record;fn regprocedure;before_body text;after_body text;definition text;marker text;
 old_hash text;new_hash text;digests jsonb:='{}';
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'external withdrawal requires intact authority storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('_authority_withdrawal_registry_certificate_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb)',jsonb_build_array(
  jsonb_build_array($old$ proposal jsonb;step jsonb;$old$,$new$ carrier_cache jsonb:='{}';held_row jsonb;remaining_ancestors jsonb;
 removed_type text;removed_id text;source_kind integer;
 proposal jsonb;step jsonb;$new$),
  jsonb_build_array($old$ FOR entry IN SELECT key,value FROM jsonb_each(p_census->'bindings') ORDER BY key COLLATE "C" LOOP$old$,$new$ -- A deleted mirror makes all of its ACTIVE member contributions absent.
 -- Only canonical old rows of the verified removal coordinates are retired.
 FOR entry IN SELECT value AS key FROM jsonb_array_elements(p_keys) LOOP
  removed_type:=entry.key->>'Type';removed_id:=entry.key->>'ID';
  FOREACH source_kind IN ARRAY ARRAY[21,22] LOOP
   capture:=kaname._authority_resource_require_capture_v2(p_index,source_kind,removed_type,removed_id);
   capture_key:=jsonb_build_array(source_kind,removed_type,removed_id,'')::text;
   required:=required||jsonb_build_object(capture_key,true);
   FOR held_row IN SELECT value->2 FROM jsonb_array_elements(capture->'states') LOOP
    work:=work+1;
    IF work>100000 THEN RAISE EXCEPTION 'deleted mirror claim census exceeds budget' USING ERRCODE='54000';END IF;
    IF source_kind=21 THEN
     IF (held_row->>'object_type',held_row->>'object_id') IS DISTINCT FROM (removed_type,removed_id) THEN
      RAISE EXCEPTION 'deleted mirror member coordinate mismatch' USING ERRCODE='42501';END IF;
     IF held_row->>'verification_status' IS DISTINCT FROM 'ACTIVE' THEN CONTINUE;END IF;
    ELSE
     IF (held_row->>'member_object_type',held_row->>'member_object_id') IS DISTINCT FROM (removed_type,removed_id) THEN
      RAISE EXCEPTION 'deleted mirror ledger coordinate mismatch' USING ERRCODE='42501';END IF;
     IF held_row->>'source' IS DISTINCT FROM 'member' THEN CONTINUE;END IF;
    END IF;
    binding_id:=held_row->>'binding_id';
    IF NOT carrier_cache ? coalesce(binding_id,'') THEN
     capture:=kaname._authority_resource_require_capture_v2(p_index,8,'binding',binding_id);
     IF jsonb_array_length(capture->'states')<>1 OR capture#>>'{states,0,2,id}' IS DISTINCT FROM binding_id THEN
      RAISE EXCEPTION 'deleted mirror carrier missing' USING ERRCODE='42501';END IF;
     required:=required||jsonb_build_object(jsonb_build_array(8,'binding',binding_id,'')::text,true);
     carrier_cache:=carrier_cache||jsonb_build_object(binding_id,coalesce(p_bindings->binding_id,capture#>'{states,0,2}'));
    END IF;
    new_binding:=carrier_cache->binding_id;
    -- Revocation in this same program already retires the binding's tuples.
    IF new_binding->>'status' IS DISTINCT FROM 'ACTIVE' OR new_binding->'revoked_at' IS DISTINCT FROM 'null'::jsonb THEN CONTINUE;END IF;
    IF source_kind=21 THEN
     IF held_row->>'role_id' IS DISTINCT FROM new_binding->>'role_id' THEN
      RAISE EXCEPTION 'deleted mirror member role mismatch' USING ERRCODE='42501';END IF;
     members:=members||jsonb_build_array(held_row);
    ELSE
     claims:=claims||jsonb_build_array(held_row);
    END IF;
    write_sources:=write_sources||jsonb_build_object(capture_key,true);
   END LOOP;
  END LOOP;
 END LOOP;
 FOR entry IN SELECT key,value FROM jsonb_each(p_census->'bindings') ORDER BY key COLLATE "C" LOOP$new$),
  jsonb_build_array($old$  IF NOT final_selectors ? coalesce(role_id,'')
$old$,$new$  IF (NOT final_selectors ? coalesce(role_id,'') AND old_binding->'target' IS NOT DISTINCT FROM new_binding->'target')
$new$),
  jsonb_build_array($old$   FROM rows WHERE typ IN ('registry.registries','registry.repositories')
$old$,$new$   FROM rows WHERE typ<>'' AND typ NOT LIKE 'iam.%'
$new$),
  jsonb_build_array($old$   IF graph->'present' IS DISTINCT FROM 'true'::jsonb OR EXISTS (
    SELECT 1 FROM jsonb_array_elements(graph->'ancestors') a
    WHERE p_keys @> jsonb_build_array(jsonb_build_object('Type',a->>'object_type','ID',a->>'object_id'))
   ) THEN CONTINUE;END IF;$old$,$new$   IF graph->'present' IS DISTINCT FROM 'true'::jsonb THEN CONTINUE;END IF;
   SELECT coalesce(jsonb_agg(a ORDER BY n),'[]') INTO remaining_ancestors
   FROM jsonb_array_elements(graph->'ancestors') WITH ORDINALITY AS parents(a,n)
   WHERE NOT p_keys @> jsonb_build_array(jsonb_build_object('Type',a->>'object_type','ID',a->>'object_id'));$new$),
  jsonb_build_array($old$    new_role:=p_roles->role_id;new_index:=p_index;$old$,$new$    new_index:=p_index;
    IF final_selectors ? role_id THEN
    new_role:=p_roles->role_id;$new$),
  jsonb_build_array($old$   new_desired:=kaname._authority_resource_coordinate_certificate_v2(new_index,p_catalog,binding_id,graph,proposal->'after');$old$,$new$   new_desired:=kaname._authority_resource_coordinate_certificate_v2(new_index,p_catalog,binding_id,
    jsonb_set(graph,'{ancestors}',remaining_ancestors),proposal->'after');$new$),
  jsonb_build_array($old$    IF new_binding->'target' IS DISTINCT FROM old_binding->'target' THEN$old$,$new$    END IF;
    IF new_binding->'target' IS DISTINCT FROM old_binding->'target' THEN$new$)
 )),
 ('_authority_resource_unregistration_maximum_v2(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb)',jsonb_build_array(
  jsonb_build_array($old$ FOR k IN SELECT jsonb_object_keys(model_targets) LOOP$old$,$new$ -- A claim's tuple may land on an ancestor or scope other than its member.
 -- Derive the complete fold target set from the server-proved subtraction.
 FOR row_value IN SELECT value FROM jsonb_array_elements(p_verified#>'{registry,claims}') LOOP
  model_targets:=model_targets||jsonb_build_object(row_value->>'object',true);
 END LOOP;
 FOR k IN SELECT jsonb_object_keys(model_targets) LOOP$new$)
 )),
 ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)',jsonb_build_array(
  jsonb_build_array($old$ IF p_type IS NULL OR p_type NOT IN ('registry.registries','registry.repositories')$old$,$new$ IF p_type IS NULL OR p_type LIKE 'iam.%' OR p_type !~ '^[^.]+\.[^.]+$'$new$)
 )),
 ('_authority_resource_object_certificate_v2(jsonb,jsonb,jsonb,jsonb)',jsonb_build_array(
  jsonb_build_array($old$  IF model IS DISTINCT FROM (CASE root_type
   WHEN 'registry.registries' THEN 'registry_registry' WHEN 'registry.repositories' THEN 'registry_repository' END) THEN
   RAISE EXCEPTION 'noncanonical Registry removal identity' USING ERRCODE='42501';END IF;$old$,$new$  IF root_type LIKE 'iam.%' OR root_type !~ '^[^.]+\.[^.]+$'
  OR (root_type='registry.registries' AND model<>'registry_registry')
  OR (root_type='registry.repositories' AND model<>'registry_repository') THEN
   RAISE EXCEPTION 'noncanonical external removal identity' USING ERRCODE='42501';END IF;$new$)
 )),
 ('_authority_crud_storage_v3()','[]'::jsonb),
 ('_authority_full_contract_storage_v3()','[]'::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()','[]'::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)','[]'::jsonb),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)','[]'::jsonb)
 ) AS expected(signature,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF length(edit->>0)=0 OR length(after_body)-length(replace(after_body,edit->>0,''))<>length(edit->>0) THEN
    RAISE EXCEPTION 'external withdrawal replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  IF item.edits='[]'::jsonb THEN
   FOR changed IN SELECT key,value FROM jsonb_each_text(digests) LOOP
    after_body:=replace(after_body,changed.key,changed.value);
   END LOOP;
  END IF;
  IF before_body=after_body THEN
   RAISE EXCEPTION 'external withdrawal storage seal input missing: %',item.signature USING ERRCODE='55000';
  END IF;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR length(definition)-length(replace(definition,marker||before_body||marker,''))<>length(marker||before_body||marker) THEN
   RAISE EXCEPTION 'external withdrawal function definition ambiguous: %',item.signature USING ERRCODE='55000';
  END IF;
  old_hash:=encode(sha256(convert_to(before_body,'UTF8')),'hex');
  new_hash:=encode(sha256(convert_to(after_body,'UTF8')),'hex');
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn) IS DISTINCT FROM new_hash THEN
   RAISE EXCEPTION 'external withdrawal installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  digests:=digests||jsonb_build_object(old_hash,new_hash);
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'external withdrawal storage seal failed' USING ERRCODE='55000';
 END IF;
END;
$repin$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE
 item record;edit jsonb;changed record;fn regprocedure;before_body text;after_body text;definition text;marker text;
 old_hash text;new_hash text;digests jsonb:='{}';
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'external withdrawal requires intact authority storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('_authority_withdrawal_registry_certificate_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb)',jsonb_build_array(
  jsonb_build_array($old$    END IF;
    IF new_binding->'target' IS DISTINCT FROM old_binding->'target' THEN$old$,$new$    IF new_binding->'target' IS DISTINCT FROM old_binding->'target' THEN$new$),
  jsonb_build_array($old$   new_desired:=kaname._authority_resource_coordinate_certificate_v2(new_index,p_catalog,binding_id,
    jsonb_set(graph,'{ancestors}',remaining_ancestors),proposal->'after');$old$,$new$   new_desired:=kaname._authority_resource_coordinate_certificate_v2(new_index,p_catalog,binding_id,graph,proposal->'after');$new$),
  jsonb_build_array($old$    new_index:=p_index;
    IF final_selectors ? role_id THEN
    new_role:=p_roles->role_id;$old$,$new$    new_role:=p_roles->role_id;new_index:=p_index;$new$),
  jsonb_build_array($old$   IF graph->'present' IS DISTINCT FROM 'true'::jsonb THEN CONTINUE;END IF;
   SELECT coalesce(jsonb_agg(a ORDER BY n),'[]') INTO remaining_ancestors
   FROM jsonb_array_elements(graph->'ancestors') WITH ORDINALITY AS parents(a,n)
   WHERE NOT p_keys @> jsonb_build_array(jsonb_build_object('Type',a->>'object_type','ID',a->>'object_id'));$old$,$new$   IF graph->'present' IS DISTINCT FROM 'true'::jsonb OR EXISTS (
    SELECT 1 FROM jsonb_array_elements(graph->'ancestors') a
    WHERE p_keys @> jsonb_build_array(jsonb_build_object('Type',a->>'object_type','ID',a->>'object_id'))
   ) THEN CONTINUE;END IF;$new$),
  jsonb_build_array($old$   FROM rows WHERE typ<>'' AND typ NOT LIKE 'iam.%'
$old$,$new$   FROM rows WHERE typ IN ('registry.registries','registry.repositories')
$new$),
  jsonb_build_array($old$  IF (NOT final_selectors ? coalesce(role_id,'') AND old_binding->'target' IS NOT DISTINCT FROM new_binding->'target')
$old$,$new$  IF NOT final_selectors ? coalesce(role_id,'')
$new$),
  jsonb_build_array($old$ -- A deleted mirror makes all of its ACTIVE member contributions absent.
 -- Only canonical old rows of the verified removal coordinates are retired.
 FOR entry IN SELECT value AS key FROM jsonb_array_elements(p_keys) LOOP
  removed_type:=entry.key->>'Type';removed_id:=entry.key->>'ID';
  FOREACH source_kind IN ARRAY ARRAY[21,22] LOOP
   capture:=kaname._authority_resource_require_capture_v2(p_index,source_kind,removed_type,removed_id);
   capture_key:=jsonb_build_array(source_kind,removed_type,removed_id,'')::text;
   required:=required||jsonb_build_object(capture_key,true);
   FOR held_row IN SELECT value->2 FROM jsonb_array_elements(capture->'states') LOOP
    work:=work+1;
    IF work>100000 THEN RAISE EXCEPTION 'deleted mirror claim census exceeds budget' USING ERRCODE='54000';END IF;
    IF source_kind=21 THEN
     IF (held_row->>'object_type',held_row->>'object_id') IS DISTINCT FROM (removed_type,removed_id) THEN
      RAISE EXCEPTION 'deleted mirror member coordinate mismatch' USING ERRCODE='42501';END IF;
     IF held_row->>'verification_status' IS DISTINCT FROM 'ACTIVE' THEN CONTINUE;END IF;
    ELSE
     IF (held_row->>'member_object_type',held_row->>'member_object_id') IS DISTINCT FROM (removed_type,removed_id) THEN
      RAISE EXCEPTION 'deleted mirror ledger coordinate mismatch' USING ERRCODE='42501';END IF;
     IF held_row->>'source' IS DISTINCT FROM 'member' THEN CONTINUE;END IF;
    END IF;
    binding_id:=held_row->>'binding_id';
    IF NOT carrier_cache ? coalesce(binding_id,'') THEN
     capture:=kaname._authority_resource_require_capture_v2(p_index,8,'binding',binding_id);
     IF jsonb_array_length(capture->'states')<>1 OR capture#>>'{states,0,2,id}' IS DISTINCT FROM binding_id THEN
      RAISE EXCEPTION 'deleted mirror carrier missing' USING ERRCODE='42501';END IF;
     required:=required||jsonb_build_object(jsonb_build_array(8,'binding',binding_id,'')::text,true);
     carrier_cache:=carrier_cache||jsonb_build_object(binding_id,coalesce(p_bindings->binding_id,capture#>'{states,0,2}'));
    END IF;
    new_binding:=carrier_cache->binding_id;
    -- Revocation in this same program already retires the binding's tuples.
    IF new_binding->>'status' IS DISTINCT FROM 'ACTIVE' OR new_binding->'revoked_at' IS DISTINCT FROM 'null'::jsonb THEN CONTINUE;END IF;
    IF source_kind=21 THEN
     IF held_row->>'role_id' IS DISTINCT FROM new_binding->>'role_id' THEN
      RAISE EXCEPTION 'deleted mirror member role mismatch' USING ERRCODE='42501';END IF;
     members:=members||jsonb_build_array(held_row);
    ELSE
     claims:=claims||jsonb_build_array(held_row);
    END IF;
    write_sources:=write_sources||jsonb_build_object(capture_key,true);
   END LOOP;
  END LOOP;
 END LOOP;
 FOR entry IN SELECT key,value FROM jsonb_each(p_census->'bindings') ORDER BY key COLLATE "C" LOOP$old$,$new$ FOR entry IN SELECT key,value FROM jsonb_each(p_census->'bindings') ORDER BY key COLLATE "C" LOOP$new$),
  jsonb_build_array($old$ carrier_cache jsonb:='{}';held_row jsonb;remaining_ancestors jsonb;
 removed_type text;removed_id text;source_kind integer;
 proposal jsonb;step jsonb;$old$,$new$ proposal jsonb;step jsonb;$new$)
 )),
 ('_authority_resource_unregistration_maximum_v2(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb)',jsonb_build_array(
  jsonb_build_array($old$ -- A claim's tuple may land on an ancestor or scope other than its member.
 -- Derive the complete fold target set from the server-proved subtraction.
 FOR row_value IN SELECT value FROM jsonb_array_elements(p_verified#>'{registry,claims}') LOOP
  model_targets:=model_targets||jsonb_build_object(row_value->>'object',true);
 END LOOP;
 FOR k IN SELECT jsonb_object_keys(model_targets) LOOP$old$,$new$ FOR k IN SELECT jsonb_object_keys(model_targets) LOOP$new$)
 )),
 ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)',jsonb_build_array(
  jsonb_build_array($old$ IF p_type IS NULL OR p_type LIKE 'iam.%' OR p_type !~ '^[^.]+\.[^.]+$'$old$,$new$ IF p_type IS NULL OR p_type NOT IN ('registry.registries','registry.repositories')$new$)
 )),
 ('_authority_resource_object_certificate_v2(jsonb,jsonb,jsonb,jsonb)',jsonb_build_array(
  jsonb_build_array($old$  IF root_type LIKE 'iam.%' OR root_type !~ '^[^.]+\.[^.]+$'
  OR (root_type='registry.registries' AND model<>'registry_registry')
  OR (root_type='registry.repositories' AND model<>'registry_repository') THEN
   RAISE EXCEPTION 'noncanonical external removal identity' USING ERRCODE='42501';END IF;$old$,$new$  IF model IS DISTINCT FROM (CASE root_type
   WHEN 'registry.registries' THEN 'registry_registry' WHEN 'registry.repositories' THEN 'registry_repository' END) THEN
   RAISE EXCEPTION 'noncanonical Registry removal identity' USING ERRCODE='42501';END IF;$new$)
 )),
 ('_authority_crud_storage_v3()','[]'::jsonb),
 ('_authority_full_contract_storage_v3()','[]'::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()','[]'::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)','[]'::jsonb),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)','[]'::jsonb)
 ) AS expected(signature,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF length(edit->>0)=0 OR length(after_body)-length(replace(after_body,edit->>0,''))<>length(edit->>0) THEN
    RAISE EXCEPTION 'external withdrawal replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  IF item.edits='[]'::jsonb THEN
   FOR changed IN SELECT key,value FROM jsonb_each_text(digests) LOOP
    after_body:=replace(after_body,changed.key,changed.value);
   END LOOP;
  END IF;
  IF before_body=after_body THEN
   RAISE EXCEPTION 'external withdrawal storage seal input missing: %',item.signature USING ERRCODE='55000';
  END IF;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR length(definition)-length(replace(definition,marker||before_body||marker,''))<>length(marker||before_body||marker) THEN
   RAISE EXCEPTION 'external withdrawal function definition ambiguous: %',item.signature USING ERRCODE='55000';
  END IF;
  old_hash:=encode(sha256(convert_to(before_body,'UTF8')),'hex');
  new_hash:=encode(sha256(convert_to(after_body,'UTF8')),'hex');
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn) IS DISTINCT FROM new_hash THEN
   RAISE EXCEPTION 'external withdrawal installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  digests:=digests||jsonb_build_object(old_hash,new_hash);
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'external withdrawal storage seal failed' USING ERRCODE='55000';
 END IF;
END;
$repin$;
-- +goose StatementEnd
