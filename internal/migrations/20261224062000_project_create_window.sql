-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/grant-authority-matches-the-whole-effect.md
-- PRO-Robotech/kaname#1197

-- Full Project.Create checks the method, inherited grants and every
-- required access label Apply at the same deferred command boundary.
-- Existing non-project callers keep their original result shape.

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_project_create_apply_window_v1(
 p_receipt jsonb,p_requirements jsonb,p_at timestamptz,p_rows integer,p_reads integer
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE
 requirement jsonb;
 candidate jsonb;
 verdict jsonb;
 authorized boolean;
 bound timestamptz;
 carrier_expiry timestamptz;
 used_rows integer;
 used_reads integer:=1;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF p_at IS NULL OR NOT isfinite(p_at)
  OR jsonb_typeof(p_receipt->'actor') IS DISTINCT FROM 'object'
  OR jsonb_typeof(p_receipt->'sources') IS DISTINCT FROM 'object'
  OR jsonb_typeof(p_receipt->'source_count') IS DISTINCT FROM 'number'
  OR (p_receipt->>'source_count')::integer NOT BETWEEN 0 AND 4096
  OR jsonb_typeof(p_requirements) IS DISTINCT FROM 'array'
  OR jsonb_array_length(p_requirements) NOT BETWEEN 1 AND 128 THEN
  RAISE EXCEPTION 'resource apply source receipt is incomplete' USING ERRCODE='42501';END IF;
 used_rows:=jsonb_array_length(p_requirements)+(p_receipt->>'source_count')::integer;
 IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000
  OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads AND 4096 THEN
  RAISE EXCEPTION 'resource apply final source budget exhausted' USING ERRCODE='54000';END IF;
 FOR requirement IN SELECT value FROM jsonb_array_elements(p_requirements) LOOP
  authorized:=false;
  FOR candidate IN SELECT value FROM jsonb_array_elements(
   coalesce(p_receipt->'sources'->(requirement->>'definition_id'),'[]'::jsonb)) s
   WHERE s.value->'scope_kind'=requirement->'scope_kind' AND s.value->'scope_id'=requirement->'scope_id'
  LOOP
   IF used_rows>p_rows-8 OR used_reads>p_reads-2 THEN
    RAISE EXCEPTION 'resource apply final source budget exhausted' USING ERRCODE='54000';END IF;
   verdict:=kaname._authority_access_label_source_check_v2(
    p_receipt#>>'{actor,type}',p_receipt#>>'{actor,id}',requirement->>'scope_kind',requirement->>'scope_id',
    (requirement->>'definition_id')::uuid,candidate->>'binding_id',candidate->>'recipient_type',candidate->>'recipient_id',
    candidate->>'rule_fp',p_at,p_rows-used_rows,candidate->>'role_id',candidate->>'binding_xmin',
    candidate->>'binding_ctid',candidate->>'role_xmin',candidate->>'role_ctid');
   used_rows:=used_rows+(verdict->>'rows')::integer;
   used_reads:=used_reads+(verdict->>'reads')::integer;
   IF used_rows>p_rows OR used_reads>p_reads OR used_rows IS NULL OR used_reads IS NULL THEN
    RAISE EXCEPTION 'resource apply final source budget exhausted' USING ERRCODE='54000';END IF;
   IF verdict->'allowed'='true'::jsonb THEN
     -- The carrier was already held FOR SHARE and attested for this exact
     -- pair. Preserve the deadline of this witness, without reselecting it.
     IF used_rows>=p_rows OR used_reads>=p_reads THEN
      RAISE EXCEPTION 'resource apply interval budget exhausted' USING ERRCODE='54000';END IF;
     used_rows:=used_rows+1; used_reads:=used_reads+1;
     SELECT b.expires_at INTO carrier_expiry FROM ONLY kaname.access_bindings b
       WHERE b.id=candidate->>'binding_id' AND b.xmin::text=candidate->>'binding_xmin'
         AND b.ctid::text=candidate->>'binding_ctid';
     IF NOT FOUND OR (carrier_expiry IS NOT NULL AND (NOT isfinite(carrier_expiry) OR carrier_expiry<=p_at)) THEN
      RAISE EXCEPTION 'resource Apply interval is not current' USING ERRCODE='42501';END IF;
     bound:=least(bound,carrier_expiry);
    authorized:=true;EXIT;
   END IF;
  END LOOP;
  IF NOT authorized THEN
   RAISE EXCEPTION 'resource access label apply denied in exact scope' USING ERRCODE='42501';END IF;
 END LOOP;
 RETURN jsonb_build_object('rows',used_rows,'reads',used_reads,'window_until',bound);
END;
$apply$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION kaname._authority_project_create_apply_window_v1(jsonb,jsonb,timestamptz,integer,integer) FROM PUBLIC;
-- +goose StatementBegin
DO $acl$
DECLARE role_name text;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 FOR role_name IN
  SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
   CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
   WHERE p.oid='kaname._authority_project_create_apply_window_v1(jsonb,jsonb,timestamptz,integer,integer)'::regprocedure AND a.grantee<>p.proowner
 LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION kaname._authority_project_create_apply_window_v1(jsonb,jsonb,timestamptz,integer,integer) FROM %I',role_name);
 END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $project_window$
DECLARE
    item record;
    edit jsonb;
    entry regprocedure;
    src text;
    definition text;
    body text;
    delimiter text;
    upgraded boolean := true;
BEGIN
    PERFORM kaname.authority_protocol_require_drain();
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'authority storage is not ready' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_crud_require_completion_v3(jsonb)',
         '94bfa4742bd5d48113e672c40d6fb04bf1bfc8aad2b9541d655147568ad8ac00','bb07320289ad3fdc2b0ff5e6a016c66ee277cb3312ef9f2e7924fb0bc0a3269f',
         jsonb_build_array(
           jsonb_build_array($old$IF manifest#>>'{intent,command}' IN ('project.delete','service_account.delete') THEN$old$, $new$IF manifest#>>'{intent,command}' IN ('project.create','project.delete','service_account.delete') THEN$new$),
           jsonb_build_array($old$stamp->'intent' IS DISTINCT FROM manifest->'intent'$old$, $new$stamp->'intent' IS DISTINCT FROM
       (CASE WHEN manifest#>>'{intent,command}'='project.create'
          THEN jsonb_set(manifest->'intent','{input}',jsonb_build_object(
               'ID',manifest#>'{intent,input,ID}','AccountID',manifest#>'{intent,input,AccountID}'))
          ELSE manifest->'intent' END)$new$),
           jsonb_build_array($old$   finished:=clock_timestamp();$old$, $new$   IF manifest#>>'{intent,command}'='project.create'
      AND coalesce(manifest#>'{intent,input,AccessLabels}','null'::jsonb) NOT IN ('{}'::jsonb,'null'::jsonb) THEN
    DECLARE
     applied jsonb:=manifest#>'{registration_body,project_apply_until_v1}';
     expires timestamptz:=(applied#>>'{}')::timestamptz;
    BEGIN
     IF applied IS NULL OR jsonb_typeof(applied) NOT IN ('string','null')
        OR (expires IS NOT NULL AND (NOT isfinite(expires) OR expires<=decision)) THEN
      RAISE EXCEPTION 'Missing project Apply interval' USING ERRCODE='42501';
     END IF;
     deadline:=least(deadline,expires);
    END;
   END IF;
   finished:=clock_timestamp();$new$)
         )),
        ('authority_project_create_protected_insert_v1(jsonb,integer,integer)',
         'f0461a46c5969e9ce601bc40af167dc8185f89617504a195dfa837d4bf051063','84023d5f91b0a99d2a152f87f276d7108ae375a8c72404569cc2d232a359043c',
         jsonb_build_array(
           jsonb_build_array($old$applied:=kaname._authority_resource_access_label_sources_require_v1($old$, $new$applied:=kaname._authority_project_create_apply_window_v1($new$),
           jsonb_build_array($old$    PERFORM kaname.authority_resource_crud_step_v3('project.insert',p_request);$old$, $new$    IF NOT (applied ? 'window_until') OR jsonb_typeof(applied->'window_until') NOT IN ('null','string') THEN
        RAISE EXCEPTION 'Project Apply interval unavailable' USING ERRCODE='42501',CONSTRAINT='project_create_apply';
    END IF;
    PERFORM kaname.authority_resource_crud_step_v3('project.insert',p_request);$new$),
           jsonb_build_array($old$jsonb_build_object('project_create_insert_image',expected)$old$, $new$jsonb_build_object('project_create_insert_image',expected,
             'project_apply_until_v1',applied->'window_until')$new$)
         )),
        ('authority_resource_crud_body_values_v3()',
         'd811b68f12b807cb9ad89f1e49ceb5a975fd3d943348dab64fcae1817b3a781b','fcc62b5140966ae75f0d252d91368827fed5087c6bafe82f13addaf06dad342b',
         jsonb_build_array(
           jsonb_build_array($old$IF manifest#>>'{intent,command}' IN ('project.delete','service_account.delete') THEN$old$, $new$IF manifest#>>'{intent,command}' IN ('project.create','project.delete','service_account.delete') THEN$new$),
           jsonb_build_array($old$stamp->'intent' IS DISTINCT FROM manifest->'intent'$old$, $new$stamp->'intent' IS DISTINCT FROM
       (CASE WHEN manifest#>>'{intent,command}'='project.create'
          THEN jsonb_set(manifest->'intent','{input}',jsonb_build_object(
               'ID',manifest#>'{intent,input,ID}','AccountID',manifest#>'{intent,input,AccountID}'))
          ELSE manifest->'intent' END)$new$)
         )),
        ('_authority_crud_storage_v3()',
         '713a435b029f87aab9d9b990cc9b16b97dc1e6b584694e1d654ec077c463797c','b02a6887188fba2633cdf2baeca32662aeefba974ced846249310f23a6a891f4',
         jsonb_build_array(
           jsonb_build_array($old$ ('authority_project_create_protected_insert_v1(jsonb,integer,integer)',$old$, $new$ ('_authority_project_create_apply_window_v1(jsonb,jsonb,timestamptz,integer,integer)','daf0978550815de98247cc5ec32985ec553a957f9006f667b1fb85cdafca4cdf',false,'v',true,'private'),
 ('authority_project_create_protected_insert_v1(jsonb,integer,integer)',$new$),
           jsonb_build_array($old$94bfa4742bd5d48113e672c40d6fb04bf1bfc8aad2b9541d655147568ad8ac00$old$, $new$bb07320289ad3fdc2b0ff5e6a016c66ee277cb3312ef9f2e7924fb0bc0a3269f$new$),
           jsonb_build_array($old$f0461a46c5969e9ce601bc40af167dc8185f89617504a195dfa837d4bf051063$old$, $new$84023d5f91b0a99d2a152f87f276d7108ae375a8c72404569cc2d232a359043c$new$),
           jsonb_build_array($old$d811b68f12b807cb9ad89f1e49ceb5a975fd3d943348dab64fcae1817b3a781b$old$, $new$fcc62b5140966ae75f0d252d91368827fed5087c6bafe82f13addaf06dad342b$new$)
         )),
        ('_authority_full_contract_storage_v3()',
         'c031597277c3d0aa78d67aaa684389c45b601a596ec3fdbc5a71b33e1f651c52','da962375bb9fdf850e8f6048e49139d3052373100a3ed72ff1397438c77cf592',
         $pins$[["713a435b029f87aab9d9b990cc9b16b97dc1e6b584694e1d654ec077c463797c","b02a6887188fba2633cdf2baeca32662aeefba974ced846249310f23a6a891f4"]]$pins$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '331ce0b702c910b65dc87f4233624b1b3e21bf488441c0ea3baf3562853be7c5','4e511827e4cfa10eba08dd5f7d24b828ddd029ecab2a724c035331f49ff90255',
         $pins$[["c031597277c3d0aa78d67aaa684389c45b601a596ec3fdbc5a71b33e1f651c52","da962375bb9fdf850e8f6048e49139d3052373100a3ed72ff1397438c77cf592"]]$pins$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '43fab66a5379e7ffc206598e2f8f69f2b7a012fb41cb2660c62bc066be68e1c5','bbf50f92970f34f6915b80ccf38cf2129b5af6cd2420a69eb10d4073f317a809',
         $pins$[["713a435b029f87aab9d9b990cc9b16b97dc1e6b584694e1d654ec077c463797c","b02a6887188fba2633cdf2baeca32662aeefba974ced846249310f23a6a891f4"],["c031597277c3d0aa78d67aaa684389c45b601a596ec3fdbc5a71b33e1f651c52","da962375bb9fdf850e8f6048e49139d3052373100a3ed72ff1397438c77cf592"]]$pins$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '60a5fe4a6cd91778990b4300618080ce0eb0acf85841a22167d41452f6746f82','ad3154ba235e74517062ad5de0cfc39c30c30a62804b12e1ae35abfbbf6ad077',
         $pins$[["331ce0b702c910b65dc87f4233624b1b3e21bf488441c0ea3baf3562853be7c5","4e511827e4cfa10eba08dd5f7d24b828ddd029ecab2a724c035331f49ff90255"]]$pins$::jsonb)
    ) AS expected(signature,prior,installed,changes) LOOP
        entry:=('kaname.'||item.signature)::regprocedure;
        SELECT p.prosrc,pg_catalog.pg_get_functiondef(p.oid) INTO STRICT src,definition
          FROM pg_catalog.pg_proc p WHERE p.oid=entry AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(src,'UTF8')),'hex') IS DISTINCT FROM
                (CASE WHEN upgraded THEN item.prior ELSE item.installed END) THEN
            RAISE EXCEPTION 'unexpected predecessor for %',item.signature USING ERRCODE='55000';
        END IF;
        body:=src;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
            IF upgraded THEN body:=replace(body,edit->>0,edit->>1);
            ELSE body:=replace(body,edit->>1,edit->>0); END IF;
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,src)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||src||delimiter)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM
                (CASE WHEN upgraded THEN item.installed ELSE item.prior END) THEN
            RAISE EXCEPTION 'unexpected transition for %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||src||delimiter,quote_literal(body));
        IF (SELECT p.prosrc FROM pg_catalog.pg_proc p WHERE p.oid=entry) IS DISTINCT FROM body THEN
            RAISE EXCEPTION 'unexpected installation for %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'authority storage is not ready after installation' USING ERRCODE='55000';
    END IF;
END;
$project_window$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $project_window$
DECLARE
    item record;
    edit jsonb;
    entry regprocedure;
    src text;
    definition text;
    body text;
    delimiter text;
    upgraded boolean := false;
BEGIN
    PERFORM kaname.authority_protocol_require_drain();
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'authority storage is not ready' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_crud_require_completion_v3(jsonb)',
         '94bfa4742bd5d48113e672c40d6fb04bf1bfc8aad2b9541d655147568ad8ac00','bb07320289ad3fdc2b0ff5e6a016c66ee277cb3312ef9f2e7924fb0bc0a3269f',
         jsonb_build_array(
           jsonb_build_array($old$IF manifest#>>'{intent,command}' IN ('project.delete','service_account.delete') THEN$old$, $new$IF manifest#>>'{intent,command}' IN ('project.create','project.delete','service_account.delete') THEN$new$),
           jsonb_build_array($old$stamp->'intent' IS DISTINCT FROM manifest->'intent'$old$, $new$stamp->'intent' IS DISTINCT FROM
       (CASE WHEN manifest#>>'{intent,command}'='project.create'
          THEN jsonb_set(manifest->'intent','{input}',jsonb_build_object(
               'ID',manifest#>'{intent,input,ID}','AccountID',manifest#>'{intent,input,AccountID}'))
          ELSE manifest->'intent' END)$new$),
           jsonb_build_array($old$   finished:=clock_timestamp();$old$, $new$   IF manifest#>>'{intent,command}'='project.create'
      AND coalesce(manifest#>'{intent,input,AccessLabels}','null'::jsonb) NOT IN ('{}'::jsonb,'null'::jsonb) THEN
    DECLARE
     applied jsonb:=manifest#>'{registration_body,project_apply_until_v1}';
     expires timestamptz:=(applied#>>'{}')::timestamptz;
    BEGIN
     IF applied IS NULL OR jsonb_typeof(applied) NOT IN ('string','null')
        OR (expires IS NOT NULL AND (NOT isfinite(expires) OR expires<=decision)) THEN
      RAISE EXCEPTION 'Missing project Apply interval' USING ERRCODE='42501';
     END IF;
     deadline:=least(deadline,expires);
    END;
   END IF;
   finished:=clock_timestamp();$new$)
         )),
        ('authority_project_create_protected_insert_v1(jsonb,integer,integer)',
         'f0461a46c5969e9ce601bc40af167dc8185f89617504a195dfa837d4bf051063','84023d5f91b0a99d2a152f87f276d7108ae375a8c72404569cc2d232a359043c',
         jsonb_build_array(
           jsonb_build_array($old$applied:=kaname._authority_resource_access_label_sources_require_v1($old$, $new$applied:=kaname._authority_project_create_apply_window_v1($new$),
           jsonb_build_array($old$    PERFORM kaname.authority_resource_crud_step_v3('project.insert',p_request);$old$, $new$    IF NOT (applied ? 'window_until') OR jsonb_typeof(applied->'window_until') NOT IN ('null','string') THEN
        RAISE EXCEPTION 'Project Apply interval unavailable' USING ERRCODE='42501',CONSTRAINT='project_create_apply';
    END IF;
    PERFORM kaname.authority_resource_crud_step_v3('project.insert',p_request);$new$),
           jsonb_build_array($old$jsonb_build_object('project_create_insert_image',expected)$old$, $new$jsonb_build_object('project_create_insert_image',expected,
             'project_apply_until_v1',applied->'window_until')$new$)
         )),
        ('authority_resource_crud_body_values_v3()',
         'd811b68f12b807cb9ad89f1e49ceb5a975fd3d943348dab64fcae1817b3a781b','fcc62b5140966ae75f0d252d91368827fed5087c6bafe82f13addaf06dad342b',
         jsonb_build_array(
           jsonb_build_array($old$IF manifest#>>'{intent,command}' IN ('project.delete','service_account.delete') THEN$old$, $new$IF manifest#>>'{intent,command}' IN ('project.create','project.delete','service_account.delete') THEN$new$),
           jsonb_build_array($old$stamp->'intent' IS DISTINCT FROM manifest->'intent'$old$, $new$stamp->'intent' IS DISTINCT FROM
       (CASE WHEN manifest#>>'{intent,command}'='project.create'
          THEN jsonb_set(manifest->'intent','{input}',jsonb_build_object(
               'ID',manifest#>'{intent,input,ID}','AccountID',manifest#>'{intent,input,AccountID}'))
          ELSE manifest->'intent' END)$new$)
         )),
        ('_authority_crud_storage_v3()',
         '713a435b029f87aab9d9b990cc9b16b97dc1e6b584694e1d654ec077c463797c','b02a6887188fba2633cdf2baeca32662aeefba974ced846249310f23a6a891f4',
         jsonb_build_array(
           jsonb_build_array($old$ ('authority_project_create_protected_insert_v1(jsonb,integer,integer)',$old$, $new$ ('_authority_project_create_apply_window_v1(jsonb,jsonb,timestamptz,integer,integer)','daf0978550815de98247cc5ec32985ec553a957f9006f667b1fb85cdafca4cdf',false,'v',true,'private'),
 ('authority_project_create_protected_insert_v1(jsonb,integer,integer)',$new$),
           jsonb_build_array($old$94bfa4742bd5d48113e672c40d6fb04bf1bfc8aad2b9541d655147568ad8ac00$old$, $new$bb07320289ad3fdc2b0ff5e6a016c66ee277cb3312ef9f2e7924fb0bc0a3269f$new$),
           jsonb_build_array($old$f0461a46c5969e9ce601bc40af167dc8185f89617504a195dfa837d4bf051063$old$, $new$84023d5f91b0a99d2a152f87f276d7108ae375a8c72404569cc2d232a359043c$new$),
           jsonb_build_array($old$d811b68f12b807cb9ad89f1e49ceb5a975fd3d943348dab64fcae1817b3a781b$old$, $new$fcc62b5140966ae75f0d252d91368827fed5087c6bafe82f13addaf06dad342b$new$)
         )),
        ('_authority_full_contract_storage_v3()',
         'c031597277c3d0aa78d67aaa684389c45b601a596ec3fdbc5a71b33e1f651c52','da962375bb9fdf850e8f6048e49139d3052373100a3ed72ff1397438c77cf592',
         $pins$[["713a435b029f87aab9d9b990cc9b16b97dc1e6b584694e1d654ec077c463797c","b02a6887188fba2633cdf2baeca32662aeefba974ced846249310f23a6a891f4"]]$pins$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '331ce0b702c910b65dc87f4233624b1b3e21bf488441c0ea3baf3562853be7c5','4e511827e4cfa10eba08dd5f7d24b828ddd029ecab2a724c035331f49ff90255',
         $pins$[["c031597277c3d0aa78d67aaa684389c45b601a596ec3fdbc5a71b33e1f651c52","da962375bb9fdf850e8f6048e49139d3052373100a3ed72ff1397438c77cf592"]]$pins$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '43fab66a5379e7ffc206598e2f8f69f2b7a012fb41cb2660c62bc066be68e1c5','bbf50f92970f34f6915b80ccf38cf2129b5af6cd2420a69eb10d4073f317a809',
         $pins$[["713a435b029f87aab9d9b990cc9b16b97dc1e6b584694e1d654ec077c463797c","b02a6887188fba2633cdf2baeca32662aeefba974ced846249310f23a6a891f4"],["c031597277c3d0aa78d67aaa684389c45b601a596ec3fdbc5a71b33e1f651c52","da962375bb9fdf850e8f6048e49139d3052373100a3ed72ff1397438c77cf592"]]$pins$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '60a5fe4a6cd91778990b4300618080ce0eb0acf85841a22167d41452f6746f82','ad3154ba235e74517062ad5de0cfc39c30c30a62804b12e1ae35abfbbf6ad077',
         $pins$[["331ce0b702c910b65dc87f4233624b1b3e21bf488441c0ea3baf3562853be7c5","4e511827e4cfa10eba08dd5f7d24b828ddd029ecab2a724c035331f49ff90255"]]$pins$::jsonb)
    ) AS expected(signature,prior,installed,changes) LOOP
        entry:=('kaname.'||item.signature)::regprocedure;
        SELECT p.prosrc,pg_catalog.pg_get_functiondef(p.oid) INTO STRICT src,definition
          FROM pg_catalog.pg_proc p WHERE p.oid=entry AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(src,'UTF8')),'hex') IS DISTINCT FROM
                (CASE WHEN upgraded THEN item.prior ELSE item.installed END) THEN
            RAISE EXCEPTION 'unexpected predecessor for %',item.signature USING ERRCODE='55000';
        END IF;
        body:=src;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.changes) LOOP
            IF upgraded THEN body:=replace(body,edit->>0,edit->>1);
            ELSE body:=replace(body,edit->>1,edit->>0); END IF;
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,src)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||src||delimiter)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM
                (CASE WHEN upgraded THEN item.installed ELSE item.prior END) THEN
            RAISE EXCEPTION 'unexpected transition for %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||src||delimiter,quote_literal(body));
        IF (SELECT p.prosrc FROM pg_catalog.pg_proc p WHERE p.oid=entry) IS DISTINCT FROM body THEN
            RAISE EXCEPTION 'unexpected installation for %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'authority storage is not ready after installation' USING ERRCODE='55000';
    END IF;
END;
$project_window$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_project_create_apply_window_v1(jsonb,jsonb,timestamptz,integer,integer);
