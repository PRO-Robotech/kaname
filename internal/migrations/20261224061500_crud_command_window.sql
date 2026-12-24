-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/grant-authority-matches-the-whole-effect.md
-- PRO-Robotech/kaname#1197

-- Preserve the owner manifest, existing portal signatures, grants and
-- deferred completion trigger. Pin the changed bodies and every dependent
-- readiness check. The same substitutions are reversible on rollback.

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $window_graph$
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
        ('authority_resource_crud_body_values_v3()',
         'd7440d3bbf47f4dbc2b8e254cdfc248b1d79d6dd839de9fb2243e8fc4d76158b','d811b68f12b807cb9ad89f1e49ceb5a975fd3d943348dab64fcae1817b3a781b',
         jsonb_build_array(jsonb_build_array($old$ UPDATE pg_temp.kaname_authority_resource_manifest SET registration_program_claimed=true;$old$, $new$ IF manifest#>>'{intent,command}' IN ('project.delete','service_account.delete') THEN
  -- The writer has authorized OLD after the final wait. Consume its
  -- transaction-local input once, before the first physical effect.
  DECLARE
   input_text text:=nullif(current_setting('kaname.crud_authority_window',true),'');
   stamp jsonb;
   decision timestamptz:=(manifest->>'decision_at')::timestamptz;
   deadline timestamptz;
  BEGIN
   IF input_text IS NULL OR octet_length(input_text)>2048 THEN
    RAISE EXCEPTION 'Missing resource authority interval' USING ERRCODE='42501';
   END IF;
   stamp:=input_text::jsonb;
   deadline:=(stamp->>'until')::timestamptz;
   IF jsonb_typeof(stamp) IS DISTINCT FROM 'object'
    OR stamp-ARRAY['intent','version','at','until','unbounded']::text[]<>'{}'::jsonb
    OR stamp->'intent' IS DISTINCT FROM manifest->'intent'
    OR stamp->'version' IS DISTINCT FROM '1'::jsonb
    OR jsonb_typeof(stamp->'at') IS DISTINCT FROM 'string'
    OR (stamp->>'at')::timestamptz IS DISTINCT FROM decision OR NOT isfinite(decision)
    OR stamp->'unbounded' IS DISTINCT FROM to_jsonb(deadline IS NULL)
    OR jsonb_typeof(stamp->'until') IS DISTINCT FROM (CASE WHEN deadline IS NULL THEN 'null' ELSE 'string' END)
    OR (deadline IS NOT NULL AND (NOT isfinite(deadline) OR deadline<=decision))
    OR jsonb_typeof(manifest->'registration_body') IS DISTINCT FROM 'object'
    OR (manifest->'registration_body') ? 'command_window_v1' THEN
    RAISE EXCEPTION 'Invalid resource authority interval' USING ERRCODE='42501';
   END IF;
   UPDATE pg_temp.kaname_authority_resource_manifest
      SET registration_program_claimed=true,
          registration_body=jsonb_set(registration_body,'{command_window_v1}',stamp);
   PERFORM set_config('kaname.crud_authority_window','',true);
   RETURN jsonb_build_object('transaction_at',manifest->'transaction_at',
          'decision_at',manifest->'decision_at','command_window_v1',stamp);
  END;
 END IF;
 UPDATE pg_temp.kaname_authority_resource_manifest SET registration_program_claimed=true;$new$))),
        ('_authority_crud_require_completion_v3(jsonb)',
         '9a9d56a95bbb255d52eeddf6c07a6f5e5663490ded6d8a558d097848a885d75c','94bfa4742bd5d48113e672c40d6fb04bf1bfc8aad2b9541d655147568ad8ac00',
         jsonb_build_array(jsonb_build_array($old$ -- Основные exact writes/folds проверяет общий Resource completion trigger.$old$, $new$ IF manifest#>>'{intent,command}' IN ('project.delete','service_account.delete') THEN
  -- The deferred owner check reads the private manifest of this attempt,
  -- including its nonce, backend, transaction and validated command.
  -- No lookup of a deleted object or session setting is needed here.
  DECLARE
   stamp jsonb:=manifest#>'{registration_body,command_window_v1}';
   decision timestamptz:=(manifest->>'decision_at')::timestamptz;
   deadline timestamptz:=(stamp->>'until')::timestamptz;
   finished timestamptz;
  BEGIN
   IF stamp->'version' IS DISTINCT FROM '1'::jsonb
    OR stamp->'intent' IS DISTINCT FROM manifest->'intent'
    OR (stamp->>'at')::timestamptz IS DISTINCT FROM decision
    OR stamp->'unbounded' IS DISTINCT FROM to_jsonb(deadline IS NULL)
    OR NOT (stamp ? 'until') THEN
    RAISE EXCEPTION 'Resource authority interval was not confirmed' USING ERRCODE='42501';
   END IF;
   finished:=clock_timestamp();
   IF finished<decision OR (deadline IS NOT NULL AND finished>=deadline) THEN
    RAISE EXCEPTION 'Resource authority interval ended' USING ERRCODE='40001',CONSTRAINT='crud_authority_window';
   END IF;
  END;
 END IF;
 -- Основные exact writes/folds проверяет общий Resource completion trigger.$new$))),
        ('_authority_crud_command_plan_v3(jsonb,jsonb)',
         '370d2a4cd3464a7ab957aaf5117d4b8887c0ae98a055886f54266886b8818fec','f6988ebfb6fd1ddd73e3bfad3fdda5625515fad9035b1277d8fa3429db3cb837',
         jsonb_build_array(jsonb_build_array($old$    commands:=commands||kaname._authority_crud_command_v3('fga.tuple.delete',deletes||kaname._authority_crud_structural_v3('project',target_id,account_id));$old$, $new$    commands:=commands||kaname._authority_crud_command_v3('fga.tuple.delete',deletes||kaname._authority_crud_structural_v3('project',target_id,account_id));
   ELSIF command='service_account.delete' THEN
    -- The parent pointer is a direct structural write at creation. It has
    -- no binding ledger entry for the asynchronous reconciler to remove.
    commands:=commands||kaname._authority_crud_command_v3('fga.tuple.delete',kaname._authority_crud_structural_v3('service_account',target_id,account_id));$new$))),
        ('_authority_crud_storage_v3()',
         'd5d67e06af6cb4d6f2dc623b56ef28d82a4e73b29b22d527b3e43fd51e13ae8f','713a435b029f87aab9d9b990cc9b16b97dc1e6b584694e1d654ec077c463797c',
         $pins$[["d7440d3bbf47f4dbc2b8e254cdfc248b1d79d6dd839de9fb2243e8fc4d76158b","d811b68f12b807cb9ad89f1e49ceb5a975fd3d943348dab64fcae1817b3a781b"],["9a9d56a95bbb255d52eeddf6c07a6f5e5663490ded6d8a558d097848a885d75c","94bfa4742bd5d48113e672c40d6fb04bf1bfc8aad2b9541d655147568ad8ac00"],["370d2a4cd3464a7ab957aaf5117d4b8887c0ae98a055886f54266886b8818fec","f6988ebfb6fd1ddd73e3bfad3fdda5625515fad9035b1277d8fa3429db3cb837"]]$pins$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '722b21ff65866ccec8fd6fcada568f14621763b930db0b6322112d6023b59979','c031597277c3d0aa78d67aaa684389c45b601a596ec3fdbc5a71b33e1f651c52',
         $pins$[["d5d67e06af6cb4d6f2dc623b56ef28d82a4e73b29b22d527b3e43fd51e13ae8f","713a435b029f87aab9d9b990cc9b16b97dc1e6b584694e1d654ec077c463797c"]]$pins$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '245bff68f48046902ad32acc4bc313f3d46bc2b20fe2446be4ce5ab89e8c6f84','43fab66a5379e7ffc206598e2f8f69f2b7a012fb41cb2660c62bc066be68e1c5',
         $pins$[["d5d67e06af6cb4d6f2dc623b56ef28d82a4e73b29b22d527b3e43fd51e13ae8f","713a435b029f87aab9d9b990cc9b16b97dc1e6b584694e1d654ec077c463797c"],["722b21ff65866ccec8fd6fcada568f14621763b930db0b6322112d6023b59979","c031597277c3d0aa78d67aaa684389c45b601a596ec3fdbc5a71b33e1f651c52"]]$pins$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'ba7a7ff8816f23e66a7d3f457f48b6c7a248464bdb8124644b827d045ec57731','331ce0b702c910b65dc87f4233624b1b3e21bf488441c0ea3baf3562853be7c5',
         $pins$[["722b21ff65866ccec8fd6fcada568f14621763b930db0b6322112d6023b59979","c031597277c3d0aa78d67aaa684389c45b601a596ec3fdbc5a71b33e1f651c52"]]$pins$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'faa306b02a9435efd31941ce9a38ebe2e662c9b7b7d600b55f576d3e04c5592e','60a5fe4a6cd91778990b4300618080ce0eb0acf85841a22167d41452f6746f82',
         $pins$[["ba7a7ff8816f23e66a7d3f457f48b6c7a248464bdb8124644b827d045ec57731","331ce0b702c910b65dc87f4233624b1b3e21bf488441c0ea3baf3562853be7c5"]]$pins$::jsonb)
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
$window_graph$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $window_graph$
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
        ('authority_resource_crud_body_values_v3()',
         'd7440d3bbf47f4dbc2b8e254cdfc248b1d79d6dd839de9fb2243e8fc4d76158b','d811b68f12b807cb9ad89f1e49ceb5a975fd3d943348dab64fcae1817b3a781b',
         jsonb_build_array(jsonb_build_array($old$ UPDATE pg_temp.kaname_authority_resource_manifest SET registration_program_claimed=true;$old$, $new$ IF manifest#>>'{intent,command}' IN ('project.delete','service_account.delete') THEN
  -- The writer has authorized OLD after the final wait. Consume its
  -- transaction-local input once, before the first physical effect.
  DECLARE
   input_text text:=nullif(current_setting('kaname.crud_authority_window',true),'');
   stamp jsonb;
   decision timestamptz:=(manifest->>'decision_at')::timestamptz;
   deadline timestamptz;
  BEGIN
   IF input_text IS NULL OR octet_length(input_text)>2048 THEN
    RAISE EXCEPTION 'Missing resource authority interval' USING ERRCODE='42501';
   END IF;
   stamp:=input_text::jsonb;
   deadline:=(stamp->>'until')::timestamptz;
   IF jsonb_typeof(stamp) IS DISTINCT FROM 'object'
    OR stamp-ARRAY['intent','version','at','until','unbounded']::text[]<>'{}'::jsonb
    OR stamp->'intent' IS DISTINCT FROM manifest->'intent'
    OR stamp->'version' IS DISTINCT FROM '1'::jsonb
    OR jsonb_typeof(stamp->'at') IS DISTINCT FROM 'string'
    OR (stamp->>'at')::timestamptz IS DISTINCT FROM decision OR NOT isfinite(decision)
    OR stamp->'unbounded' IS DISTINCT FROM to_jsonb(deadline IS NULL)
    OR jsonb_typeof(stamp->'until') IS DISTINCT FROM (CASE WHEN deadline IS NULL THEN 'null' ELSE 'string' END)
    OR (deadline IS NOT NULL AND (NOT isfinite(deadline) OR deadline<=decision))
    OR jsonb_typeof(manifest->'registration_body') IS DISTINCT FROM 'object'
    OR (manifest->'registration_body') ? 'command_window_v1' THEN
    RAISE EXCEPTION 'Invalid resource authority interval' USING ERRCODE='42501';
   END IF;
   UPDATE pg_temp.kaname_authority_resource_manifest
      SET registration_program_claimed=true,
          registration_body=jsonb_set(registration_body,'{command_window_v1}',stamp);
   PERFORM set_config('kaname.crud_authority_window','',true);
   RETURN jsonb_build_object('transaction_at',manifest->'transaction_at',
          'decision_at',manifest->'decision_at','command_window_v1',stamp);
  END;
 END IF;
 UPDATE pg_temp.kaname_authority_resource_manifest SET registration_program_claimed=true;$new$))),
        ('_authority_crud_require_completion_v3(jsonb)',
         '9a9d56a95bbb255d52eeddf6c07a6f5e5663490ded6d8a558d097848a885d75c','94bfa4742bd5d48113e672c40d6fb04bf1bfc8aad2b9541d655147568ad8ac00',
         jsonb_build_array(jsonb_build_array($old$ -- Основные exact writes/folds проверяет общий Resource completion trigger.$old$, $new$ IF manifest#>>'{intent,command}' IN ('project.delete','service_account.delete') THEN
  -- The deferred owner check reads the private manifest of this attempt,
  -- including its nonce, backend, transaction and validated command.
  -- No lookup of a deleted object or session setting is needed here.
  DECLARE
   stamp jsonb:=manifest#>'{registration_body,command_window_v1}';
   decision timestamptz:=(manifest->>'decision_at')::timestamptz;
   deadline timestamptz:=(stamp->>'until')::timestamptz;
   finished timestamptz;
  BEGIN
   IF stamp->'version' IS DISTINCT FROM '1'::jsonb
    OR stamp->'intent' IS DISTINCT FROM manifest->'intent'
    OR (stamp->>'at')::timestamptz IS DISTINCT FROM decision
    OR stamp->'unbounded' IS DISTINCT FROM to_jsonb(deadline IS NULL)
    OR NOT (stamp ? 'until') THEN
    RAISE EXCEPTION 'Resource authority interval was not confirmed' USING ERRCODE='42501';
   END IF;
   finished:=clock_timestamp();
   IF finished<decision OR (deadline IS NOT NULL AND finished>=deadline) THEN
    RAISE EXCEPTION 'Resource authority interval ended' USING ERRCODE='40001',CONSTRAINT='crud_authority_window';
   END IF;
  END;
 END IF;
 -- Основные exact writes/folds проверяет общий Resource completion trigger.$new$))),
        ('_authority_crud_command_plan_v3(jsonb,jsonb)',
         '370d2a4cd3464a7ab957aaf5117d4b8887c0ae98a055886f54266886b8818fec','f6988ebfb6fd1ddd73e3bfad3fdda5625515fad9035b1277d8fa3429db3cb837',
         jsonb_build_array(jsonb_build_array($old$    commands:=commands||kaname._authority_crud_command_v3('fga.tuple.delete',deletes||kaname._authority_crud_structural_v3('project',target_id,account_id));$old$, $new$    commands:=commands||kaname._authority_crud_command_v3('fga.tuple.delete',deletes||kaname._authority_crud_structural_v3('project',target_id,account_id));
   ELSIF command='service_account.delete' THEN
    -- The parent pointer is a direct structural write at creation. It has
    -- no binding ledger entry for the asynchronous reconciler to remove.
    commands:=commands||kaname._authority_crud_command_v3('fga.tuple.delete',kaname._authority_crud_structural_v3('service_account',target_id,account_id));$new$))),
        ('_authority_crud_storage_v3()',
         'd5d67e06af6cb4d6f2dc623b56ef28d82a4e73b29b22d527b3e43fd51e13ae8f','713a435b029f87aab9d9b990cc9b16b97dc1e6b584694e1d654ec077c463797c',
         $pins$[["d7440d3bbf47f4dbc2b8e254cdfc248b1d79d6dd839de9fb2243e8fc4d76158b","d811b68f12b807cb9ad89f1e49ceb5a975fd3d943348dab64fcae1817b3a781b"],["9a9d56a95bbb255d52eeddf6c07a6f5e5663490ded6d8a558d097848a885d75c","94bfa4742bd5d48113e672c40d6fb04bf1bfc8aad2b9541d655147568ad8ac00"],["370d2a4cd3464a7ab957aaf5117d4b8887c0ae98a055886f54266886b8818fec","f6988ebfb6fd1ddd73e3bfad3fdda5625515fad9035b1277d8fa3429db3cb837"]]$pins$::jsonb),
        ('_authority_full_contract_storage_v3()',
         '722b21ff65866ccec8fd6fcada568f14621763b930db0b6322112d6023b59979','c031597277c3d0aa78d67aaa684389c45b601a596ec3fdbc5a71b33e1f651c52',
         $pins$[["d5d67e06af6cb4d6f2dc623b56ef28d82a4e73b29b22d527b3e43fd51e13ae8f","713a435b029f87aab9d9b990cc9b16b97dc1e6b584694e1d654ec077c463797c"]]$pins$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '245bff68f48046902ad32acc4bc313f3d46bc2b20fe2446be4ce5ab89e8c6f84','43fab66a5379e7ffc206598e2f8f69f2b7a012fb41cb2660c62bc066be68e1c5',
         $pins$[["d5d67e06af6cb4d6f2dc623b56ef28d82a4e73b29b22d527b3e43fd51e13ae8f","713a435b029f87aab9d9b990cc9b16b97dc1e6b584694e1d654ec077c463797c"],["722b21ff65866ccec8fd6fcada568f14621763b930db0b6322112d6023b59979","c031597277c3d0aa78d67aaa684389c45b601a596ec3fdbc5a71b33e1f651c52"]]$pins$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'ba7a7ff8816f23e66a7d3f457f48b6c7a248464bdb8124644b827d045ec57731','331ce0b702c910b65dc87f4233624b1b3e21bf488441c0ea3baf3562853be7c5',
         $pins$[["722b21ff65866ccec8fd6fcada568f14621763b930db0b6322112d6023b59979","c031597277c3d0aa78d67aaa684389c45b601a596ec3fdbc5a71b33e1f651c52"]]$pins$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'faa306b02a9435efd31941ce9a38ebe2e662c9b7b7d600b55f576d3e04c5592e','60a5fe4a6cd91778990b4300618080ce0eb0acf85841a22167d41452f6746f82',
         $pins$[["ba7a7ff8816f23e66a7d3f457f48b6c7a248464bdb8124644b827d045ec57731","331ce0b702c910b65dc87f4233624b1b3e21bf488441c0ea3baf3562853be7c5"]]$pins$::jsonb)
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
$window_graph$;
-- +goose StatementEnd
