-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- kaname#1043. Сертификат формы первой регистрации связывает запрошенные
-- access_labels с намерением. Физическая команда ещё не получает их.
-- Финализация требует отдельной реализации проверки Apply и Grant.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_resource_registration_intent_certificate_v2(jsonb,jsonb,jsonb,jsonb)',
         '18c7790f1463d3982e3f69b7b80f1e2af3210a1da06202f88abc44cb681d86e5',
         'be0b007f2d8d417b535a4bf9b1af203896e071d75781613f1f3d37e9e830a091',
         jsonb_build_array(
          jsonb_build_array($was$ IF intent-ARRAY['Action','Tuple','Mirror','RefusalOutcome','RefusalUnregister']$was$,$becomes$ IF intent-ARRAY['Action','Tuple','Mirror','RefusalOutcome','RefusalUnregister','InitialAccessLabels']$becomes$),
          jsonb_build_array($was$ RETURN jsonb_build_object('action',action_value,'model_type',model,$was$,$becomes$ -- Метки относятся к намерению и каноническому NEW. Программа физической
 -- записи остаётся прежней до реализации Apply и Grant.
 IF intent ? 'InitialAccessLabels' THEN
  IF action_value<>1 OR versionless OR NOT isfinite(version_value) OR refuses
   OR module_value='iam' OR NOT live
   OR kaname.access_labels_valid_v1(intent->'InitialAccessLabels') IS DISTINCT FROM true
   OR intent->'InitialAccessLabels'='{}'::jsonb
   OR scope_result->'old_scopes' IS DISTINCT FROM '[]'::jsonb
   OR coalesce(command->>'parent_project_id','') COLLATE "C" !~ '^prj[a-zA-Z0-9_-]{1,61}$'
   OR coalesce(command->>'parent_account_id','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
   OR normalized_chain IS DISTINCT FROM jsonb_build_array(
    'project:'||(command->>'parent_project_id'),'account:'||(command->>'parent_account_id'))
   OR scope_result->'new_scopes' IS DISTINCT FROM jsonb_build_array(jsonb_build_object(
    'Registered',true,'ProjectID',command->>'parent_project_id','AccountID',command->>'parent_account_id'))
   OR relation_value IS DISTINCT FROM 'project'
   OR subject_value IS DISTINCT FROM ('project:'||(command->>'parent_project_id')) THEN
   RAISE EXCEPTION 'protected registration requires a versioned new project resource'
    USING ERRCODE='42501',CONSTRAINT='resource_registration_initial_labels_shape';
  END IF;
 END IF;
 RETURN jsonb_build_object('action',action_value,'model_type',model,$becomes$),
          jsonb_build_array($was$'registration_accounts',scope_result->'accounts','binding_refuses',refuses,'required',required,'work',scope_result->'work');$was$,$becomes$'registration_accounts',scope_result->'accounts','binding_refuses',refuses,'required',required,'work',scope_result->'work')
  || CASE WHEN intent ? 'InitialAccessLabels'
     THEN jsonb_build_object('initial_access_labels',intent->'InitialAccessLabels')
     ELSE '{}'::jsonb END;$becomes$))),
        ('authority_resource_finalize_v2(jsonb,integer,integer)',
         '3f8f2e3fb9568fef85b809dea80a67ceaf9160f9e6511c9c2bbddc685af477bc',
         '4199448fdd5474c1e9fce9ae95020b9a02dc58066195d34f87c64afd0f18ed48',
         jsonb_build_array(
          jsonb_build_array($was$ IF manifest->'intent'->>'kind'='child_registration' THEN$was$,$becomes$ -- Только подготовка: без полного Apply/Grant эта форма не получает final clock.
 -- Сравнение читает намерение и сертификат из закрытого manifest этого writer.
 IF (manifest->'intent') ? 'InitialAccessLabels'
  OR (manifest->'registration_certificate') ? 'initial_access_labels' THEN
  IF manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb
   OR NOT ((manifest->'intent') ? 'InitialAccessLabels')
   OR manifest#>'{registration_certificate,initial_access_labels}'
      IS DISTINCT FROM manifest#>'{intent,InitialAccessLabels}' THEN
   RAISE EXCEPTION 'protected registration certificate differs from intent' USING ERRCODE='42501';
  END IF;
  RAISE EXCEPTION 'protected registration requires verified apply and grant'
   USING ERRCODE='55000',CONSTRAINT='resource_registration_initial_labels_prepare_only';
 END IF;
 IF manifest->'intent'->>'kind'='child_registration' THEN$becomes$))),
        ('_authority_crud_storage_v3()',
         '17bdba5a6307b696bece7fbb0d02824a0542f6255d1ac69a9d793281a2b603cb',
         'c8a3e06e48fab99448066279f1bf1b2ce352ea2e4aeb03b5ff27152d1fdebcf3',
         jsonb_build_array(
          jsonb_build_array($was$18c7790f1463d3982e3f69b7b80f1e2af3210a1da06202f88abc44cb681d86e5$was$,$becomes$be0b007f2d8d417b535a4bf9b1af203896e071d75781613f1f3d37e9e830a091$becomes$),
          jsonb_build_array($was$3f8f2e3fb9568fef85b809dea80a67ceaf9160f9e6511c9c2bbddc685af477bc$was$,$becomes$4199448fdd5474c1e9fce9ae95020b9a02dc58066195d34f87c64afd0f18ed48$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '1fc2e523c762b4247bb870c964fe38d38a0e16d7158828acf0acbb7d763027c8',
         '236ab9a0d4f409e37ca9c1292ff8f18ca53e2c8308eabdc128af6c6eb749cdc3',
         jsonb_build_array(
          jsonb_build_array($was$17bdba5a6307b696bece7fbb0d02824a0542f6255d1ac69a9d793281a2b603cb$was$,$becomes$c8a3e06e48fab99448066279f1bf1b2ce352ea2e4aeb03b5ff27152d1fdebcf3$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'fe2432f01f5b58400d3bc653f7fa1b472ad8f03fe177adb952837dde46adb461',
         '7ab5cb7bc720dc7a7176f3929ddee0415dcbd808ed8a9ee7d6cb0d6b12256f90',
         jsonb_build_array(
          jsonb_build_array($was$17bdba5a6307b696bece7fbb0d02824a0542f6255d1ac69a9d793281a2b603cb$was$,$becomes$c8a3e06e48fab99448066279f1bf1b2ce352ea2e4aeb03b5ff27152d1fdebcf3$becomes$),
          jsonb_build_array($was$1fc2e523c762b4247bb870c964fe38d38a0e16d7158828acf0acbb7d763027c8$was$,$becomes$236ab9a0d4f409e37ca9c1292ff8f18ca53e2c8308eabdc128af6c6eb749cdc3$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '0f262ec81feafc4478a67e046ab786f798449c1b34cd8dfaa7f0927c4228aed4',
         '3c12160e70d5f4ef04ec6866400c726e4b2d6cd2afa2cd2f27480429872b8e97',
         jsonb_build_array(
          jsonb_build_array($was$1fc2e523c762b4247bb870c964fe38d38a0e16d7158828acf0acbb7d763027c8$was$,$becomes$236ab9a0d4f409e37ca9c1292ff8f18ca53e2c8308eabdc128af6c6eb749cdc3$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '72f841376c68e60b5335e3f5ef3625eb64681b11ed6c16d3cb3393074738f5d8',
         'b7506cc4c81327980fb146d245dde8adcf6be44591ef7a56392f1cb25c3fa4ba',
         jsonb_build_array(
          jsonb_build_array($was$0f262ec81feafc4478a67e046ab786f798449c1b34cd8dfaa7f0927c4228aed4$was$,$becomes$3c12160e70d5f4ef04ec6866400c726e4b2d6cd2afa2cd2f27480429872b8e97$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'protected registration prepare predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'protected registration prepare replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'protected registration prepare body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'protected registration prepare installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'protected registration prepare storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'b7506cc4c81327980fb146d245dde8adcf6be44591ef7a56392f1cb25c3fa4ba',
         '72f841376c68e60b5335e3f5ef3625eb64681b11ed6c16d3cb3393074738f5d8',
         jsonb_build_array(
          jsonb_build_array($was$3c12160e70d5f4ef04ec6866400c726e4b2d6cd2afa2cd2f27480429872b8e97$was$,$becomes$0f262ec81feafc4478a67e046ab786f798449c1b34cd8dfaa7f0927c4228aed4$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '3c12160e70d5f4ef04ec6866400c726e4b2d6cd2afa2cd2f27480429872b8e97',
         '0f262ec81feafc4478a67e046ab786f798449c1b34cd8dfaa7f0927c4228aed4',
         jsonb_build_array(
          jsonb_build_array($was$236ab9a0d4f409e37ca9c1292ff8f18ca53e2c8308eabdc128af6c6eb749cdc3$was$,$becomes$1fc2e523c762b4247bb870c964fe38d38a0e16d7158828acf0acbb7d763027c8$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '7ab5cb7bc720dc7a7176f3929ddee0415dcbd808ed8a9ee7d6cb0d6b12256f90',
         'fe2432f01f5b58400d3bc653f7fa1b472ad8f03fe177adb952837dde46adb461',
         jsonb_build_array(
          jsonb_build_array($was$236ab9a0d4f409e37ca9c1292ff8f18ca53e2c8308eabdc128af6c6eb749cdc3$was$,$becomes$1fc2e523c762b4247bb870c964fe38d38a0e16d7158828acf0acbb7d763027c8$becomes$),
          jsonb_build_array($was$c8a3e06e48fab99448066279f1bf1b2ce352ea2e4aeb03b5ff27152d1fdebcf3$was$,$becomes$17bdba5a6307b696bece7fbb0d02824a0542f6255d1ac69a9d793281a2b603cb$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '236ab9a0d4f409e37ca9c1292ff8f18ca53e2c8308eabdc128af6c6eb749cdc3',
         '1fc2e523c762b4247bb870c964fe38d38a0e16d7158828acf0acbb7d763027c8',
         jsonb_build_array(
          jsonb_build_array($was$c8a3e06e48fab99448066279f1bf1b2ce352ea2e4aeb03b5ff27152d1fdebcf3$was$,$becomes$17bdba5a6307b696bece7fbb0d02824a0542f6255d1ac69a9d793281a2b603cb$becomes$))),
        ('_authority_crud_storage_v3()',
         'c8a3e06e48fab99448066279f1bf1b2ce352ea2e4aeb03b5ff27152d1fdebcf3',
         '17bdba5a6307b696bece7fbb0d02824a0542f6255d1ac69a9d793281a2b603cb',
         jsonb_build_array(
          jsonb_build_array($was$4199448fdd5474c1e9fce9ae95020b9a02dc58066195d34f87c64afd0f18ed48$was$,$becomes$3f8f2e3fb9568fef85b809dea80a67ceaf9160f9e6511c9c2bbddc685af477bc$becomes$),
          jsonb_build_array($was$be0b007f2d8d417b535a4bf9b1af203896e071d75781613f1f3d37e9e830a091$was$,$becomes$18c7790f1463d3982e3f69b7b80f1e2af3210a1da06202f88abc44cb681d86e5$becomes$))),
        ('authority_resource_finalize_v2(jsonb,integer,integer)',
         '4199448fdd5474c1e9fce9ae95020b9a02dc58066195d34f87c64afd0f18ed48',
         '3f8f2e3fb9568fef85b809dea80a67ceaf9160f9e6511c9c2bbddc685af477bc',
         jsonb_build_array(
          jsonb_build_array($was$ -- Только подготовка: без полного Apply/Grant эта форма не получает final clock.
 -- Сравнение читает намерение и сертификат из закрытого manifest этого writer.
 IF (manifest->'intent') ? 'InitialAccessLabels'
  OR (manifest->'registration_certificate') ? 'initial_access_labels' THEN
  IF manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb
   OR NOT ((manifest->'intent') ? 'InitialAccessLabels')
   OR manifest#>'{registration_certificate,initial_access_labels}'
      IS DISTINCT FROM manifest#>'{intent,InitialAccessLabels}' THEN
   RAISE EXCEPTION 'protected registration certificate differs from intent' USING ERRCODE='42501';
  END IF;
  RAISE EXCEPTION 'protected registration requires verified apply and grant'
   USING ERRCODE='55000',CONSTRAINT='resource_registration_initial_labels_prepare_only';
 END IF;
 IF manifest->'intent'->>'kind'='child_registration' THEN$was$,$becomes$ IF manifest->'intent'->>'kind'='child_registration' THEN$becomes$))),
        ('_authority_resource_registration_intent_certificate_v2(jsonb,jsonb,jsonb,jsonb)',
         'be0b007f2d8d417b535a4bf9b1af203896e071d75781613f1f3d37e9e830a091',
         '18c7790f1463d3982e3f69b7b80f1e2af3210a1da06202f88abc44cb681d86e5',
         jsonb_build_array(
          jsonb_build_array($was$'registration_accounts',scope_result->'accounts','binding_refuses',refuses,'required',required,'work',scope_result->'work')
  || CASE WHEN intent ? 'InitialAccessLabels'
     THEN jsonb_build_object('initial_access_labels',intent->'InitialAccessLabels')
     ELSE '{}'::jsonb END;$was$,$becomes$'registration_accounts',scope_result->'accounts','binding_refuses',refuses,'required',required,'work',scope_result->'work');$becomes$),
          jsonb_build_array($was$ -- Метки относятся к намерению и каноническому NEW. Программа физической
 -- записи остаётся прежней до реализации Apply и Grant.
 IF intent ? 'InitialAccessLabels' THEN
  IF action_value<>1 OR versionless OR NOT isfinite(version_value) OR refuses
   OR module_value='iam' OR NOT live
   OR kaname.access_labels_valid_v1(intent->'InitialAccessLabels') IS DISTINCT FROM true
   OR intent->'InitialAccessLabels'='{}'::jsonb
   OR scope_result->'old_scopes' IS DISTINCT FROM '[]'::jsonb
   OR coalesce(command->>'parent_project_id','') COLLATE "C" !~ '^prj[a-zA-Z0-9_-]{1,61}$'
   OR coalesce(command->>'parent_account_id','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
   OR normalized_chain IS DISTINCT FROM jsonb_build_array(
    'project:'||(command->>'parent_project_id'),'account:'||(command->>'parent_account_id'))
   OR scope_result->'new_scopes' IS DISTINCT FROM jsonb_build_array(jsonb_build_object(
    'Registered',true,'ProjectID',command->>'parent_project_id','AccountID',command->>'parent_account_id'))
   OR relation_value IS DISTINCT FROM 'project'
   OR subject_value IS DISTINCT FROM ('project:'||(command->>'parent_project_id')) THEN
   RAISE EXCEPTION 'protected registration requires a versioned new project resource'
    USING ERRCODE='42501',CONSTRAINT='resource_registration_initial_labels_shape';
  END IF;
 END IF;
 RETURN jsonb_build_object('action',action_value,'model_type',model,$was$,$becomes$ RETURN jsonb_build_object('action',action_value,'model_type',model,$becomes$),
          jsonb_build_array($was$ IF intent-ARRAY['Action','Tuple','Mirror','RefusalOutcome','RefusalUnregister','InitialAccessLabels']$was$,$becomes$ IF intent-ARRAY['Action','Tuple','Mirror','RefusalOutcome','RefusalUnregister']$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'protected registration prepare predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'protected registration prepare replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'protected registration prepare body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'protected registration prepare installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'protected registration prepare storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd
