-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Версия policy inventory подтверждается под подписанным GLOBAL до появления
-- эпохи NEW. Квитанция фиксирует состояние политики, не разрешение на Grant.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
         'ad9230edf198624a3d9caa84ee5a5a9954b79cd9afa58b1e0b64b60eb3dd2807',
         'c68e2acc274f1f3c5a090f520dd22f4d7d39e472b40e7eb8113f21f1c58a1483',
         jsonb_build_array(
          jsonb_build_array($was$ expected_accounts jsonb;key_value text;entry record;global_required boolean;requires_update boolean;
$was$,$becomes$ expected_accounts jsonb;key_value text;entry record;global_required boolean;requires_update boolean;
 issuer_population jsonb;issuer_receipt jsonb:='{}'::jsonb;issuer_rows integer;
$becomes$),
          jsonb_build_array($was$ global_required:=(maximum->>'global')::boolean OR (predicates->>'global')::boolean;
$was$,$becomes$ global_required:=(maximum->>'global')::boolean OR (predicates->>'global')::boolean;
 IF p_envelope ? 'initial_issuer_population' THEN
  IF action_value<>1 OR NOT (certificate ? 'initial_access_labels')
   OR certificate->'initial_access_labels' IS DISTINCT FROM p_envelope#>'{intent,InitialAccessLabels}'
   OR jsonb_typeof(p_envelope->'initial_issuer_population') IS DISTINCT FROM 'object' THEN
   RAISE EXCEPTION 'issuer population requires a protected first registration' USING ERRCODE='42501';END IF;
  -- The certificate is owner-derived. The proposal can request the proof,
  -- but only fresh signed GLOBAL admission can protect its population.
  global_required:=true;
 END IF;
$becomes$),
          jsonb_build_array($was$ SELECT * INTO STRICT epoch_result FROM kaname._authority_resource_epoch_wait_v2(maximum->'source_guards',policy,
$was$,$becomes$ -- Compare before epoch_wait can insert the missing epoch of NEW. The
 -- attested global roots exclude competing policy writers during the read.
 IF p_envelope ? 'initial_issuer_population' THEN
  IF used_rows>=p_rows OR used_reads>=p_reads THEN
   RAISE EXCEPTION 'registration issuer population budget exceeded' USING ERRCODE='54000';END IF;
  SELECT jsonb_build_object('generation',r.generation,'count',r.row_count,'revision',r.revision_sum),r.row_count
   INTO STRICT issuer_population,issuer_rows FROM kaname.authority_policy_population_read(p_rows-used_rows) r;
  IF issuer_population IS DISTINCT FROM p_envelope->'initial_issuer_population' THEN
   RAISE EXCEPTION 'registration issuer population changed' USING ERRCODE='P1034';END IF;
  used_rows:=used_rows+issuer_rows;used_reads:=used_reads+1;
  issuer_receipt:=jsonb_build_object('initial_issuer_population',jsonb_build_object(
   'population',issuer_population,'actor',certificate->'actor','service',certificate->'service',
   'object_type',certificate->'object_type','object_id',certificate->'object_id',
   'nonce',proof->'nonce','backend',proof->'backend','transaction_id',proof->'transaction_id'));
 END IF;
 SELECT * INTO STRICT epoch_result FROM kaname._authority_resource_epoch_wait_v2(maximum->'source_guards',policy,
$becomes$),
          jsonb_build_array($was$  'authority',authority_result.authority,'body',materialized,'maximum',maximum,'epoch_witness',epoch_result.lock_witness,
$was$,$becomes$  'authority',authority_result.authority||issuer_receipt,'body',materialized,'maximum',maximum,'epoch_witness',epoch_result.lock_witness,
$becomes$))),
        ('_authority_crud_storage_v3()',
         'c495373b06c4ab114b56116fa1b36156ece4950e0900087d33359ba67ae32822',
         '5b52bfbb35953f26c7d9fa131825433ec39a3555dc9e7e71aaab25cb58f86feb',
         jsonb_build_array(
          jsonb_build_array($was$ad9230edf198624a3d9caa84ee5a5a9954b79cd9afa58b1e0b64b60eb3dd2807$was$,$becomes$c68e2acc274f1f3c5a090f520dd22f4d7d39e472b40e7eb8113f21f1c58a1483$becomes$),
          jsonb_build_array($was$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
$was$,$becomes$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p
  WHERE p.oid=to_regprocedure('kaname.authority_policy_population_read(integer)')
   AND p.proowner=owner_oid AND p.prokind='f' AND p.prosecdef AND p.provolatile='s'
   AND p.prorettype='record'::regtype AND p.proretset AND p.pronargdefaults=0
   AND p.proargnames=ARRAY['p_limit','generation','row_count','revision_sum']
   AND p.proallargtypes=ARRAY['integer'::regtype::oid,'text'::regtype::oid,'integer'::regtype::oid,'text'::regtype::oid]
   AND p.proargmodes=ARRAY['i','t','t','t']::"char"[]
   AND p.proconfig=ARRAY['search_path=pg_catalog, kaname']
   AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='82808adb1c2f7ea73abc81430aa51b6c8f941b81910ead0a2704e04b1b15be4e'
   AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    WHERE a.grantee=0 AND a.privilege_type='EXECUTE')) THEN RETURN false;END IF;
$becomes$))),
        ('_authority_full_contract_storage_v3()',
         'de3a8d3d6fdc96ab843159376dfeb6886a15bf877bbe228729fa80458ea7555f',
         '5e031c8d0e39606ae21c923cbd97ff2532a91d0efd725b6350f1562083896d6b',
         jsonb_build_array(
          jsonb_build_array($was$c495373b06c4ab114b56116fa1b36156ece4950e0900087d33359ba67ae32822$was$,$becomes$5b52bfbb35953f26c7d9fa131825433ec39a3555dc9e7e71aaab25cb58f86feb$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '07881ee11237e155cf8513ddf4868a6331a3a92ce6e38e6ebee6d45e5e41eebb',
         'b5f0fe135f8a9667254e3869d9bdb12cabf2ad6cd4d74fc467a38b6deddc3443',
         jsonb_build_array(
          jsonb_build_array($was$c495373b06c4ab114b56116fa1b36156ece4950e0900087d33359ba67ae32822$was$,$becomes$5b52bfbb35953f26c7d9fa131825433ec39a3555dc9e7e71aaab25cb58f86feb$becomes$),
          jsonb_build_array($was$de3a8d3d6fdc96ab843159376dfeb6886a15bf877bbe228729fa80458ea7555f$was$,$becomes$5e031c8d0e39606ae21c923cbd97ff2532a91d0efd725b6350f1562083896d6b$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'ea0c4bd4e715483f3954dd695efb994a135a36d519da09aebd9b40e2ce3eb101',
         'd4f16c81b51685d06b3a1eb02f834d46b54d1c04ddb6ff9954b5f4b5f16c55b1',
         jsonb_build_array(
          jsonb_build_array($was$de3a8d3d6fdc96ab843159376dfeb6886a15bf877bbe228729fa80458ea7555f$was$,$becomes$5e031c8d0e39606ae21c923cbd97ff2532a91d0efd725b6350f1562083896d6b$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '21842ef73011fc9d8136f153bc639143659f3f0aaccdca60f2f29a0b3d86a48d',
         '2848d5589a920a9fc0ff46ba2663b55128f1b2460d7bdc7bfcb03da68b7c26e5',
         jsonb_build_array(
          jsonb_build_array($was$ea0c4bd4e715483f3954dd695efb994a135a36d519da09aebd9b40e2ce3eb101$was$,$becomes$d4f16c81b51685d06b3a1eb02f834d46b54d1c04ddb6ff9954b5f4b5f16c55b1$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration issuer population predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration issuer population replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration issuer population body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration issuer population installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration issuer population storage graph differs' USING ERRCODE='55000';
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
         '2848d5589a920a9fc0ff46ba2663b55128f1b2460d7bdc7bfcb03da68b7c26e5',
         '21842ef73011fc9d8136f153bc639143659f3f0aaccdca60f2f29a0b3d86a48d',
         jsonb_build_array(
          jsonb_build_array($was$d4f16c81b51685d06b3a1eb02f834d46b54d1c04ddb6ff9954b5f4b5f16c55b1$was$,$becomes$ea0c4bd4e715483f3954dd695efb994a135a36d519da09aebd9b40e2ce3eb101$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'd4f16c81b51685d06b3a1eb02f834d46b54d1c04ddb6ff9954b5f4b5f16c55b1',
         'ea0c4bd4e715483f3954dd695efb994a135a36d519da09aebd9b40e2ce3eb101',
         jsonb_build_array(
          jsonb_build_array($was$5e031c8d0e39606ae21c923cbd97ff2532a91d0efd725b6350f1562083896d6b$was$,$becomes$de3a8d3d6fdc96ab843159376dfeb6886a15bf877bbe228729fa80458ea7555f$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'b5f0fe135f8a9667254e3869d9bdb12cabf2ad6cd4d74fc467a38b6deddc3443',
         '07881ee11237e155cf8513ddf4868a6331a3a92ce6e38e6ebee6d45e5e41eebb',
         jsonb_build_array(
          jsonb_build_array($was$5e031c8d0e39606ae21c923cbd97ff2532a91d0efd725b6350f1562083896d6b$was$,$becomes$de3a8d3d6fdc96ab843159376dfeb6886a15bf877bbe228729fa80458ea7555f$becomes$),
          jsonb_build_array($was$5b52bfbb35953f26c7d9fa131825433ec39a3555dc9e7e71aaab25cb58f86feb$was$,$becomes$c495373b06c4ab114b56116fa1b36156ece4950e0900087d33359ba67ae32822$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '5e031c8d0e39606ae21c923cbd97ff2532a91d0efd725b6350f1562083896d6b',
         'de3a8d3d6fdc96ab843159376dfeb6886a15bf877bbe228729fa80458ea7555f',
         jsonb_build_array(
          jsonb_build_array($was$5b52bfbb35953f26c7d9fa131825433ec39a3555dc9e7e71aaab25cb58f86feb$was$,$becomes$c495373b06c4ab114b56116fa1b36156ece4950e0900087d33359ba67ae32822$becomes$))),
        ('_authority_crud_storage_v3()',
         '5b52bfbb35953f26c7d9fa131825433ec39a3555dc9e7e71aaab25cb58f86feb',
         'c495373b06c4ab114b56116fa1b36156ece4950e0900087d33359ba67ae32822',
         jsonb_build_array(
          jsonb_build_array($was$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p
  WHERE p.oid=to_regprocedure('kaname.authority_policy_population_read(integer)')
   AND p.proowner=owner_oid AND p.prokind='f' AND p.prosecdef AND p.provolatile='s'
   AND p.prorettype='record'::regtype AND p.proretset AND p.pronargdefaults=0
   AND p.proargnames=ARRAY['p_limit','generation','row_count','revision_sum']
   AND p.proallargtypes=ARRAY['integer'::regtype::oid,'text'::regtype::oid,'integer'::regtype::oid,'text'::regtype::oid]
   AND p.proargmodes=ARRAY['i','t','t','t']::"char"[]
   AND p.proconfig=ARRAY['search_path=pg_catalog, kaname']
   AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='82808adb1c2f7ea73abc81430aa51b6c8f941b81910ead0a2704e04b1b15be4e'
   AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    WHERE a.grantee=0 AND a.privilege_type='EXECUTE')) THEN RETURN false;END IF;
$was$,$becomes$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
$becomes$),
          jsonb_build_array($was$c68e2acc274f1f3c5a090f520dd22f4d7d39e472b40e7eb8113f21f1c58a1483$was$,$becomes$ad9230edf198624a3d9caa84ee5a5a9954b79cd9afa58b1e0b64b60eb3dd2807$becomes$))),
        ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
         'c68e2acc274f1f3c5a090f520dd22f4d7d39e472b40e7eb8113f21f1c58a1483',
         'ad9230edf198624a3d9caa84ee5a5a9954b79cd9afa58b1e0b64b60eb3dd2807',
         jsonb_build_array(
          jsonb_build_array($was$  'authority',authority_result.authority||issuer_receipt,'body',materialized,'maximum',maximum,'epoch_witness',epoch_result.lock_witness,
$was$,$becomes$  'authority',authority_result.authority,'body',materialized,'maximum',maximum,'epoch_witness',epoch_result.lock_witness,
$becomes$),
          jsonb_build_array($was$ -- Compare before epoch_wait can insert the missing epoch of NEW. The
 -- attested global roots exclude competing policy writers during the read.
 IF p_envelope ? 'initial_issuer_population' THEN
  IF used_rows>=p_rows OR used_reads>=p_reads THEN
   RAISE EXCEPTION 'registration issuer population budget exceeded' USING ERRCODE='54000';END IF;
  SELECT jsonb_build_object('generation',r.generation,'count',r.row_count,'revision',r.revision_sum),r.row_count
   INTO STRICT issuer_population,issuer_rows FROM kaname.authority_policy_population_read(p_rows-used_rows) r;
  IF issuer_population IS DISTINCT FROM p_envelope->'initial_issuer_population' THEN
   RAISE EXCEPTION 'registration issuer population changed' USING ERRCODE='P1034';END IF;
  used_rows:=used_rows+issuer_rows;used_reads:=used_reads+1;
  issuer_receipt:=jsonb_build_object('initial_issuer_population',jsonb_build_object(
   'population',issuer_population,'actor',certificate->'actor','service',certificate->'service',
   'object_type',certificate->'object_type','object_id',certificate->'object_id',
   'nonce',proof->'nonce','backend',proof->'backend','transaction_id',proof->'transaction_id'));
 END IF;
 SELECT * INTO STRICT epoch_result FROM kaname._authority_resource_epoch_wait_v2(maximum->'source_guards',policy,
$was$,$becomes$ SELECT * INTO STRICT epoch_result FROM kaname._authority_resource_epoch_wait_v2(maximum->'source_guards',policy,
$becomes$),
          jsonb_build_array($was$ global_required:=(maximum->>'global')::boolean OR (predicates->>'global')::boolean;
 IF p_envelope ? 'initial_issuer_population' THEN
  IF action_value<>1 OR NOT (certificate ? 'initial_access_labels')
   OR certificate->'initial_access_labels' IS DISTINCT FROM p_envelope#>'{intent,InitialAccessLabels}'
   OR jsonb_typeof(p_envelope->'initial_issuer_population') IS DISTINCT FROM 'object' THEN
   RAISE EXCEPTION 'issuer population requires a protected first registration' USING ERRCODE='42501';END IF;
  -- The certificate is owner-derived. The proposal can request the proof,
  -- but only fresh signed GLOBAL admission can protect its population.
  global_required:=true;
 END IF;
$was$,$becomes$ global_required:=(maximum->>'global')::boolean OR (predicates->>'global')::boolean;
$becomes$),
          jsonb_build_array($was$ expected_accounts jsonb;key_value text;entry record;global_required boolean;requires_update boolean;
 issuer_population jsonb;issuer_receipt jsonb:='{}'::jsonb;issuer_rows integer;
$was$,$becomes$ expected_accounts jsonb;key_value text;entry record;global_required boolean;requires_update boolean;
$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration issuer population predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration issuer population replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration issuer population body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration issuer population installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration issuer population storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd
