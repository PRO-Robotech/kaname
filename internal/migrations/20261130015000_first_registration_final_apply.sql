-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Защищённая первая регистрация использует только удержанные квитанции и
-- проверяет срок Apply на единственных часах финализации. Grant требуется до записи.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_require_apply_v1(
 p_manifest jsonb,p_at timestamptz,p_rows integer
) RETURNS integer
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE
 cert jsonb:=p_manifest->'registration_certificate';
 registration jsonb:=p_manifest->'registration_authority';
 held jsonb:=registration->'initial_label_hold';
 census jsonb:=held->'census';
 custody jsonb:=registration->'initial_role_custody';
 labels jsonb:=cert->'initial_access_labels';
 requirements jsonb:=held->'requirements';
 all_sources jsonb:=held#>'{authority,sources}';
 all_alternatives jsonb:=held->'apply_alternatives';
 source_count integer;counted integer:=0;used_rows integer;candidate_index integer;
 requirement jsonb;alternative record;candidate jsonb;
 def_id text;label_key text;scope_kind text;scope_id text;scope_expected text;
 definition_ids text[]:=ARRAY[]::text[];seen_labels jsonb:='{}'::jsonb;
 sources jsonb;alternatives jsonb;expiry timestamptz;live boolean;denied boolean:=false;
BEGIN
 IF p_at IS NULL OR NOT isfinite(p_at)
  OR p_manifest->>'state' IS DISTINCT FROM 'prepared'
  OR p_manifest->>'mode' IS DISTINCT FROM 'global'
  OR p_manifest->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR p_manifest->>'decision_at' IS NOT NULL
  OR p_manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb
  OR kaname.access_labels_valid_v1(labels) IS DISTINCT FROM true OR labels='{}'::jsonb
  OR labels IS DISTINCT FROM p_manifest#>'{intent,InitialAccessLabels}'
  OR labels IS DISTINCT FROM held->'access_labels'
  OR jsonb_typeof(custody) IS DISTINCT FROM 'object'
  OR cert->>'actor' IS NULL
  OR registration->'actor' IS DISTINCT FROM cert->'actor'
  OR held#>'{authority,actor}' IS DISTINCT FROM jsonb_build_object('type','service_account','id',cert->>'actor')
  OR p_manifest->>'nonce' IS NULL OR p_manifest->>'backend' IS NULL OR p_manifest->>'transaction_id' IS NULL
  OR (census->>'nonce',census->>'backend',census->>'transaction_id')
    IS DISTINCT FROM (p_manifest->>'nonce',p_manifest->>'backend',p_manifest->>'transaction_id')
  OR (custody->>'nonce',custody->>'backend',custody->>'transaction_id')
    IS DISTINCT FROM (p_manifest->>'nonce',p_manifest->>'backend',p_manifest->>'transaction_id')
  OR (census->>'actor',census->>'object_type',census->>'object_id',census->>'project_id',census->>'account_id')
    IS DISTINCT FROM (cert->>'actor',cert->>'object_type',cert->>'object_id',
       cert#>>'{command,parent_project_id}',cert#>>'{command,parent_account_id}')
  OR (custody->'actor',custody->'service',custody->'object_type',custody->'object_id')
    IS DISTINCT FROM (cert->'actor',cert->'service',cert->'object_type',cert->'object_id')
  OR jsonb_typeof(requirements) IS DISTINCT FROM 'array' OR jsonb_array_length(requirements) NOT BETWEEN 1 AND 64
  OR jsonb_typeof(all_sources) IS DISTINCT FROM 'object'
  OR jsonb_typeof(all_alternatives) IS DISTINCT FROM 'object'
  OR jsonb_typeof(held#>'{authority,source_count}') IS DISTINCT FROM 'number'
  OR (held#>>'{authority,source_count}') !~ '^[0-9]{1,4}$' THEN
  RAISE EXCEPTION 'first registration Apply receipt differs from prepared resource' USING ERRCODE='42501';
 END IF;
 source_count:=(held#>>'{authority,source_count}')::integer;
 used_rows:=8+2*jsonb_array_length(requirements)+2*source_count;
 IF source_count>4096 OR p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000 THEN
  RAISE EXCEPTION 'first registration final Apply budget exceeded' USING ERRCODE='54000';
 END IF;

 -- Sources, author rules, bindings and actor membership were verified and
 -- held in prewait. Only the lifetime is evaluated on the final clock.
 FOR requirement IN SELECT value FROM jsonb_array_elements(requirements) LOOP
  def_id:=requirement->>'definition_id';label_key:=requirement->>'key';
  scope_kind:=requirement->>'scope_kind';scope_id:=requirement->>'scope_id';
  scope_expected:=CASE scope_kind
   WHEN 'project' THEN cert#>>'{command,parent_project_id}'
   WHEN 'account' THEN cert#>>'{command,parent_account_id}'
   WHEN 'cluster' THEN 'cluster_root' END;
  IF coalesce(def_id,'')='' OR def_id=ANY(definition_ids)
   OR coalesce(label_key,'')='' OR seen_labels ? label_key OR NOT (labels ? label_key)
   OR requirement->'old_value' IS DISTINCT FROM 'null'::jsonb
   OR requirement->'new_value' IS DISTINCT FROM labels->label_key
   OR scope_expected IS NULL OR scope_id IS DISTINCT FROM scope_expected THEN
   RAISE EXCEPTION 'first registration Apply requirement differs from held labels' USING ERRCODE='42501';END IF;
  definition_ids:=array_append(definition_ids,def_id);
  seen_labels:=seen_labels||jsonb_build_object(label_key,requirement->'new_value');

  sources:=coalesce(all_sources->def_id,'[]'::jsonb);
  alternatives:=all_alternatives->def_id;
  IF jsonb_typeof(sources) IS DISTINCT FROM 'array' OR jsonb_typeof(alternatives) IS DISTINCT FROM 'array'
   OR jsonb_array_length(alternatives) IS DISTINCT FROM jsonb_array_length(sources)
   OR jsonb_array_length(alternatives)>source_count-counted THEN
   RAISE EXCEPTION 'first registration Apply alternative inventory differs' USING ERRCODE='42501';END IF;
  counted:=counted+jsonb_array_length(alternatives);live:=false;
  FOR alternative IN SELECT v,ordinality FROM jsonb_array_elements(alternatives) WITH ORDINALITY AS items(v,ordinality) LOOP
   candidate_index:=alternative.ordinality-1;
   candidate:=sources->candidate_index;
   IF alternative.v->'candidate_index' IS DISTINCT FROM to_jsonb(candidate_index)
    OR candidate->>'definition_id' IS DISTINCT FROM def_id
    OR candidate->>'scope_kind' IS DISTINCT FROM scope_kind
    OR candidate->>'scope_id' IS DISTINCT FROM scope_id
    OR coalesce(candidate->>'binding_id','')='' OR coalesce(candidate->>'role_id','')='' THEN
    RAISE EXCEPTION 'first registration Apply alternative coordinate differs' USING ERRCODE='42501';END IF;
   IF alternative.v->'expires_at'='null'::jsonb THEN
    live:=true;
   ELSIF jsonb_typeof(alternative.v->'expires_at')='string' THEN
    expiry:=(alternative.v->>'expires_at')::timestamptz;
    IF NOT isfinite(expiry) THEN
     RAISE EXCEPTION 'first registration Apply expiration must be finite' USING ERRCODE='42501';END IF;
    live:=live OR expiry>p_at;
   ELSE
    RAISE EXCEPTION 'first registration Apply expiration missing' USING ERRCODE='42501';
   END IF;
  END LOOP;
  denied:=denied OR NOT live;
 END LOOP;
 IF seen_labels IS DISTINCT FROM labels OR counted<>source_count
  OR all_sources-definition_ids<>'{}'::jsonb OR all_alternatives-definition_ids<>'{}'::jsonb THEN
  RAISE EXCEPTION 'first registration Apply receipt does not cover its label set' USING ERRCODE='42501';END IF;
 IF denied THEN
  RAISE EXCEPTION 'first registration access label Apply denied at decision time'
   USING ERRCODE='42501',CONSTRAINT='resource_registration_initial_labels_apply_denied';
 END IF;
 RETURN used_rows;
END;
$apply$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE r record; fn regprocedure:='kaname._authority_resource_first_registration_require_apply_v1(jsonb,timestamptz,integer)'::regprocedure;
BEGIN
 EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',fn);
 FOR r IN SELECT DISTINCT u.rolname FROM pg_catalog.pg_proc p CROSS JOIN LATERAL
  aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a JOIN pg_catalog.pg_roles u ON u.oid=a.grantee
  WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',fn,r.rolname);
 END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_resource_finalize_v2(jsonb,integer,integer)',
         '4199448fdd5474c1e9fce9ae95020b9a02dc58066195d34f87c64afd0f18ed48',
         'd858c066f0524f935c1682c6f060606a5c8462c2d298ace69a4cb10c14bfb65b',
         jsonb_build_array(
          jsonb_build_array($was$ materialized jsonb;generation_final jsonb;entry jsonb;field text;actual_keys text[];held_keys text[];$was$,$becomes$ materialized jsonb;generation_final jsonb;entry jsonb;field text;actual_keys text[];held_keys text[];
 protected_first boolean:=false;$becomes$),
          jsonb_build_array($was$ -- Только подготовка: без полного Apply/Grant эта форма не получает final clock.$was$,$becomes$ -- Ранний барьер сохраняется для подготовок без полного набора квитанций.$becomes$),
          jsonb_build_array($was$  IF manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb$was$,$becomes$  IF (manifest->'intent') ? 'kind' OR manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb$becomes$),
          jsonb_build_array($was$  RAISE EXCEPTION 'protected registration requires verified apply and grant'
   USING ERRCODE='55000',CONSTRAINT='resource_registration_initial_labels_prepare_only';$was$,$becomes$  IF jsonb_typeof(manifest#>'{registration_authority,initial_role_custody}') IS DISTINCT FROM 'object' THEN
   RAISE EXCEPTION 'protected registration requires verified apply and grant'
    USING ERRCODE='55000',CONSTRAINT='resource_registration_initial_labels_prepare_only';
  END IF;
  protected_first:=true;$becomes$),
          jsonb_build_array($was$  materialized:=manifest->'registration_body';
$was$,$becomes$  IF protected_first THEN
   count_rows:=count_rows+kaname._authority_resource_first_registration_require_apply_v1(manifest,at_time,p_rows-count_rows);
   -- Grant для канонического NEW требуется до материализации.
   RAISE EXCEPTION 'protected registration requires verified apply and grant'
    USING ERRCODE='55000',CONSTRAINT='resource_registration_initial_labels_prepare_only';
  END IF;
  materialized:=manifest->'registration_body';
$becomes$))),
        ('_authority_crud_storage_v3()',
         'b9a51c436f53938d514ed60e7fd7b361a15e01c09f09bc34b56ac272ff471a91',
         '0fe153876b7612ef790bee8dc6629589c3c238ef2184d6baf6237048d7917918',
         jsonb_build_array(
          jsonb_build_array($was$4199448fdd5474c1e9fce9ae95020b9a02dc58066195d34f87c64afd0f18ed48$was$,$becomes$d858c066f0524f935c1682c6f060606a5c8462c2d298ace69a4cb10c14bfb65b$becomes$),
          jsonb_build_array($was$ ('_authority_resource_first_registration_role_hold_v1(jsonb,integer,integer)','d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f',false,'v',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_require_apply_v1(jsonb,timestamptz,integer)','ba3d3f784aa0047ad2c9ea5a18558cdd94a480d0a11538f5ab68d43b4684c5b3',false,'s',true,'private'),
 ('_authority_resource_first_registration_role_hold_v1(jsonb,integer,integer)','d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f',false,'v',true,'private'),$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '12f912b7baaaf3e1f4c3d25fdc12556edb9d7010abfbb14942d41dbdd0d4c29e',
         '0a2164fd1cb1302606459ade3006877d0a31d89170a12ddd5db06eee18c82ed2',
         jsonb_build_array(
          jsonb_build_array($was$b9a51c436f53938d514ed60e7fd7b361a15e01c09f09bc34b56ac272ff471a91$was$,$becomes$0fe153876b7612ef790bee8dc6629589c3c238ef2184d6baf6237048d7917918$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '9427363675ba5a001d2245bd6765a4ca42909353ae3501cc2e87836756fd6575',
         '8fde0f86eaf9508f843dcf6418914e8a9c7685798e118c094b52425663df5d7a',
         jsonb_build_array(
          jsonb_build_array($was$b9a51c436f53938d514ed60e7fd7b361a15e01c09f09bc34b56ac272ff471a91$was$,$becomes$0fe153876b7612ef790bee8dc6629589c3c238ef2184d6baf6237048d7917918$becomes$),
          jsonb_build_array($was$12f912b7baaaf3e1f4c3d25fdc12556edb9d7010abfbb14942d41dbdd0d4c29e$was$,$becomes$0a2164fd1cb1302606459ade3006877d0a31d89170a12ddd5db06eee18c82ed2$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '19a79a899b519248c07d18a6bafe561002808d0612cffda5096bd955e4553cbf',
         'b216d6d038de97b13f591820ce0ab8e1fb7886a34b12897192d1114f0918ebbe',
         jsonb_build_array(
          jsonb_build_array($was$12f912b7baaaf3e1f4c3d25fdc12556edb9d7010abfbb14942d41dbdd0d4c29e$was$,$becomes$0a2164fd1cb1302606459ade3006877d0a31d89170a12ddd5db06eee18c82ed2$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '85c560902dd3963fa3256d34cb5243d6551586d21d4cad09540c4a42c216c1b0',
         '18bdcf997332ce6b79078ac0cabfa266d80d7d33c1fa36f2adda68677dca6e71',
         jsonb_build_array(
          jsonb_build_array($was$19a79a899b519248c07d18a6bafe561002808d0612cffda5096bd955e4553cbf$was$,$becomes$b216d6d038de97b13f591820ce0ab8e1fb7886a34b12897192d1114f0918ebbe$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration final Apply predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration final Apply replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration final Apply body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration final Apply installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration final Apply storage graph differs' USING ERRCODE='55000';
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
         '18bdcf997332ce6b79078ac0cabfa266d80d7d33c1fa36f2adda68677dca6e71',
         '85c560902dd3963fa3256d34cb5243d6551586d21d4cad09540c4a42c216c1b0',
         jsonb_build_array(
          jsonb_build_array($was$b216d6d038de97b13f591820ce0ab8e1fb7886a34b12897192d1114f0918ebbe$was$,$becomes$19a79a899b519248c07d18a6bafe561002808d0612cffda5096bd955e4553cbf$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'b216d6d038de97b13f591820ce0ab8e1fb7886a34b12897192d1114f0918ebbe',
         '19a79a899b519248c07d18a6bafe561002808d0612cffda5096bd955e4553cbf',
         jsonb_build_array(
          jsonb_build_array($was$0a2164fd1cb1302606459ade3006877d0a31d89170a12ddd5db06eee18c82ed2$was$,$becomes$12f912b7baaaf3e1f4c3d25fdc12556edb9d7010abfbb14942d41dbdd0d4c29e$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '8fde0f86eaf9508f843dcf6418914e8a9c7685798e118c094b52425663df5d7a',
         '9427363675ba5a001d2245bd6765a4ca42909353ae3501cc2e87836756fd6575',
         jsonb_build_array(
          jsonb_build_array($was$0a2164fd1cb1302606459ade3006877d0a31d89170a12ddd5db06eee18c82ed2$was$,$becomes$12f912b7baaaf3e1f4c3d25fdc12556edb9d7010abfbb14942d41dbdd0d4c29e$becomes$),
          jsonb_build_array($was$0fe153876b7612ef790bee8dc6629589c3c238ef2184d6baf6237048d7917918$was$,$becomes$b9a51c436f53938d514ed60e7fd7b361a15e01c09f09bc34b56ac272ff471a91$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '0a2164fd1cb1302606459ade3006877d0a31d89170a12ddd5db06eee18c82ed2',
         '12f912b7baaaf3e1f4c3d25fdc12556edb9d7010abfbb14942d41dbdd0d4c29e',
         jsonb_build_array(
          jsonb_build_array($was$0fe153876b7612ef790bee8dc6629589c3c238ef2184d6baf6237048d7917918$was$,$becomes$b9a51c436f53938d514ed60e7fd7b361a15e01c09f09bc34b56ac272ff471a91$becomes$))),
        ('_authority_crud_storage_v3()',
         '0fe153876b7612ef790bee8dc6629589c3c238ef2184d6baf6237048d7917918',
         'b9a51c436f53938d514ed60e7fd7b361a15e01c09f09bc34b56ac272ff471a91',
         jsonb_build_array(
          jsonb_build_array($was$ ('_authority_resource_first_registration_require_apply_v1(jsonb,timestamptz,integer)','ba3d3f784aa0047ad2c9ea5a18558cdd94a480d0a11538f5ab68d43b4684c5b3',false,'s',true,'private'),
 ('_authority_resource_first_registration_role_hold_v1(jsonb,integer,integer)','d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f',false,'v',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_role_hold_v1(jsonb,integer,integer)','d7ae31036863cc805419e5c1dd097603d5cc26a8ec756528ddc361780a5c997f',false,'v',true,'private'),$becomes$),
          jsonb_build_array($was$d858c066f0524f935c1682c6f060606a5c8462c2d298ace69a4cb10c14bfb65b$was$,$becomes$4199448fdd5474c1e9fce9ae95020b9a02dc58066195d34f87c64afd0f18ed48$becomes$))),
        ('authority_resource_finalize_v2(jsonb,integer,integer)',
         'd858c066f0524f935c1682c6f060606a5c8462c2d298ace69a4cb10c14bfb65b',
         '4199448fdd5474c1e9fce9ae95020b9a02dc58066195d34f87c64afd0f18ed48',
         jsonb_build_array(
          jsonb_build_array($was$  IF protected_first THEN
   count_rows:=count_rows+kaname._authority_resource_first_registration_require_apply_v1(manifest,at_time,p_rows-count_rows);
   -- Grant для канонического NEW требуется до материализации.
   RAISE EXCEPTION 'protected registration requires verified apply and grant'
    USING ERRCODE='55000',CONSTRAINT='resource_registration_initial_labels_prepare_only';
  END IF;
  materialized:=manifest->'registration_body';
$was$,$becomes$  materialized:=manifest->'registration_body';
$becomes$),
          jsonb_build_array($was$  IF jsonb_typeof(manifest#>'{registration_authority,initial_role_custody}') IS DISTINCT FROM 'object' THEN
   RAISE EXCEPTION 'protected registration requires verified apply and grant'
    USING ERRCODE='55000',CONSTRAINT='resource_registration_initial_labels_prepare_only';
  END IF;
  protected_first:=true;$was$,$becomes$  RAISE EXCEPTION 'protected registration requires verified apply and grant'
   USING ERRCODE='55000',CONSTRAINT='resource_registration_initial_labels_prepare_only';$becomes$),
          jsonb_build_array($was$  IF (manifest->'intent') ? 'kind' OR manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb$was$,$becomes$  IF manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb$becomes$),
          jsonb_build_array($was$ -- Ранний барьер сохраняется для подготовок без полного набора квитанций.$was$,$becomes$ -- Только подготовка: без полного Apply/Grant эта форма не получает final clock.$becomes$),
          jsonb_build_array($was$ materialized jsonb;generation_final jsonb;entry jsonb;field text;actual_keys text[];held_keys text[];
 protected_first boolean:=false;$was$,$becomes$ materialized jsonb;generation_final jsonb;entry jsonb;field text;actual_keys text[];held_keys text[];$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration final Apply predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration final Apply replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration final Apply body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration final Apply installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration final Apply storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_resource_first_registration_require_apply_v1(jsonb,timestamptz,integer);
