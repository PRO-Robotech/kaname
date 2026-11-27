-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- В защищённой первой регистрации подписанный prewait выполняет закрытые
-- проверки источников с общим бюджетом. Наружу возвращаются только счётчики.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
         'c68e2acc274f1f3c5a090f520dd22f4d7d39e472b40e7eb8113f21f1c58a1483',
         '9133b1e236f2bc6dec058ad147e61f5e09f2065da1182f62da6dea5e3c975a5f',
         jsonb_build_array(
          jsonb_build_array($was$ issuer_population jsonb;issuer_receipt jsonb:='{}'::jsonb;issuer_rows integer;
$was$,$becomes$ issuer_population jsonb;issuer_receipt jsonb:='{}'::jsonb;issuer_rows integer;
 initial_sources jsonb;label_proof jsonb;topology_proof record;holder_proof record;role_proof record;
$becomes$),
          jsonb_build_array($was$ sources:=kaname._authority_resource_registration_direct_sources_v2(source_index,certificate);
$was$,$becomes$ IF p_envelope ? 'initial_source_holds' THEN
  initial_sources:=p_envelope->'initial_source_holds';
  IF NOT (p_envelope ? 'initial_issuer_population') OR NOT (certificate ? 'initial_access_labels')
   OR action_value<>1 OR jsonb_typeof(initial_sources) IS DISTINCT FROM 'object'
   OR NOT (initial_sources ?& ARRAY['absence','scopes','named','topology','holders','roles'])
   OR initial_sources-ARRAY['absence','scopes','named','topology','holders','roles']<>'{}'::jsonb THEN
   RAISE EXCEPTION 'protected first registration source inventory differs' USING ERRCODE='42501';END IF;
 END IF;
 sources:=kaname._authority_resource_registration_direct_sources_v2(source_index,certificate);
$becomes$),
          jsonb_build_array($was$ PERFORM kaname._authority_resource_registration_store_v2(compiled);
 RETURN QUERY SELECT used_rows,used_reads;$was$,$becomes$ PERFORM kaname._authority_resource_registration_store_v2(compiled);
 IF initial_sources IS NOT NULL THEN
  -- Attach each owner proof to this prepared manifest before returning to the invoker.
  -- The public entry keeps the same two counters and exposes no private rows.
  label_proof:=kaname._authority_resource_first_registration_label_hold_v1(source_index,
   initial_sources->'absence',initial_sources->'scopes',initial_sources->'named',
   p_rows-used_rows,p_reads-used_reads);
  used_rows:=used_rows+(label_proof#>>'{named,logical_rows}')::integer+(label_proof#>>'{hold,rows}')::integer;
  used_reads:=used_reads+(label_proof#>>'{named,logical_reads}')::integer+(label_proof#>>'{hold,reads}')::integer;
  IF used_rows IS NULL OR used_rows>p_rows OR used_reads IS NULL OR used_reads>p_reads THEN
   RAISE EXCEPTION 'protected first registration label hold exceeds budget' USING ERRCODE='54000';END IF;
  SELECT * INTO STRICT topology_proof FROM kaname._authority_resource_first_registration_topology_hold_v1(
   initial_sources->'topology',p_rows-used_rows,p_reads-used_reads);
  used_rows:=used_rows+topology_proof.logical_rows;used_reads:=used_reads+topology_proof.logical_reads;
  SELECT * INTO STRICT holder_proof FROM kaname._authority_resource_first_registration_holder_generations_v1(
   initial_sources->'holders',p_rows-used_rows,p_reads-used_reads);
  used_rows:=used_rows+holder_proof.logical_rows;used_reads:=used_reads+holder_proof.logical_reads;
  SELECT * INTO STRICT role_proof FROM kaname._authority_resource_first_registration_role_hold_v1(
   initial_sources->'roles',p_rows-used_rows,p_reads-used_reads);
  used_rows:=used_rows+role_proof.logical_rows;used_reads:=used_reads+role_proof.logical_reads;
  IF used_rows IS NULL OR used_rows>p_rows OR used_reads IS NULL OR used_reads>p_reads THEN
   RAISE EXCEPTION 'protected first registration source holds exceed budget' USING ERRCODE='54000';END IF;
 END IF;
 RETURN QUERY SELECT used_rows,used_reads;$becomes$))),
        ('_authority_crud_storage_v3()',
         '4c8096daf77b174aa44a9d8c7168c929ebea9432878c964ceba9236376257e2e',
         'b9a51c436f53938d514ed60e7fd7b361a15e01c09f09bc34b56ac272ff471a91',
         jsonb_build_array(
          jsonb_build_array($was$c68e2acc274f1f3c5a090f520dd22f4d7d39e472b40e7eb8113f21f1c58a1483$was$,$becomes$9133b1e236f2bc6dec058ad147e61f5e09f2065da1182f62da6dea5e3c975a5f$becomes$))),
        ('_authority_full_contract_storage_v3()',
         'a39811fecf49f15270e43fe5c35801b7dc37fb1f5c953e53d4d70c048d51895b',
         '12f912b7baaaf3e1f4c3d25fdc12556edb9d7010abfbb14942d41dbdd0d4c29e',
         jsonb_build_array(
          jsonb_build_array($was$4c8096daf77b174aa44a9d8c7168c929ebea9432878c964ceba9236376257e2e$was$,$becomes$b9a51c436f53938d514ed60e7fd7b361a15e01c09f09bc34b56ac272ff471a91$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'b6d873d5f139f72f266bd4eb91ddc09a5f52878609b79ef0352db8c52cf0d9db',
         '9427363675ba5a001d2245bd6765a4ca42909353ae3501cc2e87836756fd6575',
         jsonb_build_array(
          jsonb_build_array($was$4c8096daf77b174aa44a9d8c7168c929ebea9432878c964ceba9236376257e2e$was$,$becomes$b9a51c436f53938d514ed60e7fd7b361a15e01c09f09bc34b56ac272ff471a91$becomes$),
          jsonb_build_array($was$a39811fecf49f15270e43fe5c35801b7dc37fb1f5c953e53d4d70c048d51895b$was$,$becomes$12f912b7baaaf3e1f4c3d25fdc12556edb9d7010abfbb14942d41dbdd0d4c29e$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '60fd15558ed5033294ccdd48e63eacc1278c52091f1d2e5151857e0c30d7efef',
         '19a79a899b519248c07d18a6bafe561002808d0612cffda5096bd955e4553cbf',
         jsonb_build_array(
          jsonb_build_array($was$a39811fecf49f15270e43fe5c35801b7dc37fb1f5c953e53d4d70c048d51895b$was$,$becomes$12f912b7baaaf3e1f4c3d25fdc12556edb9d7010abfbb14942d41dbdd0d4c29e$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '1ec71fd22a271d676aa9af54800a1be28c1f02a84b74ea7c6964f8227ee32b3a',
         '85c560902dd3963fa3256d34cb5243d6551586d21d4cad09540c4a42c216c1b0',
         jsonb_build_array(
          jsonb_build_array($was$60fd15558ed5033294ccdd48e63eacc1278c52091f1d2e5151857e0c30d7efef$was$,$becomes$19a79a899b519248c07d18a6bafe561002808d0612cffda5096bd955e4553cbf$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration source holds predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration source holds replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration source holds body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration source holds installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration source holds storage graph differs' USING ERRCODE='55000';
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
         '85c560902dd3963fa3256d34cb5243d6551586d21d4cad09540c4a42c216c1b0',
         '1ec71fd22a271d676aa9af54800a1be28c1f02a84b74ea7c6964f8227ee32b3a',
         jsonb_build_array(
          jsonb_build_array($was$19a79a899b519248c07d18a6bafe561002808d0612cffda5096bd955e4553cbf$was$,$becomes$60fd15558ed5033294ccdd48e63eacc1278c52091f1d2e5151857e0c30d7efef$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '19a79a899b519248c07d18a6bafe561002808d0612cffda5096bd955e4553cbf',
         '60fd15558ed5033294ccdd48e63eacc1278c52091f1d2e5151857e0c30d7efef',
         jsonb_build_array(
          jsonb_build_array($was$12f912b7baaaf3e1f4c3d25fdc12556edb9d7010abfbb14942d41dbdd0d4c29e$was$,$becomes$a39811fecf49f15270e43fe5c35801b7dc37fb1f5c953e53d4d70c048d51895b$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '9427363675ba5a001d2245bd6765a4ca42909353ae3501cc2e87836756fd6575',
         'b6d873d5f139f72f266bd4eb91ddc09a5f52878609b79ef0352db8c52cf0d9db',
         jsonb_build_array(
          jsonb_build_array($was$12f912b7baaaf3e1f4c3d25fdc12556edb9d7010abfbb14942d41dbdd0d4c29e$was$,$becomes$a39811fecf49f15270e43fe5c35801b7dc37fb1f5c953e53d4d70c048d51895b$becomes$),
          jsonb_build_array($was$b9a51c436f53938d514ed60e7fd7b361a15e01c09f09bc34b56ac272ff471a91$was$,$becomes$4c8096daf77b174aa44a9d8c7168c929ebea9432878c964ceba9236376257e2e$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '12f912b7baaaf3e1f4c3d25fdc12556edb9d7010abfbb14942d41dbdd0d4c29e',
         'a39811fecf49f15270e43fe5c35801b7dc37fb1f5c953e53d4d70c048d51895b',
         jsonb_build_array(
          jsonb_build_array($was$b9a51c436f53938d514ed60e7fd7b361a15e01c09f09bc34b56ac272ff471a91$was$,$becomes$4c8096daf77b174aa44a9d8c7168c929ebea9432878c964ceba9236376257e2e$becomes$))),
        ('_authority_crud_storage_v3()',
         'b9a51c436f53938d514ed60e7fd7b361a15e01c09f09bc34b56ac272ff471a91',
         '4c8096daf77b174aa44a9d8c7168c929ebea9432878c964ceba9236376257e2e',
         jsonb_build_array(
          jsonb_build_array($was$9133b1e236f2bc6dec058ad147e61f5e09f2065da1182f62da6dea5e3c975a5f$was$,$becomes$c68e2acc274f1f3c5a090f520dd22f4d7d39e472b40e7eb8113f21f1c58a1483$becomes$))),
        ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
         '9133b1e236f2bc6dec058ad147e61f5e09f2065da1182f62da6dea5e3c975a5f',
         'c68e2acc274f1f3c5a090f520dd22f4d7d39e472b40e7eb8113f21f1c58a1483',
         jsonb_build_array(
          jsonb_build_array($was$ PERFORM kaname._authority_resource_registration_store_v2(compiled);
 IF initial_sources IS NOT NULL THEN
  -- Attach each owner proof to this prepared manifest before returning to the invoker.
  -- The public entry keeps the same two counters and exposes no private rows.
  label_proof:=kaname._authority_resource_first_registration_label_hold_v1(source_index,
   initial_sources->'absence',initial_sources->'scopes',initial_sources->'named',
   p_rows-used_rows,p_reads-used_reads);
  used_rows:=used_rows+(label_proof#>>'{named,logical_rows}')::integer+(label_proof#>>'{hold,rows}')::integer;
  used_reads:=used_reads+(label_proof#>>'{named,logical_reads}')::integer+(label_proof#>>'{hold,reads}')::integer;
  IF used_rows IS NULL OR used_rows>p_rows OR used_reads IS NULL OR used_reads>p_reads THEN
   RAISE EXCEPTION 'protected first registration label hold exceeds budget' USING ERRCODE='54000';END IF;
  SELECT * INTO STRICT topology_proof FROM kaname._authority_resource_first_registration_topology_hold_v1(
   initial_sources->'topology',p_rows-used_rows,p_reads-used_reads);
  used_rows:=used_rows+topology_proof.logical_rows;used_reads:=used_reads+topology_proof.logical_reads;
  SELECT * INTO STRICT holder_proof FROM kaname._authority_resource_first_registration_holder_generations_v1(
   initial_sources->'holders',p_rows-used_rows,p_reads-used_reads);
  used_rows:=used_rows+holder_proof.logical_rows;used_reads:=used_reads+holder_proof.logical_reads;
  SELECT * INTO STRICT role_proof FROM kaname._authority_resource_first_registration_role_hold_v1(
   initial_sources->'roles',p_rows-used_rows,p_reads-used_reads);
  used_rows:=used_rows+role_proof.logical_rows;used_reads:=used_reads+role_proof.logical_reads;
  IF used_rows IS NULL OR used_rows>p_rows OR used_reads IS NULL OR used_reads>p_reads THEN
   RAISE EXCEPTION 'protected first registration source holds exceed budget' USING ERRCODE='54000';END IF;
 END IF;
 RETURN QUERY SELECT used_rows,used_reads;$was$,$becomes$ PERFORM kaname._authority_resource_registration_store_v2(compiled);
 RETURN QUERY SELECT used_rows,used_reads;$becomes$),
          jsonb_build_array($was$ IF p_envelope ? 'initial_source_holds' THEN
  initial_sources:=p_envelope->'initial_source_holds';
  IF NOT (p_envelope ? 'initial_issuer_population') OR NOT (certificate ? 'initial_access_labels')
   OR action_value<>1 OR jsonb_typeof(initial_sources) IS DISTINCT FROM 'object'
   OR NOT (initial_sources ?& ARRAY['absence','scopes','named','topology','holders','roles'])
   OR initial_sources-ARRAY['absence','scopes','named','topology','holders','roles']<>'{}'::jsonb THEN
   RAISE EXCEPTION 'protected first registration source inventory differs' USING ERRCODE='42501';END IF;
 END IF;
 sources:=kaname._authority_resource_registration_direct_sources_v2(source_index,certificate);
$was$,$becomes$ sources:=kaname._authority_resource_registration_direct_sources_v2(source_index,certificate);
$becomes$),
          jsonb_build_array($was$ issuer_population jsonb;issuer_receipt jsonb:='{}'::jsonb;issuer_rows integer;
 initial_sources jsonb;label_proof jsonb;topology_proof record;holder_proof record;role_proof record;
$was$,$becomes$ issuer_population jsonb;issuer_receipt jsonb:='{}'::jsonb;issuer_rows integer;
$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration source holds predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration source holds replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration source holds body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration source holds installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration source holds storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd
