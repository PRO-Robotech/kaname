-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-binding-account-certificate.md
-- Only certificate preparation changes. Keep point reads, budgets, the full
-- verified source index for projections and every coordinate proof. A live
-- account root in the checked census with its one observed account row
-- necessarily exercises special membership validation. Share that catalog
-- validation and the full-index size check just as project and cluster do.
-- Other account captures retain the old lazy checks, including retired roles,
-- absent roots and empty coordinate sets. No cross-snapshot cache is involved.

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $account_certificate$
DECLARE
    before_hash constant text[]:=ARRAY[
        'd2fc9a65325a3c540c83333dafd9065120d668cf10b908b2e8e68f718437c2ee',
        '32a7e27df24bbe9660b4951c6caab7b46bb22ce1517ca8b4174a73a3a6bdb6f8',
        '8906313f49b66750a797df74f08676f2b0c3307f8494902182f508300f055c7f',
        '2b94e1b2c9d42e089c9106c867ff89d7e4d57268b604940856c99d912f2320f4',
        '47f5860eaac817fdae9cde190c33f680d4239ac170109957833b5dac67d2e96a',
        'bd9492ca918e9e00bf79ef8576150ee96776b0c0b42740e6297d77f79d68e78f'];
    after_hash constant text[]:=ARRAY[
        '7979b44c22e4afcafa81cf1e54c3c9a743259585212cb41f817c2e7ee8ab7907',
        '8a61ce8b075171071c8774b4b159330e003c2056880d049492aa4456daa5c408',
        '43452bca65d884dcc05995e6c2b2769993b71a90e94df52e442652ba3834d770',
        'ab57966338954ec88192cd3b0944768a922d82184e90e54b682e1533492b9871',
        '977f1ebf892c4d79e450a1f8fdd52b792e17c1589cc6d84c96d1ea6f66346d0b',
        '71dabc959e6248712f0b11427555df024fa52c2b1c4b40db5a8cff42128938bb'];
    original constant text:=$original$ certificate_index:=source_index;
 IF batch_inventory THEN$original$;
    optimized constant text:=$optimized$ certificate_index:=source_index;
 IF batch_inventory OR (
     narrow AND role_capture->'states'->0->2->>'live'='true'
     AND supplied ? jsonb_build_array('iam.account',binding->>'resource_id')::text
     AND jsonb_array_length(source_index->(jsonb_build_array(30,'iam.account',binding->>'resource_id','')::text)->'states')=1
 ) THEN$optimized$;
    item record;
    fn regprocedure;
    source text;
    definition text;
    replacement text;
    delimiter text;
    dependency integer;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding account certificate predecessor changed' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        (1,'authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)',true,'v',ARRAY[]::integer[]),
        (2,'_authority_crud_storage_v3()',true,'s',ARRAY[1]),
        (3,'_authority_full_contract_storage_v3()',true,'s',ARRAY[2]),
        (4,'authority_metadata_service_account_access_label_ready_v1()',true,'s',ARRAY[2,3]),
        (5,'_authority_metadata_user_exports_v1(oid,boolean)',false,'s',ARRAY[3]),
        (6,'authority_metadata_user_install_v1(regrole,regrole,boolean)',false,'v',ARRAY[5])
    ) AS changes(position,signature,definer,volatility,dependencies) ORDER BY position LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO source,definition FROM pg_proc p
        WHERE p.oid=fn AND p.proowner=current_user::regrole AND p.prokind='f'
          AND p.proparallel='u' AND NOT (p.proleakproof OR p.proisstrict)
          AND p.prosecdef=item.definer AND p.provolatile::text=item.volatility
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
        IF encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM before_hash[item.position] THEN
            RAISE EXCEPTION 'binding account certificate dependency changed: %',item.signature USING ERRCODE='55000';
        END IF;
        replacement:=source;
        IF item.position=1 THEN
            replacement:=replace(replacement,original,optimized);
        END IF;
        FOREACH dependency IN ARRAY item.dependencies LOOP
            replacement:=replace(replacement,before_hash[dependency],after_hash[dependency]);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,source)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||source||delimiter)=0
           OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM after_hash[item.position] THEN
            RAISE EXCEPTION 'binding account certificate replacement changed: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||source||delimiter,quote_literal(replacement));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding account certificate dependency graph incomplete' USING ERRCODE='55000';
    END IF;
END;
$account_certificate$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $account_certificate$
DECLARE
    before_hash constant text[]:=ARRAY[
        '7979b44c22e4afcafa81cf1e54c3c9a743259585212cb41f817c2e7ee8ab7907',
        '8a61ce8b075171071c8774b4b159330e003c2056880d049492aa4456daa5c408',
        '43452bca65d884dcc05995e6c2b2769993b71a90e94df52e442652ba3834d770',
        'ab57966338954ec88192cd3b0944768a922d82184e90e54b682e1533492b9871',
        '977f1ebf892c4d79e450a1f8fdd52b792e17c1589cc6d84c96d1ea6f66346d0b',
        '71dabc959e6248712f0b11427555df024fa52c2b1c4b40db5a8cff42128938bb'];
    after_hash constant text[]:=ARRAY[
        'd2fc9a65325a3c540c83333dafd9065120d668cf10b908b2e8e68f718437c2ee',
        '32a7e27df24bbe9660b4951c6caab7b46bb22ce1517ca8b4174a73a3a6bdb6f8',
        '8906313f49b66750a797df74f08676f2b0c3307f8494902182f508300f055c7f',
        '2b94e1b2c9d42e089c9106c867ff89d7e4d57268b604940856c99d912f2320f4',
        '47f5860eaac817fdae9cde190c33f680d4239ac170109957833b5dac67d2e96a',
        'bd9492ca918e9e00bf79ef8576150ee96776b0c0b42740e6297d77f79d68e78f'];
    original constant text:=$original$ certificate_index:=source_index;
 IF batch_inventory THEN$original$;
    optimized constant text:=$optimized$ certificate_index:=source_index;
 IF batch_inventory OR (
     narrow AND role_capture->'states'->0->2->>'live'='true'
     AND supplied ? jsonb_build_array('iam.account',binding->>'resource_id')::text
     AND jsonb_array_length(source_index->(jsonb_build_array(30,'iam.account',binding->>'resource_id','')::text)->'states')=1
 ) THEN$optimized$;
    item record;
    fn regprocedure;
    source text;
    definition text;
    replacement text;
    delimiter text;
    dependency integer;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding account certificate predecessor changed' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        (1,'authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)',true,'v',ARRAY[]::integer[]),
        (2,'_authority_crud_storage_v3()',true,'s',ARRAY[1]),
        (3,'_authority_full_contract_storage_v3()',true,'s',ARRAY[2]),
        (4,'authority_metadata_service_account_access_label_ready_v1()',true,'s',ARRAY[2,3]),
        (5,'_authority_metadata_user_exports_v1(oid,boolean)',false,'s',ARRAY[3]),
        (6,'authority_metadata_user_install_v1(regrole,regrole,boolean)',false,'v',ARRAY[5])
    ) AS changes(position,signature,definer,volatility,dependencies) ORDER BY position LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO source,definition FROM pg_proc p
        WHERE p.oid=fn AND p.proowner=current_user::regrole AND p.prokind='f'
          AND p.proparallel='u' AND NOT (p.proleakproof OR p.proisstrict)
          AND p.prosecdef=item.definer AND p.provolatile::text=item.volatility
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
        IF encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM before_hash[item.position] THEN
            RAISE EXCEPTION 'binding account certificate dependency changed: %',item.signature USING ERRCODE='55000';
        END IF;
        replacement:=source;
        IF item.position=1 THEN
            replacement:=replace(replacement,optimized,original);
        END IF;
        FOREACH dependency IN ARRAY item.dependencies LOOP
            replacement:=replace(replacement,before_hash[dependency],after_hash[dependency]);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,source)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||source||delimiter)=0
           OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM after_hash[item.position] THEN
            RAISE EXCEPTION 'binding account certificate replacement changed: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||source||delimiter,quote_literal(replacement));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding account certificate dependency graph incomplete' USING ERRCODE='55000';
    END IF;
END;
$account_certificate$;
-- +goose StatementEnd
