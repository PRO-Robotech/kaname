-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The parallel registration migration attached point guards to both native
-- batch tables. Include the exact new callbacks in the closed trigger graph
-- and update every stored dependency fingerprint in the same transaction.

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up

-- +goose StatementBegin
DO $native_batch_registration$
DECLARE
    item record;
    edit jsonb;
    routine regprocedure;
    source text;
    definition text;
    delimiter text;
    updated text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'unexpected native batch registration predecessor closure' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        (0,'_authority_native_delete_batch_graph_v4()',
         '7b70a67aa67a72d2bf2a1136bf0477cda6239ef79b6ace61e4b2e6d8f3f841e6',
         '7b734f886c2532f91cdf8b971fa0f89b8399582037c363f9cc0e4a27e225c12a',
         jsonb_build_array(
          jsonb_build_array($fragment$ IF EXISTS(SELECT 1 FROM (VALUES
$fragment$, $fragment$ -- Verify the point callback and the helpers it calls for these two tables.
 IF EXISTS(SELECT 1 FROM (VALUES
  ('_authority_parallel_registration_point_guard_v1()','9437aa4e6015039514f95fa4e0548594a12145b42614b67d53e99c2c2c9422f7','trigger',true,false,'v','plpgsql'),
  ('_authority_parallel_registration_points_v1(text,jsonb)','f6a3291fe7ada29e368b69746bf055c34f816bdb8619508ba455e79122d59c84','text[]',false,false,'s','plpgsql'),
  ('_authority_parallel_registration_fact_coordinate_v1(text,boolean)','41e8c5388f5351873c385bcf446f64a91c7c25bbe3ed5c897a0968a7abe9a8ac','text',false,true,'i','sql'),
  ('_authority_parallel_registration_coordinate_v1(text,text)','1b14a2bf3a559ae3b830aec28dbd1098c94c21ccf2fc73a31cd6775f6be4513d','text',false,true,'i','sql')
 ) e(signature,digest,result_type,definer,strict,volatility,language)
 LEFT JOIN pg_catalog.pg_proc p ON p.oid=to_regprocedure('kaname.'||e.signature)
 LEFT JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 WHERE (p.proowner=current_user::regrole AND p.prokind='f' AND p.prorettype=e.result_type::regtype AND NOT p.proretset
  AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosecdef=e.definer AND p.proisstrict=e.strict
  AND NOT p.proleakproof AND p.proparallel='u' AND p.provolatile::text=e.volatility AND l.lanname=e.language
  AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
  AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest) IS NOT TRUE
  OR EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            WHERE a.grantee<>p.proowner)) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM (VALUES
$fragment$),
          jsonb_build_array($fragment$  ('fga_outbox','relation_fact_zz_native_batch','_authority_native_delete_batch_end_v4()',4,NULL,'journal_rows'),
$fragment$, $fragment$  ('fga_outbox','relation_fact_zz_native_batch','_authority_native_delete_batch_end_v4()',4,NULL,'journal_rows'),
  ('fga_outbox','zzz_parallel_registration_point','_authority_parallel_registration_point_guard_v1()',31,NULL,NULL),
  ('fga_outbox','zzz_parallel_registration_truncate','_authority_parallel_registration_point_guard_v1()',34,NULL,NULL),
$fragment$),
          jsonb_build_array($fragment$  ('relation_fact','policy_epoch_truncate','authority_policy_changed()',32,NULL,NULL)$fragment$, $fragment$  ('relation_fact','policy_epoch_truncate','authority_policy_changed()',32,NULL,NULL),
  ('relation_fact','zzz_parallel_registration_point','_authority_parallel_registration_point_guard_v1()',31,NULL,NULL),
  ('relation_fact','zzz_parallel_registration_truncate','_authority_parallel_registration_point_guard_v1()',34,NULL,NULL)$fragment$)
         )),
        (1,'_authority_crud_storage_v3()',
         '003969b4fec2ff133c0f3dac0b6b1a23ecfc5a7b41fca5d397d20c0550f059ae',
         'b0fcad804388a3907010a9489279e66196b821f459acaf91eb1cbae39f2b7217',
         $edits$[["7b70a67aa67a72d2bf2a1136bf0477cda6239ef79b6ace61e4b2e6d8f3f841e6","7b734f886c2532f91cdf8b971fa0f89b8399582037c363f9cc0e4a27e225c12a"]]$edits$::jsonb),
        (2,'_authority_full_contract_storage_v3()',
         'aa51f2e22d24d31205785d97c55f4331ea9fc1cbf27a5044c61a685a5cfa18fd',
         'd934137c5f2f0564ea49ac6675f03f836a37d5b91ed43ffd1b9713c863591b18',
         $edits$[["003969b4fec2ff133c0f3dac0b6b1a23ecfc5a7b41fca5d397d20c0550f059ae","b0fcad804388a3907010a9489279e66196b821f459acaf91eb1cbae39f2b7217"]]$edits$::jsonb),
        (3,'_authority_metadata_user_exports_v1(oid,boolean)',
         '046a7f2262caec59387adba7264f19773ef5aa4bfc6645b9f7c517ea258349bd',
         'c68fdf34206ccdcc2875d159264459bcb9871ea11efd1ff65e03b5bdfb8a787b',
         $edits$[["aa51f2e22d24d31205785d97c55f4331ea9fc1cbf27a5044c61a685a5cfa18fd","d934137c5f2f0564ea49ac6675f03f836a37d5b91ed43ffd1b9713c863591b18"]]$edits$::jsonb),
        (4,'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'ecfb0f361c29e046b6dc0472874656af78921fc126bfb6f1c809d92389a4b3d8',
         'dddbb3462043fe00c4ad222bc41bb0cbe62ab7a707be9acd1674dadd6647dce1',
         $edits$[["046a7f2262caec59387adba7264f19773ef5aa4bfc6645b9f7c517ea258349bd","c68fdf34206ccdcc2875d159264459bcb9871ea11efd1ff65e03b5bdfb8a787b"]]$edits$::jsonb),
        (5,'authority_metadata_service_account_access_label_ready_v1()',
         'b15931edb584247417136cd88bb2909784b723714edeff653a1f1297f37a3c01',
         'f8b9d2e5385333b3b51f2c5c2858273f2e4abef47473de7108d715265691f0e6',
         $edits$[["003969b4fec2ff133c0f3dac0b6b1a23ecfc5a7b41fca5d397d20c0550f059ae","b0fcad804388a3907010a9489279e66196b821f459acaf91eb1cbae39f2b7217"],["aa51f2e22d24d31205785d97c55f4331ea9fc1cbf27a5044c61a685a5cfa18fd","d934137c5f2f0564ea49ac6675f03f836a37d5b91ed43ffd1b9713c863591b18"]]$edits$::jsonb)
    ) AS changes(ordinal,signature,previous_digest,next_digest,edits) ORDER BY ordinal
    LOOP
        routine:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT source,definition
        FROM pg_proc p WHERE p.oid=routine AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM item.previous_digest THEN
            RAISE EXCEPTION 'native batch registration dependency changed: %',routine USING ERRCODE='55000';
        END IF;
        updated:=source;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF strpos(updated,edit->>0)=0 THEN
                RAISE EXCEPTION 'native batch registration edit missing: %',routine USING ERRCODE='55000';
            END IF;
            updated:=replace(updated,edit->>0,edit->>1);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,source)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||source||delimiter)=0
           OR encode(sha256(convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM item.next_digest THEN
            RAISE EXCEPTION 'native batch registration replacement changed: %',routine USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||source||delimiter,quote_literal(updated));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'native batch registration closure incomplete' USING ERRCODE='55000';
    END IF;
END;
$native_batch_registration$;
-- +goose StatementEnd

-- +goose Down

-- +goose StatementBegin
DO $native_batch_registration$
DECLARE
    item record;
    edit jsonb;
    routine regprocedure;
    source text;
    definition text;
    delimiter text;
    updated text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'unexpected native batch registration predecessor closure' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        (0,'_authority_native_delete_batch_graph_v4()',
         '7b734f886c2532f91cdf8b971fa0f89b8399582037c363f9cc0e4a27e225c12a',
         '7b70a67aa67a72d2bf2a1136bf0477cda6239ef79b6ace61e4b2e6d8f3f841e6',
         jsonb_build_array(
          jsonb_build_array($fragment$  ('relation_fact','policy_epoch_truncate','authority_policy_changed()',32,NULL,NULL),
  ('relation_fact','zzz_parallel_registration_point','_authority_parallel_registration_point_guard_v1()',31,NULL,NULL),
  ('relation_fact','zzz_parallel_registration_truncate','_authority_parallel_registration_point_guard_v1()',34,NULL,NULL)$fragment$, $fragment$  ('relation_fact','policy_epoch_truncate','authority_policy_changed()',32,NULL,NULL)$fragment$),
          jsonb_build_array($fragment$  ('fga_outbox','relation_fact_zz_native_batch','_authority_native_delete_batch_end_v4()',4,NULL,'journal_rows'),
  ('fga_outbox','zzz_parallel_registration_point','_authority_parallel_registration_point_guard_v1()',31,NULL,NULL),
  ('fga_outbox','zzz_parallel_registration_truncate','_authority_parallel_registration_point_guard_v1()',34,NULL,NULL),
$fragment$, $fragment$  ('fga_outbox','relation_fact_zz_native_batch','_authority_native_delete_batch_end_v4()',4,NULL,'journal_rows'),
$fragment$),
          jsonb_build_array($fragment$ -- Verify the point callback and the helpers it calls for these two tables.
 IF EXISTS(SELECT 1 FROM (VALUES
  ('_authority_parallel_registration_point_guard_v1()','9437aa4e6015039514f95fa4e0548594a12145b42614b67d53e99c2c2c9422f7','trigger',true,false,'v','plpgsql'),
  ('_authority_parallel_registration_points_v1(text,jsonb)','f6a3291fe7ada29e368b69746bf055c34f816bdb8619508ba455e79122d59c84','text[]',false,false,'s','plpgsql'),
  ('_authority_parallel_registration_fact_coordinate_v1(text,boolean)','41e8c5388f5351873c385bcf446f64a91c7c25bbe3ed5c897a0968a7abe9a8ac','text',false,true,'i','sql'),
  ('_authority_parallel_registration_coordinate_v1(text,text)','1b14a2bf3a559ae3b830aec28dbd1098c94c21ccf2fc73a31cd6775f6be4513d','text',false,true,'i','sql')
 ) e(signature,digest,result_type,definer,strict,volatility,language)
 LEFT JOIN pg_catalog.pg_proc p ON p.oid=to_regprocedure('kaname.'||e.signature)
 LEFT JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 WHERE (p.proowner=current_user::regrole AND p.prokind='f' AND p.prorettype=e.result_type::regtype AND NOT p.proretset
  AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosecdef=e.definer AND p.proisstrict=e.strict
  AND NOT p.proleakproof AND p.proparallel='u' AND p.provolatile::text=e.volatility AND l.lanname=e.language
  AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
  AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest) IS NOT TRUE
  OR EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            WHERE a.grantee<>p.proowner)) THEN RETURN false;END IF;
 IF EXISTS(SELECT 1 FROM (VALUES
$fragment$, $fragment$ IF EXISTS(SELECT 1 FROM (VALUES
$fragment$)
         )),
        (1,'_authority_crud_storage_v3()',
         'b0fcad804388a3907010a9489279e66196b821f459acaf91eb1cbae39f2b7217',
         '003969b4fec2ff133c0f3dac0b6b1a23ecfc5a7b41fca5d397d20c0550f059ae',
         $edits$[["7b734f886c2532f91cdf8b971fa0f89b8399582037c363f9cc0e4a27e225c12a","7b70a67aa67a72d2bf2a1136bf0477cda6239ef79b6ace61e4b2e6d8f3f841e6"]]$edits$::jsonb),
        (2,'_authority_full_contract_storage_v3()',
         'd934137c5f2f0564ea49ac6675f03f836a37d5b91ed43ffd1b9713c863591b18',
         'aa51f2e22d24d31205785d97c55f4331ea9fc1cbf27a5044c61a685a5cfa18fd',
         $edits$[["b0fcad804388a3907010a9489279e66196b821f459acaf91eb1cbae39f2b7217","003969b4fec2ff133c0f3dac0b6b1a23ecfc5a7b41fca5d397d20c0550f059ae"]]$edits$::jsonb),
        (3,'_authority_metadata_user_exports_v1(oid,boolean)',
         'c68fdf34206ccdcc2875d159264459bcb9871ea11efd1ff65e03b5bdfb8a787b',
         '046a7f2262caec59387adba7264f19773ef5aa4bfc6645b9f7c517ea258349bd',
         $edits$[["d934137c5f2f0564ea49ac6675f03f836a37d5b91ed43ffd1b9713c863591b18","aa51f2e22d24d31205785d97c55f4331ea9fc1cbf27a5044c61a685a5cfa18fd"]]$edits$::jsonb),
        (4,'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'dddbb3462043fe00c4ad222bc41bb0cbe62ab7a707be9acd1674dadd6647dce1',
         'ecfb0f361c29e046b6dc0472874656af78921fc126bfb6f1c809d92389a4b3d8',
         $edits$[["c68fdf34206ccdcc2875d159264459bcb9871ea11efd1ff65e03b5bdfb8a787b","046a7f2262caec59387adba7264f19773ef5aa4bfc6645b9f7c517ea258349bd"]]$edits$::jsonb),
        (5,'authority_metadata_service_account_access_label_ready_v1()',
         'f8b9d2e5385333b3b51f2c5c2858273f2e4abef47473de7108d715265691f0e6',
         'b15931edb584247417136cd88bb2909784b723714edeff653a1f1297f37a3c01',
         $edits$[["d934137c5f2f0564ea49ac6675f03f836a37d5b91ed43ffd1b9713c863591b18","aa51f2e22d24d31205785d97c55f4331ea9fc1cbf27a5044c61a685a5cfa18fd"],["b0fcad804388a3907010a9489279e66196b821f459acaf91eb1cbae39f2b7217","003969b4fec2ff133c0f3dac0b6b1a23ecfc5a7b41fca5d397d20c0550f059ae"]]$edits$::jsonb)
    ) AS changes(ordinal,signature,previous_digest,next_digest,edits) ORDER BY ordinal
    LOOP
        routine:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT source,definition
        FROM pg_proc p WHERE p.oid=routine AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM item.previous_digest THEN
            RAISE EXCEPTION 'native batch registration dependency changed: %',routine USING ERRCODE='55000';
        END IF;
        updated:=source;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF strpos(updated,edit->>0)=0 THEN
                RAISE EXCEPTION 'native batch registration edit missing: %',routine USING ERRCODE='55000';
            END IF;
            updated:=replace(updated,edit->>0,edit->>1);
        END LOOP;
        delimiter:=substring(left(definition,strpos(definition,source)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||source||delimiter)=0
           OR encode(sha256(convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM item.next_digest THEN
            RAISE EXCEPTION 'native batch registration replacement changed: %',routine USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||source||delimiter,quote_literal(updated));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname._authority_native_delete_batch_graph_v4() IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'native batch registration closure incomplete' USING ERRCODE='55000';
    END IF;
END;
$native_batch_registration$;
-- +goose StatementEnd
