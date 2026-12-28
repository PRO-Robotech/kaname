-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- Keep the original ABI for in-flight snapshots and adjacent releases.
-- Install a second entry with the same data checks and effects.
DO $program$
DECLARE
    body text;
BEGIN
    SELECT p.prosrc INTO STRICT body FROM pg_proc p
    WHERE p.oid='kaname.authority_binding_stage_apply_rejections_v1(text,integer,integer)'::regprocedure
      AND p.proowner=current_user::regrole AND p.prosecdef
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
    IF encode(sha256(convert_to(body,'UTF8')),'hex')<>'fbfc2e5c56367402db578078977dbbe12de1501ef82cc20583e886f7c2cb87db' THEN
        RAISE EXCEPTION 'expected the original rejection program' USING ERRCODE='55000';
    END IF;
    body:=replace(body,$old$    read_cost constant integer := 8;$old$,$new$    grant_row record;
    inventory record;
    after_write record;
    read_cost constant integer := 16;$new$);
    body:=replace(body,$old$    INSERT INTO kaname.access_binding_target_members AS m$old$,$new$    -- The coordinator holds transaction locks. Neither statement returns
    -- control to the caller. Compare the entire lockset before, between
    -- and after both writes, and remove the private inventory before return.
    IF pg_trigger_depth()<>0 OR to_regclass('pg_temp.kaname_rejection_statement_locks') IS NOT NULL THEN
        RAISE EXCEPTION 'binding rejection requires an isolated owner statement' USING ERRCODE='42501';
    END IF;
    CREATE TEMP TABLE kaname_rejection_statement_locks(
        identity jsonb NOT NULL, issued_at timestamptz NOT NULL,
        compatibility_shared boolean NOT NULL,compatibility_exclusive boolean NOT NULL,population_oid oid,
        population_shared boolean NOT NULL,population_row_exclusive boolean NOT NULL,
        population_extra_shared boolean NOT NULL,population_extra_row_exclusive boolean NOT NULL
    ) ON COMMIT DROP;
    FOR grant_row IN SELECT DISTINCT a.grantee,r.rolname FROM pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) a LEFT JOIN pg_roles r ON r.oid=a.grantee
        WHERE c.oid='pg_temp.kaname_rejection_statement_locks'::regclass AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE pg_temp.kaname_rejection_statement_locks FROM %s CASCADE',
            CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END);
    END LOOP;
    SELECT * INTO STRICT inventory FROM kaname._authority_protocol_snapshot_v3();
    IF inventory.proof IS NULL OR NOT proof @> inventory.proof
       OR kaname.authority_protocol_attestation() IS DISTINCT FROM proof THEN
        RAISE EXCEPTION 'binding rejection admission changed' USING ERRCODE='42501';
    END IF;
    INSERT INTO pg_temp.kaname_rejection_statement_locks VALUES(
        inventory.proof,statement_timestamp(),inventory.compatibility_shared,inventory.compatibility_exclusive,
        inventory.population_oid,inventory.population_shared,inventory.population_row_exclusive,
        inventory.population_extra_shared,inventory.population_extra_row_exclusive);
    INSERT INTO kaname.access_binding_target_members AS m$new$);
    body:=replace(body,$old$    INSERT INTO kaname.audit_outbox$old$,$new$    SELECT * INTO STRICT after_write FROM kaname._authority_protocol_snapshot_v3();
    IF after_write IS DISTINCT FROM inventory OR kaname.authority_protocol_attestation() IS DISTINCT FROM proof THEN
        RAISE EXCEPTION 'binding rejection lock inventory changed' USING ERRCODE='42501';
    END IF;
    INSERT INTO kaname.audit_outbox$new$);
    body:=replace(body,$old$    RETURN QUERY SELECT command_numbers,$old$,$new$    SELECT * INTO STRICT after_write FROM kaname._authority_protocol_snapshot_v3();
    IF after_write IS DISTINCT FROM inventory OR kaname.authority_protocol_attestation() IS DISTINCT FROM proof THEN
        RAISE EXCEPTION 'binding rejection lock inventory changed' USING ERRCODE='42501';
    END IF;
    DROP TABLE pg_temp.kaname_rejection_statement_locks;
    RETURN QUERY SELECT command_numbers,$new$);
    IF encode(sha256(convert_to(body,'UTF8')),'hex')<>'6292972c6221ae18dd274911511b15b7f39f866306dfad662b050b02281b97c5' THEN
        RAISE EXCEPTION 'unexpected rejection program' USING ERRCODE='55000';
    END IF;
    EXECUTE format('CREATE FUNCTION kaname.authority_binding_stage_apply_rejections_v2(
        p_binding text,p_rows integer,p_reads integer)
        RETURNS TABLE(handled integer[],logical_rows integer,logical_reads integer)
        LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L',body);
END;
$program$;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_stage_apply_rejections_v2(text,integer,integer) TO PUBLIC;
-- +goose StatementEnd

-- +goose StatementBegin
-- The snapshot and every verifier that pins it move together. Validate both
-- endpoints and all intermediate definitions, preserving ownership and ACLs.
DO $inventory$
DECLARE
    fn regprocedure;
    row_def record;
    change_pair jsonb;
    original text;
    edited text;
    definition text;
    delimiter text;
    marker constant text:=$marker$ expected_mode:=CASE WHEN proof->>'mode'='global' THEN 'ExclusiveLock' ELSE 'ShareLock' END;$marker$;
    inventory constant text:=$branch$ -- Only triggers of the two set-based owner writes may share a lock
 -- inventory. Every invocation still checks the current proof, protocol,
 -- contract and consumer. The outer call checks locks around each write.
 IF pg_trigger_depth()=1 AND proof->>'mode'='global' AND proof->>'kind'='binding'
    AND proof->>'purpose'='participant' AND proof->>'decision_at' IS NOT NULL
    AND to_regclass('pg_temp.kaname_rejection_statement_locks') IS NOT NULL THEN
  IF NOT EXISTS(SELECT FROM pg_class c
      WHERE c.oid=to_regclass('pg_temp.kaname_rejection_statement_locks')
        AND c.relnamespace=pg_my_temp_schema() AND c.relowner=current_user::regrole
        AND c.relkind='r' AND c.relpersistence='t' AND NOT c.relrowsecurity
        AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
                       WHERE a.grantee<>c.relowner)) THEN
    RAISE EXCEPTION 'untrusted binding rejection lock inventory' USING ERRCODE='42501';
  END IF;
  SELECT l.compatibility_shared,l.compatibility_exclusive,l.population_oid,
         l.population_shared,l.population_row_exclusive,l.population_extra_shared,l.population_extra_row_exclusive
    INTO STRICT compatibility_shared,compatibility_exclusive,population_oid,
         population_shared,population_row_exclusive,population_extra_shared,population_extra_row_exclusive
    FROM ONLY pg_temp.kaname_rejection_statement_locks l
   WHERE l.identity=proof AND l.issued_at=statement_timestamp();
  RETURN NEXT;
  RETURN;
 END IF;
$branch$;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'unexpected authority contract before lock inventory migration' USING ERRCODE='55000';
    END IF;
    FOR row_def IN SELECT * FROM (VALUES
        (0,'kaname._authority_protocol_snapshot_v3()',
         'f994c63975e86be78b2854a4f51aed55e615ad2c380b0f58fc1e0390662fc30a',
         'a1f39c6c400e2ca659d5f49dc6bd329f97d5b51b74be36fe1bd41811af070b49',
         '[]'::jsonb),
        (1,'kaname._authority_crud_storage_v3()',
         'd19f5a7b3d52e5eda93d0caa529c8a4046e5a4cb4c42e78ef5f648d4bc81e5a9',
         '003969b4fec2ff133c0f3dac0b6b1a23ecfc5a7b41fca5d397d20c0550f059ae',
         '[["f994c63975e86be78b2854a4f51aed55e615ad2c380b0f58fc1e0390662fc30a","a1f39c6c400e2ca659d5f49dc6bd329f97d5b51b74be36fe1bd41811af070b49"]]'::jsonb),
        (2,'kaname._authority_full_contract_storage_v3()',
         '456f89c6b09b2d762980f487505c8ecb597cda790393f5d17683df3acb4fd33e',
         'aa51f2e22d24d31205785d97c55f4331ea9fc1cbf27a5044c61a685a5cfa18fd',
         '[["d19f5a7b3d52e5eda93d0caa529c8a4046e5a4cb4c42e78ef5f648d4bc81e5a9","003969b4fec2ff133c0f3dac0b6b1a23ecfc5a7b41fca5d397d20c0550f059ae"]]'::jsonb),
        (3,'kaname._authority_metadata_user_exports_v1(oid,boolean)',
         'a49615cca57f96fc876427d0a67a299508c8688625aa68ef0d8f6adee88acb2c',
         '046a7f2262caec59387adba7264f19773ef5aa4bfc6645b9f7c517ea258349bd',
         '[["456f89c6b09b2d762980f487505c8ecb597cda790393f5d17683df3acb4fd33e","aa51f2e22d24d31205785d97c55f4331ea9fc1cbf27a5044c61a685a5cfa18fd"]]'::jsonb),
        (4,'kaname.authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '32d9d70f4b543648a392d925c5189df6b74bd3bf4b65386a22e40d1eb3cfafe3',
         'ecfb0f361c29e046b6dc0472874656af78921fc126bfb6f1c809d92389a4b3d8',
         '[["a49615cca57f96fc876427d0a67a299508c8688625aa68ef0d8f6adee88acb2c","046a7f2262caec59387adba7264f19773ef5aa4bfc6645b9f7c517ea258349bd"]]'::jsonb),
        (5,'kaname.authority_metadata_service_account_access_label_ready_v1()',
         'a9fc783c6119d82ae5205c98999511b408d2267858142968fbbe63d362f8bb6c',
         'b15931edb584247417136cd88bb2909784b723714edeff653a1f1297f37a3c01',
         '[["d19f5a7b3d52e5eda93d0caa529c8a4046e5a4cb4c42e78ef5f648d4bc81e5a9","003969b4fec2ff133c0f3dac0b6b1a23ecfc5a7b41fca5d397d20c0550f059ae"],["456f89c6b09b2d762980f487505c8ecb597cda790393f5d17683df3acb4fd33e","aa51f2e22d24d31205785d97c55f4331ea9fc1cbf27a5044c61a685a5cfa18fd"]]'::jsonb)
    ) AS actions(ord,signature,prior,result,dependencies) ORDER BY ord
    LOOP
        fn:=to_regprocedure(row_def.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex')<>row_def.prior THEN
            RAISE EXCEPTION 'authority dependency changed: %',fn USING ERRCODE='55000';
        END IF;
        edited:=original;
        IF row_def.ord=0 THEN
            edited:=replace(original,marker,inventory||marker);
        ELSE
            FOR change_pair IN SELECT value FROM jsonb_array_elements(row_def.dependencies) LOOP
                edited:=replace(edited,change_pair->>0,change_pair->>1);
            END LOOP;
        END IF;
        delimiter:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||original||delimiter)=0
           OR encode(sha256(convert_to(edited,'UTF8')),'hex') IS DISTINCT FROM row_def.result THEN
            RAISE EXCEPTION 'unexpected authority dependency: %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||original||delimiter,quote_literal(edited));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'unexpected authority contract after lock inventory migration' USING ERRCODE='55000';
    END IF;
END;
$inventory$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- The snapshot and every verifier that pins it move together. Validate both
-- endpoints and all intermediate definitions, preserving ownership and ACLs.
DO $inventory$
DECLARE
    fn regprocedure;
    row_def record;
    change_pair jsonb;
    original text;
    edited text;
    definition text;
    delimiter text;
    marker constant text:=$marker$ expected_mode:=CASE WHEN proof->>'mode'='global' THEN 'ExclusiveLock' ELSE 'ShareLock' END;$marker$;
    inventory constant text:=$branch$ -- Only triggers of the two set-based owner writes may share a lock
 -- inventory. Every invocation still checks the current proof, protocol,
 -- contract and consumer. The outer call checks locks around each write.
 IF pg_trigger_depth()=1 AND proof->>'mode'='global' AND proof->>'kind'='binding'
    AND proof->>'purpose'='participant' AND proof->>'decision_at' IS NOT NULL
    AND to_regclass('pg_temp.kaname_rejection_statement_locks') IS NOT NULL THEN
  IF NOT EXISTS(SELECT FROM pg_class c
      WHERE c.oid=to_regclass('pg_temp.kaname_rejection_statement_locks')
        AND c.relnamespace=pg_my_temp_schema() AND c.relowner=current_user::regrole
        AND c.relkind='r' AND c.relpersistence='t' AND NOT c.relrowsecurity
        AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
                       WHERE a.grantee<>c.relowner)) THEN
    RAISE EXCEPTION 'untrusted binding rejection lock inventory' USING ERRCODE='42501';
  END IF;
  SELECT l.compatibility_shared,l.compatibility_exclusive,l.population_oid,
         l.population_shared,l.population_row_exclusive,l.population_extra_shared,l.population_extra_row_exclusive
    INTO STRICT compatibility_shared,compatibility_exclusive,population_oid,
         population_shared,population_row_exclusive,population_extra_shared,population_extra_row_exclusive
    FROM ONLY pg_temp.kaname_rejection_statement_locks l
   WHERE l.identity=proof AND l.issued_at=statement_timestamp();
  RETURN NEXT;
  RETURN;
 END IF;
$branch$;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'unexpected authority contract before lock inventory migration' USING ERRCODE='55000';
    END IF;
    FOR row_def IN SELECT * FROM (VALUES
        (0,'kaname._authority_protocol_snapshot_v3()',
         'a1f39c6c400e2ca659d5f49dc6bd329f97d5b51b74be36fe1bd41811af070b49',
         'f994c63975e86be78b2854a4f51aed55e615ad2c380b0f58fc1e0390662fc30a',
         '[]'::jsonb),
        (1,'kaname._authority_crud_storage_v3()',
         '003969b4fec2ff133c0f3dac0b6b1a23ecfc5a7b41fca5d397d20c0550f059ae',
         'd19f5a7b3d52e5eda93d0caa529c8a4046e5a4cb4c42e78ef5f648d4bc81e5a9',
         '[["a1f39c6c400e2ca659d5f49dc6bd329f97d5b51b74be36fe1bd41811af070b49","f994c63975e86be78b2854a4f51aed55e615ad2c380b0f58fc1e0390662fc30a"]]'::jsonb),
        (2,'kaname._authority_full_contract_storage_v3()',
         'aa51f2e22d24d31205785d97c55f4331ea9fc1cbf27a5044c61a685a5cfa18fd',
         '456f89c6b09b2d762980f487505c8ecb597cda790393f5d17683df3acb4fd33e',
         '[["003969b4fec2ff133c0f3dac0b6b1a23ecfc5a7b41fca5d397d20c0550f059ae","d19f5a7b3d52e5eda93d0caa529c8a4046e5a4cb4c42e78ef5f648d4bc81e5a9"]]'::jsonb),
        (3,'kaname._authority_metadata_user_exports_v1(oid,boolean)',
         '046a7f2262caec59387adba7264f19773ef5aa4bfc6645b9f7c517ea258349bd',
         'a49615cca57f96fc876427d0a67a299508c8688625aa68ef0d8f6adee88acb2c',
         '[["aa51f2e22d24d31205785d97c55f4331ea9fc1cbf27a5044c61a685a5cfa18fd","456f89c6b09b2d762980f487505c8ecb597cda790393f5d17683df3acb4fd33e"]]'::jsonb),
        (4,'kaname.authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'ecfb0f361c29e046b6dc0472874656af78921fc126bfb6f1c809d92389a4b3d8',
         '32d9d70f4b543648a392d925c5189df6b74bd3bf4b65386a22e40d1eb3cfafe3',
         '[["046a7f2262caec59387adba7264f19773ef5aa4bfc6645b9f7c517ea258349bd","a49615cca57f96fc876427d0a67a299508c8688625aa68ef0d8f6adee88acb2c"]]'::jsonb),
        (5,'kaname.authority_metadata_service_account_access_label_ready_v1()',
         'b15931edb584247417136cd88bb2909784b723714edeff653a1f1297f37a3c01',
         'a9fc783c6119d82ae5205c98999511b408d2267858142968fbbe63d362f8bb6c',
         '[["003969b4fec2ff133c0f3dac0b6b1a23ecfc5a7b41fca5d397d20c0550f059ae","d19f5a7b3d52e5eda93d0caa529c8a4046e5a4cb4c42e78ef5f648d4bc81e5a9"],["aa51f2e22d24d31205785d97c55f4331ea9fc1cbf27a5044c61a685a5cfa18fd","456f89c6b09b2d762980f487505c8ecb597cda790393f5d17683df3acb4fd33e"]]'::jsonb)
    ) AS actions(ord,signature,prior,result,dependencies) ORDER BY ord
    LOOP
        fn:=to_regprocedure(row_def.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex')<>row_def.prior THEN
            RAISE EXCEPTION 'authority dependency changed: %',fn USING ERRCODE='55000';
        END IF;
        edited:=original;
        IF row_def.ord=0 THEN
            edited:=replace(original,inventory||marker,marker);
        ELSE
            FOR change_pair IN SELECT value FROM jsonb_array_elements(row_def.dependencies) LOOP
                edited:=replace(edited,change_pair->>0,change_pair->>1);
            END LOOP;
        END IF;
        delimiter:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF delimiter IS NULL OR strpos(definition,delimiter||original||delimiter)=0
           OR encode(sha256(convert_to(edited,'UTF8')),'hex') IS DISTINCT FROM row_def.result THEN
            RAISE EXCEPTION 'unexpected authority dependency: %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,delimiter||original||delimiter,quote_literal(edited));
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'unexpected authority contract after lock inventory migration' USING ERRCODE='55000';
    END IF;
END;
$inventory$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_binding_stage_apply_rejections_v2(text,integer,integer);
