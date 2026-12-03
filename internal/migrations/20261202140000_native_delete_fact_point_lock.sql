-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Preserves the expiry contract in docs/engineering/acceptance/grant-authority-matches-the-whole-effect.md (§8.3).
-- Use one btree point over the full relation_fact primary key in the native
-- DELETE fold. The exact tuple columns are non-null, and the same lower and
-- upper bounds describe one possible key. ORDER BY and LIMIT allow the
-- planner to stop at that key even with stale distribution statistics.
-- The invoker still takes each FOR UPDATE in the original journal order.
-- The holder reads run in their original fresh statements after the lock.
-- Apply only the known function definitions and renew their exact pins under
-- the authority drain in the same Goose transaction.

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $native_delete_fact_point_lock$
DECLARE
    migrating_up constant boolean := true;
    patch record;
    pair jsonb;
    fn regprocedure;
    original text;
    replacement text;
    definition text;
    delimiter text;
    body_literal text;
    previous_fragment text;
    next_fragment text;
    expected_sha text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'native delete point lock predecessor closure differs' USING ERRCODE='55000';
    END IF;

    FOR patch IN SELECT * FROM (VALUES
        (1, 'relation_fact_from_journal()',
         '604d827358eab2f756c0c53d9a65cfbaf31b3f5d19ff8adc6e3dab944e8fa70a',
         '9d2507fc09f5c826b56bc9a1cc4f653f0c48a98a2b8a03ae3f5ce142ebec73bd',
         jsonb_build_array(
            jsonb_build_array($before$   SELECT to_jsonb(f) INTO fact_value FROM kaname.relation_fact f
    WHERE object_type=v_type AND object_id=v_id AND relation='editor' AND subject=v_user FOR UPDATE;$before$, $after$   -- One subject can own many facts. Use the complete key for the point lock.
   SELECT to_jsonb(f) INTO fact_value FROM kaname.relation_fact f
    WHERE (f.object_type,f.object_id,f.relation,f.subject)>=(v_type,v_id,'editor',v_user)
      AND (f.object_type,f.object_id,f.relation,f.subject)<=(v_type,v_id,'editor',v_user)
    ORDER BY f.object_type,f.object_id,f.relation,f.subject
    LIMIT 1 FOR UPDATE;$after$))),
        (2, '_authority_crud_storage_v3()',
         '40291765a887b1a59c0f15ee1a6ede6c1af6695b9942c64eed7770eb8abaa25d',
         'cbfe8075453088bfdea948a10fb7e7d92c35a9b15a2426fb2c6710f4b025798a',
         jsonb_build_array(
            jsonb_build_array($before$604d827358eab2f756c0c53d9a65cfbaf31b3f5d19ff8adc6e3dab944e8fa70a$before$, $after$9d2507fc09f5c826b56bc9a1cc4f653f0c48a98a2b8a03ae3f5ce142ebec73bd$after$))),
        (3, '_authority_full_contract_storage_v3()',
         '20d4f55e47bd3a22a46ede709de03dfd321020403e12528a0e2274341ccc4df5',
         '2c346abb0ddc974e252dbac37b696f27475da7d9d439981f90fb184c09c47257',
         jsonb_build_array(
            jsonb_build_array($before$40291765a887b1a59c0f15ee1a6ede6c1af6695b9942c64eed7770eb8abaa25d$before$, $after$cbfe8075453088bfdea948a10fb7e7d92c35a9b15a2426fb2c6710f4b025798a$after$))),
        (4, 'authority_metadata_service_account_access_label_ready_v1()',
         '30376187882aea9750a069ba75ab46faa6e8610ae002f3e1a50ad5151c21b0a3',
         '7578e0d22e199ac13513221ea41f4b57a76cfb131dd3748007469686f57b6468',
         jsonb_build_array(
            jsonb_build_array($before$40291765a887b1a59c0f15ee1a6ede6c1af6695b9942c64eed7770eb8abaa25d$before$, $after$cbfe8075453088bfdea948a10fb7e7d92c35a9b15a2426fb2c6710f4b025798a$after$),
            jsonb_build_array($before$20d4f55e47bd3a22a46ede709de03dfd321020403e12528a0e2274341ccc4df5$before$, $after$2c346abb0ddc974e252dbac37b696f27475da7d9d439981f90fb184c09c47257$after$))),
        (5, '_authority_metadata_user_exports_v1(oid,boolean)',
         '81d48cff30ff4843f6865d12bf9335794b7d75fa3357328245aec803f5751baa',
         'b1f2b5b2f2a2915ebe3c1e30544d5ca6151f26d336bf6ff23c7fe5ccc40a2a0d',
         jsonb_build_array(
            jsonb_build_array($before$20d4f55e47bd3a22a46ede709de03dfd321020403e12528a0e2274341ccc4df5$before$, $after$2c346abb0ddc974e252dbac37b696f27475da7d9d439981f90fb184c09c47257$after$))),
        (6, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '8a0e4e691063501602a69338a7081777ab551cbd1155e1eefc5a5a89223ea017',
         '71605dc97b426f23b5c57ac521bf2bf3e8729d8636edfd2efc22e0a479b8c83c',
         jsonb_build_array(
            jsonb_build_array($before$81d48cff30ff4843f6865d12bf9335794b7d75fa3357328245aec803f5751baa$before$, $after$b1f2b5b2f2a2915ebe3c1e30544d5ca6151f26d336bf6ff23c7fe5ccc40a2a0d$after$)))
    ) AS changes(step, signature, before_sha, after_sha, replacements) ORDER BY step
    LOOP
        fn := ('kaname.' || patch.signature)::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        expected_sha := CASE WHEN migrating_up THEN patch.before_sha ELSE patch.after_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex')
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'native delete point lock predecessor differs: %', patch.signature USING ERRCODE='55000';
        END IF;

        expected_sha := CASE WHEN migrating_up THEN patch.after_sha ELSE patch.before_sha END;
        replacement := original;
        FOR pair IN SELECT value FROM pg_catalog.jsonb_array_elements(patch.replacements)
        LOOP
            previous_fragment := CASE WHEN migrating_up THEN pair->>0 ELSE pair->>1 END;
            next_fragment := CASE WHEN migrating_up THEN pair->>1 ELSE pair->>0 END;
            IF pg_catalog.length(replacement)-pg_catalog.length(pg_catalog.replace(replacement,previous_fragment,''))
                <> pg_catalog.length(previous_fragment) THEN
                RAISE EXCEPTION 'native delete point lock replacement location differs: %', patch.signature USING ERRCODE='55000';
            END IF;
            replacement := pg_catalog.replace(replacement,previous_fragment,next_fragment);
        END LOOP;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(replacement,'UTF8')),'hex')
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'native delete point lock replacement differs: %', patch.signature USING ERRCODE='55000';
        END IF;
        delimiter := substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        body_literal := delimiter||original||delimiter;
        IF delimiter IS NULL OR pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,body_literal,''))
            <> pg_catalog.length(body_literal) THEN
            RAISE EXCEPTION 'native delete point lock function delimiter differs: %', patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition,body_literal,pg_catalog.quote_literal(replacement));
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole)
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'native delete point lock installed body differs: %', patch.signature USING ERRCODE='55000';
        END IF;
    END LOOP;

    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'native delete point lock replacement closure differs' USING ERRCODE='55000';
    END IF;
END;
$native_delete_fact_point_lock$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $native_delete_fact_point_lock$
DECLARE
    migrating_up constant boolean := false;
    patch record;
    pair jsonb;
    fn regprocedure;
    original text;
    replacement text;
    definition text;
    delimiter text;
    body_literal text;
    previous_fragment text;
    next_fragment text;
    expected_sha text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'native delete point lock predecessor closure differs' USING ERRCODE='55000';
    END IF;

    FOR patch IN SELECT * FROM (VALUES
        (1, 'relation_fact_from_journal()',
         '604d827358eab2f756c0c53d9a65cfbaf31b3f5d19ff8adc6e3dab944e8fa70a',
         '9d2507fc09f5c826b56bc9a1cc4f653f0c48a98a2b8a03ae3f5ce142ebec73bd',
         jsonb_build_array(
            jsonb_build_array($before$   SELECT to_jsonb(f) INTO fact_value FROM kaname.relation_fact f
    WHERE object_type=v_type AND object_id=v_id AND relation='editor' AND subject=v_user FOR UPDATE;$before$, $after$   -- One subject can own many facts. Use the complete key for the point lock.
   SELECT to_jsonb(f) INTO fact_value FROM kaname.relation_fact f
    WHERE (f.object_type,f.object_id,f.relation,f.subject)>=(v_type,v_id,'editor',v_user)
      AND (f.object_type,f.object_id,f.relation,f.subject)<=(v_type,v_id,'editor',v_user)
    ORDER BY f.object_type,f.object_id,f.relation,f.subject
    LIMIT 1 FOR UPDATE;$after$))),
        (2, '_authority_crud_storage_v3()',
         '40291765a887b1a59c0f15ee1a6ede6c1af6695b9942c64eed7770eb8abaa25d',
         'cbfe8075453088bfdea948a10fb7e7d92c35a9b15a2426fb2c6710f4b025798a',
         jsonb_build_array(
            jsonb_build_array($before$604d827358eab2f756c0c53d9a65cfbaf31b3f5d19ff8adc6e3dab944e8fa70a$before$, $after$9d2507fc09f5c826b56bc9a1cc4f653f0c48a98a2b8a03ae3f5ce142ebec73bd$after$))),
        (3, '_authority_full_contract_storage_v3()',
         '20d4f55e47bd3a22a46ede709de03dfd321020403e12528a0e2274341ccc4df5',
         '2c346abb0ddc974e252dbac37b696f27475da7d9d439981f90fb184c09c47257',
         jsonb_build_array(
            jsonb_build_array($before$40291765a887b1a59c0f15ee1a6ede6c1af6695b9942c64eed7770eb8abaa25d$before$, $after$cbfe8075453088bfdea948a10fb7e7d92c35a9b15a2426fb2c6710f4b025798a$after$))),
        (4, 'authority_metadata_service_account_access_label_ready_v1()',
         '30376187882aea9750a069ba75ab46faa6e8610ae002f3e1a50ad5151c21b0a3',
         '7578e0d22e199ac13513221ea41f4b57a76cfb131dd3748007469686f57b6468',
         jsonb_build_array(
            jsonb_build_array($before$40291765a887b1a59c0f15ee1a6ede6c1af6695b9942c64eed7770eb8abaa25d$before$, $after$cbfe8075453088bfdea948a10fb7e7d92c35a9b15a2426fb2c6710f4b025798a$after$),
            jsonb_build_array($before$20d4f55e47bd3a22a46ede709de03dfd321020403e12528a0e2274341ccc4df5$before$, $after$2c346abb0ddc974e252dbac37b696f27475da7d9d439981f90fb184c09c47257$after$))),
        (5, '_authority_metadata_user_exports_v1(oid,boolean)',
         '81d48cff30ff4843f6865d12bf9335794b7d75fa3357328245aec803f5751baa',
         'b1f2b5b2f2a2915ebe3c1e30544d5ca6151f26d336bf6ff23c7fe5ccc40a2a0d',
         jsonb_build_array(
            jsonb_build_array($before$20d4f55e47bd3a22a46ede709de03dfd321020403e12528a0e2274341ccc4df5$before$, $after$2c346abb0ddc974e252dbac37b696f27475da7d9d439981f90fb184c09c47257$after$))),
        (6, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '8a0e4e691063501602a69338a7081777ab551cbd1155e1eefc5a5a89223ea017',
         '71605dc97b426f23b5c57ac521bf2bf3e8729d8636edfd2efc22e0a479b8c83c',
         jsonb_build_array(
            jsonb_build_array($before$81d48cff30ff4843f6865d12bf9335794b7d75fa3357328245aec803f5751baa$before$, $after$b1f2b5b2f2a2915ebe3c1e30544d5ca6151f26d336bf6ff23c7fe5ccc40a2a0d$after$)))
    ) AS changes(step, signature, before_sha, after_sha, replacements) ORDER BY step
    LOOP
        fn := ('kaname.' || patch.signature)::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        expected_sha := CASE WHEN migrating_up THEN patch.before_sha ELSE patch.after_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex')
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'native delete point lock predecessor differs: %', patch.signature USING ERRCODE='55000';
        END IF;

        expected_sha := CASE WHEN migrating_up THEN patch.after_sha ELSE patch.before_sha END;
        replacement := original;
        FOR pair IN SELECT value FROM pg_catalog.jsonb_array_elements(patch.replacements)
        LOOP
            previous_fragment := CASE WHEN migrating_up THEN pair->>0 ELSE pair->>1 END;
            next_fragment := CASE WHEN migrating_up THEN pair->>1 ELSE pair->>0 END;
            IF pg_catalog.length(replacement)-pg_catalog.length(pg_catalog.replace(replacement,previous_fragment,''))
                <> pg_catalog.length(previous_fragment) THEN
                RAISE EXCEPTION 'native delete point lock replacement location differs: %', patch.signature USING ERRCODE='55000';
            END IF;
            replacement := pg_catalog.replace(replacement,previous_fragment,next_fragment);
        END LOOP;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(replacement,'UTF8')),'hex')
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'native delete point lock replacement differs: %', patch.signature USING ERRCODE='55000';
        END IF;
        delimiter := substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        body_literal := delimiter||original||delimiter;
        IF delimiter IS NULL OR pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,body_literal,''))
            <> pg_catalog.length(body_literal) THEN
            RAISE EXCEPTION 'native delete point lock function delimiter differs: %', patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition,body_literal,pg_catalog.quote_literal(replacement));
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole)
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'native delete point lock installed body differs: %', patch.signature USING ERRCODE='55000';
        END IF;
    END LOOP;

    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'native delete point lock replacement closure differs' USING ERRCODE='55000';
    END IF;
END;
$native_delete_fact_point_lock$;
-- +goose StatementEnd
