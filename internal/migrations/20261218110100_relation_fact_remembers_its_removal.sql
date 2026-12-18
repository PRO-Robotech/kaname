-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- #636, NTF3-184. docs/engineering/acceptance/relation-fact-remembers-its-removal.md
-- The owner serializes the publication of a tuple. Remember a removal even
-- without a fact. Reject only older versions. For equal versions journal order
-- decides. A successful owner write supersedes the remembered removal.
-- Unversioned grant writes may start before another holder withdraws its grant.
-- They retain the existing journal and live-holder rules. The signed Resource,
-- Group and native projection programs still run before the generic fold.
-- Earlier removals cannot be inferred from absent facts. No historical backfill.
-- Refresh the protected function digests under the authority drain as in
-- 20261202140000. Each replacement checks the exact body in both directions.

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
CREATE TABLE kaname.relation_fact_removal (
    object_type    text                     NOT NULL,
    object_id      text                     NOT NULL,
    relation       text                     NOT NULL,
    subject        text                     NOT NULL,
    source_version timestamp with time zone NOT NULL,
    CONSTRAINT relation_fact_removal_pkey PRIMARY KEY (object_type, object_id, relation, subject),
    CONSTRAINT relation_fact_removal_object_type_model_dictionary
        CHECK (object_type <> '' AND object_type NOT LIKE '%.%'),
    CONSTRAINT relation_fact_removal_object_id_nonempty CHECK (object_id <> ''),
    CONSTRAINT relation_fact_removal_relation_nonempty CHECK (relation <> ''),
    CONSTRAINT relation_fact_removal_subject_nonempty CHECK (subject <> '')
);
-- +goose StatementEnd
REVOKE ALL ON kaname.relation_fact_removal FROM PUBLIC;
COMMENT ON TABLE kaname.relation_fact_removal IS 'Latest applied owner removal per tuple. Equal versions follow journal order (#636).';

-- +goose StatementBegin
DO $owner_removal_version$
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
        RAISE EXCEPTION 'owner removal version predecessor closure differs' USING ERRCODE='55000';
    END IF;

    FOR patch IN SELECT * FROM (VALUES
        (1, 'relation_fact_fold_row(text,jsonb,timestamp with time zone)',
         'd22d72ceba1dabe7edc7ff3c197c42ed92beacd87aed68add50aa99150a1d067',
         'ff97bf3189fb6a72479b62a34ed05c4c7f7fceec39e676b780d8a3b873899c3e',
         jsonb_build_array(
            jsonb_build_array($before$VALUES (v_type, v_id, v_relation, v_user, v_version, now(),$before$, $after$SELECT v_type, v_id, v_relation, v_user, v_version, now(),$after$),
            jsonb_build_array($before$                    ), ''))
            ON CONFLICT$before$, $after$                    ), '')
             WHERE v_owner IS NULL OR NOT EXISTS (
                   SELECT 1 FROM kaname.relation_fact_removal r
                    WHERE r.object_type = v_type AND r.object_id = v_id
                      AND r.relation = v_relation AND r.subject = v_user
                      AND r.source_version > v_version)
            ON CONFLICT$after$),
            jsonb_build_array($before$             WHERE relation_fact.source_version < EXCLUDED.source_version;$before$, $after$             WHERE relation_fact.source_version < EXCLUDED.source_version;
            IF FOUND AND v_owner IS NOT NULL THEN
                DELETE FROM kaname.relation_fact_removal
                 WHERE object_type = v_type AND object_id = v_id
                   AND relation = v_relation AND subject = v_user
                   AND source_version <= v_version;
            END IF;$after$),
            jsonb_build_array($before$                IF NOT FOUND THEN
                    CONTINUE;$before$, $after$                IF NOT FOUND AND v_owner IS NULL THEN
                    CONTINUE;$after$),
            jsonb_build_array($before$                       AND (v_owner IS NULL OR rp.source_version <= v_version)));$before$, $after$                       AND (v_owner IS NULL OR rp.source_version <= v_version)));
            IF v_owner IS NOT NULL THEN
                INSERT INTO kaname.relation_fact_removal AS r
                       (object_type, object_id, relation, subject, source_version)
                VALUES (v_type, v_id, v_relation, v_stored, v_version)
                ON CONFLICT (object_type, object_id, relation, subject) DO UPDATE
                   SET source_version = EXCLUDED.source_version
                 WHERE r.source_version < EXCLUDED.source_version;
            END IF;$after$))),
        (2, '_authority_crud_storage_v3()',
         '4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e',
         '601218c4ce8c8c0f8df68ea92cbe7a39c20cbeb2e015d6944130d3ce14ed131e',
         jsonb_build_array(
            jsonb_build_array($before$d22d72ceba1dabe7edc7ff3c197c42ed92beacd87aed68add50aa99150a1d067$before$, $after$ff97bf3189fb6a72479b62a34ed05c4c7f7fceec39e676b780d8a3b873899c3e$after$))),
        (3, '_authority_full_contract_storage_v3()',
         '77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b',
         '8d19dd2484c789ddcbec2938d9dd34ad2969b65354e9d255fd9de3e8383ba958',
         jsonb_build_array(
            jsonb_build_array($before$4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e$before$, $after$601218c4ce8c8c0f8df68ea92cbe7a39c20cbeb2e015d6944130d3ce14ed131e$after$))),
        (4, 'authority_metadata_service_account_access_label_ready_v1()',
         '9322b27e514c9f94547371e07eba0dca59a57c8d0df1edd8a0869683705f55a6',
         'e3993d8dc890da6bb425441efc60eb50a8c6eea5592050b186d905052a835dfd',
         jsonb_build_array(
            jsonb_build_array($before$4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e$before$, $after$601218c4ce8c8c0f8df68ea92cbe7a39c20cbeb2e015d6944130d3ce14ed131e$after$),
            jsonb_build_array($before$77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b$before$, $after$8d19dd2484c789ddcbec2938d9dd34ad2969b65354e9d255fd9de3e8383ba958$after$))),
        (5, '_authority_metadata_user_exports_v1(oid,boolean)',
         '2232a9561ce0b50424b42f591d0b6674c1cbdbe730a14dde61ec4d77c3725acb',
         '690b6462ab75e140070063f8efdae568009a2959f1cf1ca765d43484462417a2',
         jsonb_build_array(
            jsonb_build_array($before$77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b$before$, $after$8d19dd2484c789ddcbec2938d9dd34ad2969b65354e9d255fd9de3e8383ba958$after$))),
        (6, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '0bfd74c64703dbd515d153e7a57f54c6c42206e016ff4ee8283589177502475c',
         'acc7d2fc6132145ee48c80225308a938afadff5b7a283f18c048feee382627f2',
         jsonb_build_array(
            jsonb_build_array($before$2232a9561ce0b50424b42f591d0b6674c1cbdbe730a14dde61ec4d77c3725acb$before$, $after$690b6462ab75e140070063f8efdae568009a2959f1cf1ca765d43484462417a2$after$)))
    ) AS changes(step, signature, before_sha, after_sha, replacements) ORDER BY step
    LOOP
        fn := ('kaname.' || patch.signature)::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        expected_sha := CASE WHEN migrating_up THEN patch.before_sha ELSE patch.after_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex')
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'owner removal version predecessor differs: %', patch.signature USING ERRCODE='55000';
        END IF;

        expected_sha := CASE WHEN migrating_up THEN patch.after_sha ELSE patch.before_sha END;
        replacement := original;
        FOR pair IN SELECT value FROM pg_catalog.jsonb_array_elements(patch.replacements)
        LOOP
            previous_fragment := CASE WHEN migrating_up THEN pair->>0 ELSE pair->>1 END;
            next_fragment := CASE WHEN migrating_up THEN pair->>1 ELSE pair->>0 END;
            IF pg_catalog.length(replacement)-pg_catalog.length(pg_catalog.replace(replacement,previous_fragment,''))
                <> pg_catalog.length(previous_fragment) THEN
                RAISE EXCEPTION 'owner removal version replacement location differs: %', patch.signature USING ERRCODE='55000';
            END IF;
            replacement := pg_catalog.replace(replacement,previous_fragment,next_fragment);
        END LOOP;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(replacement,'UTF8')),'hex')
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'owner removal version replacement differs: %', patch.signature USING ERRCODE='55000';
        END IF;
        delimiter := substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        body_literal := delimiter||original||delimiter;
        IF delimiter IS NULL OR pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,body_literal,''))
            <> pg_catalog.length(body_literal) THEN
            RAISE EXCEPTION 'owner removal version function delimiter differs: %', patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition,body_literal,pg_catalog.quote_literal(replacement));
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole)
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'owner removal version installed body differs: %', patch.signature USING ERRCODE='55000';
        END IF;
    END LOOP;

    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'owner removal version replacement closure differs' USING ERRCODE='55000';
    END IF;
END;
$owner_removal_version$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $owner_removal_version$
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
        RAISE EXCEPTION 'owner removal version predecessor closure differs' USING ERRCODE='55000';
    END IF;

    FOR patch IN SELECT * FROM (VALUES
        (1, 'relation_fact_fold_row(text,jsonb,timestamp with time zone)',
         'd22d72ceba1dabe7edc7ff3c197c42ed92beacd87aed68add50aa99150a1d067',
         'ff97bf3189fb6a72479b62a34ed05c4c7f7fceec39e676b780d8a3b873899c3e',
         jsonb_build_array(
            jsonb_build_array($before$VALUES (v_type, v_id, v_relation, v_user, v_version, now(),$before$, $after$SELECT v_type, v_id, v_relation, v_user, v_version, now(),$after$),
            jsonb_build_array($before$                    ), ''))
            ON CONFLICT$before$, $after$                    ), '')
             WHERE v_owner IS NULL OR NOT EXISTS (
                   SELECT 1 FROM kaname.relation_fact_removal r
                    WHERE r.object_type = v_type AND r.object_id = v_id
                      AND r.relation = v_relation AND r.subject = v_user
                      AND r.source_version > v_version)
            ON CONFLICT$after$),
            jsonb_build_array($before$             WHERE relation_fact.source_version < EXCLUDED.source_version;$before$, $after$             WHERE relation_fact.source_version < EXCLUDED.source_version;
            IF FOUND AND v_owner IS NOT NULL THEN
                DELETE FROM kaname.relation_fact_removal
                 WHERE object_type = v_type AND object_id = v_id
                   AND relation = v_relation AND subject = v_user
                   AND source_version <= v_version;
            END IF;$after$),
            jsonb_build_array($before$                IF NOT FOUND THEN
                    CONTINUE;$before$, $after$                IF NOT FOUND AND v_owner IS NULL THEN
                    CONTINUE;$after$),
            jsonb_build_array($before$                       AND (v_owner IS NULL OR rp.source_version <= v_version)));$before$, $after$                       AND (v_owner IS NULL OR rp.source_version <= v_version)));
            IF v_owner IS NOT NULL THEN
                INSERT INTO kaname.relation_fact_removal AS r
                       (object_type, object_id, relation, subject, source_version)
                VALUES (v_type, v_id, v_relation, v_stored, v_version)
                ON CONFLICT (object_type, object_id, relation, subject) DO UPDATE
                   SET source_version = EXCLUDED.source_version
                 WHERE r.source_version < EXCLUDED.source_version;
            END IF;$after$))),
        (2, '_authority_crud_storage_v3()',
         '4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e',
         '601218c4ce8c8c0f8df68ea92cbe7a39c20cbeb2e015d6944130d3ce14ed131e',
         jsonb_build_array(
            jsonb_build_array($before$d22d72ceba1dabe7edc7ff3c197c42ed92beacd87aed68add50aa99150a1d067$before$, $after$ff97bf3189fb6a72479b62a34ed05c4c7f7fceec39e676b780d8a3b873899c3e$after$))),
        (3, '_authority_full_contract_storage_v3()',
         '77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b',
         '8d19dd2484c789ddcbec2938d9dd34ad2969b65354e9d255fd9de3e8383ba958',
         jsonb_build_array(
            jsonb_build_array($before$4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e$before$, $after$601218c4ce8c8c0f8df68ea92cbe7a39c20cbeb2e015d6944130d3ce14ed131e$after$))),
        (4, 'authority_metadata_service_account_access_label_ready_v1()',
         '9322b27e514c9f94547371e07eba0dca59a57c8d0df1edd8a0869683705f55a6',
         'e3993d8dc890da6bb425441efc60eb50a8c6eea5592050b186d905052a835dfd',
         jsonb_build_array(
            jsonb_build_array($before$4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e$before$, $after$601218c4ce8c8c0f8df68ea92cbe7a39c20cbeb2e015d6944130d3ce14ed131e$after$),
            jsonb_build_array($before$77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b$before$, $after$8d19dd2484c789ddcbec2938d9dd34ad2969b65354e9d255fd9de3e8383ba958$after$))),
        (5, '_authority_metadata_user_exports_v1(oid,boolean)',
         '2232a9561ce0b50424b42f591d0b6674c1cbdbe730a14dde61ec4d77c3725acb',
         '690b6462ab75e140070063f8efdae568009a2959f1cf1ca765d43484462417a2',
         jsonb_build_array(
            jsonb_build_array($before$77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b$before$, $after$8d19dd2484c789ddcbec2938d9dd34ad2969b65354e9d255fd9de3e8383ba958$after$))),
        (6, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '0bfd74c64703dbd515d153e7a57f54c6c42206e016ff4ee8283589177502475c',
         'acc7d2fc6132145ee48c80225308a938afadff5b7a283f18c048feee382627f2',
         jsonb_build_array(
            jsonb_build_array($before$2232a9561ce0b50424b42f591d0b6674c1cbdbe730a14dde61ec4d77c3725acb$before$, $after$690b6462ab75e140070063f8efdae568009a2959f1cf1ca765d43484462417a2$after$)))
    ) AS changes(step, signature, before_sha, after_sha, replacements) ORDER BY step
    LOOP
        fn := ('kaname.' || patch.signature)::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        expected_sha := CASE WHEN migrating_up THEN patch.before_sha ELSE patch.after_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex')
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'owner removal version predecessor differs: %', patch.signature USING ERRCODE='55000';
        END IF;

        expected_sha := CASE WHEN migrating_up THEN patch.after_sha ELSE patch.before_sha END;
        replacement := original;
        FOR pair IN SELECT value FROM pg_catalog.jsonb_array_elements(patch.replacements)
        LOOP
            previous_fragment := CASE WHEN migrating_up THEN pair->>0 ELSE pair->>1 END;
            next_fragment := CASE WHEN migrating_up THEN pair->>1 ELSE pair->>0 END;
            IF pg_catalog.length(replacement)-pg_catalog.length(pg_catalog.replace(replacement,previous_fragment,''))
                <> pg_catalog.length(previous_fragment) THEN
                RAISE EXCEPTION 'owner removal version replacement location differs: %', patch.signature USING ERRCODE='55000';
            END IF;
            replacement := pg_catalog.replace(replacement,previous_fragment,next_fragment);
        END LOOP;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(replacement,'UTF8')),'hex')
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'owner removal version replacement differs: %', patch.signature USING ERRCODE='55000';
        END IF;
        delimiter := substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        body_literal := delimiter||original||delimiter;
        IF delimiter IS NULL OR pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,body_literal,''))
            <> pg_catalog.length(body_literal) THEN
            RAISE EXCEPTION 'owner removal version function delimiter differs: %', patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition,body_literal,pg_catalog.quote_literal(replacement));
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole)
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'owner removal version installed body differs: %', patch.signature USING ERRCODE='55000';
        END IF;
    END LOOP;

    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'owner removal version replacement closure differs' USING ERRCODE='55000';
    END IF;
END;
$owner_removal_version$;
-- +goose StatementEnd

DROP TABLE kaname.relation_fact_removal;
