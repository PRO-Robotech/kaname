-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- #636, NTF3-184. docs/engineering/acceptance/relation-fact-remembers-its-removal.md
-- Revision 3, SHA-256 0beb50bd577cf5f7fb882412de87759dd065e437ae132848da8d215cbd437970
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
         '92b98a02a2fbbf1d9d51548ba6f4feca38d4f35d70af85025f8c2e16e5822004',
         jsonb_build_array(
            jsonb_build_array($before$            INSERT INTO kaname.relation_fact
                   (object_type, object_id, relation, subject, source_version, created_at, condition_name)$before$, $after$            IF v_owner IS NOT NULL THEN
                IF EXISTS (
                    SELECT 1 FROM kaname.relation_fact_removal r
                     WHERE r.object_type = v_type AND r.object_id = v_id
                       AND r.relation = v_relation AND r.subject = v_user
                       AND r.source_version > v_version
                ) THEN
                    -- Only a fresh, admitted registration may use the versionless
                    -- mode. Its journal row cannot erase a finite removal.
                    IF v_version <> '-infinity'::timestamptz OR v_has_set
                       OR p_payload->'versionless_registration' IS DISTINCT FROM 'true'::jsonb
                       OR left(v_relation, 2) = 'v_' THEN
                        CONTINUE;
                    END IF;
                    IF NOT (CASE
                        WHEN v_relation IN ('project', 'parent') THEN EXISTS (
                            SELECT 1 FROM kaname.catalog_resource c
                            JOIN kaname.resource_mirror m ON m.object_type = c.dotted
                             WHERE c.object_type = v_type AND c.live AND m.object_id = v_id)
                        WHEN v_relation = 'owner' THEN EXISTS (
                            SELECT 1 FROM kaname.producer_source_receipt s
                             WHERE s.kind = 'registration_owner' AND s.active AND s.versionless
                               AND s.object_type = v_type AND s.object_id = v_id
                               AND s.relation = v_relation AND s.subject_type || ':' || s.subject_id = v_user)
                        ELSE EXISTS (
                            SELECT 1 FROM kaname.resource_registration_pointer rp
                             WHERE rp.object_type = v_type AND rp.object_id = v_id
                               AND rp.relation = v_relation AND rp.subject = v_user
                               AND rp.active AND rp.versionless)
                    END) THEN
                        CONTINUE;
                    END IF;
                END IF;
            END IF;
            INSERT INTO kaname.relation_fact
                   (object_type, object_id, relation, subject, source_version, created_at, condition_name)$after$),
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
         '62012a7a202ed8af860225f950843797eacce49768a775b5c07a0dcecda21c7f',
         jsonb_build_array(
            jsonb_build_array($before$d22d72ceba1dabe7edc7ff3c197c42ed92beacd87aed68add50aa99150a1d067$before$, $after$92b98a02a2fbbf1d9d51548ba6f4feca38d4f35d70af85025f8c2e16e5822004$after$))),
        (3, '_authority_full_contract_storage_v3()',
         '77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b',
         'df0cff614858679884f5ce91c9a27e671bf005619c4dfdc1810ec9ea52017ad6',
         jsonb_build_array(
            jsonb_build_array($before$4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e$before$, $after$62012a7a202ed8af860225f950843797eacce49768a775b5c07a0dcecda21c7f$after$))),
        (4, 'authority_metadata_service_account_access_label_ready_v1()',
         '9322b27e514c9f94547371e07eba0dca59a57c8d0df1edd8a0869683705f55a6',
         'fd7a4be45e39a89070e52f73931fa1c0297700923681b36cc71207ee8d8c0a52',
         jsonb_build_array(
            jsonb_build_array($before$4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e$before$, $after$62012a7a202ed8af860225f950843797eacce49768a775b5c07a0dcecda21c7f$after$),
            jsonb_build_array($before$77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b$before$, $after$df0cff614858679884f5ce91c9a27e671bf005619c4dfdc1810ec9ea52017ad6$after$))),
        (5, '_authority_metadata_user_exports_v1(oid,boolean)',
         '2232a9561ce0b50424b42f591d0b6674c1cbdbe730a14dde61ec4d77c3725acb',
         '693bc46905f36667ebf4b66cdc186c1777a569807bd89e22d84360dee475b4eb',
         jsonb_build_array(
            jsonb_build_array($before$77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b$before$, $after$df0cff614858679884f5ce91c9a27e671bf005619c4dfdc1810ec9ea52017ad6$after$))),
        (6, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '0bfd74c64703dbd515d153e7a57f54c6c42206e016ff4ee8283589177502475c',
         '7f3e5ee13e208629423fd6ed498914b390dca12fb63e0963d4ce71257642e819',
         jsonb_build_array(
            jsonb_build_array($before$2232a9561ce0b50424b42f591d0b6674c1cbdbe730a14dde61ec4d77c3725acb$before$, $after$693bc46905f36667ebf4b66cdc186c1777a569807bd89e22d84360dee475b4eb$after$)))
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
         '92b98a02a2fbbf1d9d51548ba6f4feca38d4f35d70af85025f8c2e16e5822004',
         jsonb_build_array(
            jsonb_build_array($before$            INSERT INTO kaname.relation_fact
                   (object_type, object_id, relation, subject, source_version, created_at, condition_name)$before$, $after$            IF v_owner IS NOT NULL THEN
                IF EXISTS (
                    SELECT 1 FROM kaname.relation_fact_removal r
                     WHERE r.object_type = v_type AND r.object_id = v_id
                       AND r.relation = v_relation AND r.subject = v_user
                       AND r.source_version > v_version
                ) THEN
                    -- Only a fresh, admitted registration may use the versionless
                    -- mode. Its journal row cannot erase a finite removal.
                    IF v_version <> '-infinity'::timestamptz OR v_has_set
                       OR p_payload->'versionless_registration' IS DISTINCT FROM 'true'::jsonb
                       OR left(v_relation, 2) = 'v_' THEN
                        CONTINUE;
                    END IF;
                    IF NOT (CASE
                        WHEN v_relation IN ('project', 'parent') THEN EXISTS (
                            SELECT 1 FROM kaname.catalog_resource c
                            JOIN kaname.resource_mirror m ON m.object_type = c.dotted
                             WHERE c.object_type = v_type AND c.live AND m.object_id = v_id)
                        WHEN v_relation = 'owner' THEN EXISTS (
                            SELECT 1 FROM kaname.producer_source_receipt s
                             WHERE s.kind = 'registration_owner' AND s.active AND s.versionless
                               AND s.object_type = v_type AND s.object_id = v_id
                               AND s.relation = v_relation AND s.subject_type || ':' || s.subject_id = v_user)
                        ELSE EXISTS (
                            SELECT 1 FROM kaname.resource_registration_pointer rp
                             WHERE rp.object_type = v_type AND rp.object_id = v_id
                               AND rp.relation = v_relation AND rp.subject = v_user
                               AND rp.active AND rp.versionless)
                    END) THEN
                        CONTINUE;
                    END IF;
                END IF;
            END IF;
            INSERT INTO kaname.relation_fact
                   (object_type, object_id, relation, subject, source_version, created_at, condition_name)$after$),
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
         '62012a7a202ed8af860225f950843797eacce49768a775b5c07a0dcecda21c7f',
         jsonb_build_array(
            jsonb_build_array($before$d22d72ceba1dabe7edc7ff3c197c42ed92beacd87aed68add50aa99150a1d067$before$, $after$92b98a02a2fbbf1d9d51548ba6f4feca38d4f35d70af85025f8c2e16e5822004$after$))),
        (3, '_authority_full_contract_storage_v3()',
         '77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b',
         'df0cff614858679884f5ce91c9a27e671bf005619c4dfdc1810ec9ea52017ad6',
         jsonb_build_array(
            jsonb_build_array($before$4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e$before$, $after$62012a7a202ed8af860225f950843797eacce49768a775b5c07a0dcecda21c7f$after$))),
        (4, 'authority_metadata_service_account_access_label_ready_v1()',
         '9322b27e514c9f94547371e07eba0dca59a57c8d0df1edd8a0869683705f55a6',
         'fd7a4be45e39a89070e52f73931fa1c0297700923681b36cc71207ee8d8c0a52',
         jsonb_build_array(
            jsonb_build_array($before$4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e$before$, $after$62012a7a202ed8af860225f950843797eacce49768a775b5c07a0dcecda21c7f$after$),
            jsonb_build_array($before$77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b$before$, $after$df0cff614858679884f5ce91c9a27e671bf005619c4dfdc1810ec9ea52017ad6$after$))),
        (5, '_authority_metadata_user_exports_v1(oid,boolean)',
         '2232a9561ce0b50424b42f591d0b6674c1cbdbe730a14dde61ec4d77c3725acb',
         '693bc46905f36667ebf4b66cdc186c1777a569807bd89e22d84360dee475b4eb',
         jsonb_build_array(
            jsonb_build_array($before$77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b$before$, $after$df0cff614858679884f5ce91c9a27e671bf005619c4dfdc1810ec9ea52017ad6$after$))),
        (6, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '0bfd74c64703dbd515d153e7a57f54c6c42206e016ff4ee8283589177502475c',
         '7f3e5ee13e208629423fd6ed498914b390dca12fb63e0963d4ce71257642e819',
         jsonb_build_array(
            jsonb_build_array($before$2232a9561ce0b50424b42f591d0b6674c1cbdbe730a14dde61ec4d77c3725acb$before$, $after$693bc46905f36667ebf4b66cdc186c1777a569807bd89e22d84360dee475b4eb$after$)))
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
