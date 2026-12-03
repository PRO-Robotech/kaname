-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- See docs/engineering/acceptance/grant-authority-matches-the-whole-effect.md (§8.3).
-- The UTC creation time is below 20261203100001, so the version follows that migration by one second.
-- A FULL Group addition decision may reuse the canonical GLOBAL reservation
-- after a competing catalog commit. Admission and human additions carry the
-- group owner, and an existing service account may contribute the second owner.
-- The already enrolled group writer grants remain unchanged.

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $group_reservation$
DECLARE
    migrating_up constant boolean := true;
    patch record;
    pair jsonb;
    target regprocedure;
    original text;
    updated text;
    needle text;
    replacement text;
    definition text;
    expected_sha text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group reservation predecessor closure differs' USING ERRCODE='55000';
    END IF;
    FOR patch IN SELECT * FROM (VALUES
        (1, '_authority_policy_reserved_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer)',
         '0a589a702209216c10ad4c70fc58a045eda38a065f3c53e2d959df7a4b2d8980',
         '9227f5c33911a3318349d381078e84feb087b6e4fc76920b2ec0cdb388b18bf2',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$           AND p_refs=jsonb_build_array(jsonb_build_object('kind','account','id',p_refs#>>'{0,id}'))))),false)$part$, $part$           AND p_refs=jsonb_build_array(jsonb_build_object('kind','account','id',p_refs#>>'{0,id}')))))
      OR (p_kind='group' AND p_purpose='decision' AND octet_length(p_refs#>>'{0,id}') BETWEEN 1 AND 16384
           AND (p_refs=jsonb_build_array(jsonb_build_object('kind','group','id',p_refs#>>'{0,id}'))
             OR (octet_length(p_refs#>>'{1,id}') BETWEEN 1 AND 16384
               AND p_refs=jsonb_build_array(jsonb_build_object('kind','group','id',p_refs#>>'{0,id}'),
                 jsonb_build_object('kind','service_account','id',p_refs#>>'{1,id}'))))),false)$part$))),
        (2, '_authority_consumer_enter_contract_v3(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)',
         'a49aef21b2828081c2953fbb2698e8444fe085d8be20add01eab3343033af5c6',
         'b730068ec62e2d5371bc79ac24d7aec12f876483395cc693258c2653b1c05fc8',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$ -- The authorized user metadata and service-account creation seats already$part$, $part$ -- The authorized user metadata, service-account creation and group writers already$part$),
           pg_catalog.jsonb_build_array($part$ -- their exact resource decision shapes and direct owner-issued writer grants.$part$, $part$ -- their exact decision shapes and direct owner-issued writer grants.$part$),
           pg_catalog.jsonb_build_array($part$ IF p_contract=2 AND p_consumer='full' AND p_kind='resource' AND p_purpose='decision'$part$, $part$ IF p_contract=2 AND p_consumer='full' AND p_purpose='decision'$part$),
           pg_catalog.jsonb_build_array($part$  AND (p_refs='[]'::jsonb OR (octet_length(p_refs#>>'{0,id}') BETWEEN 1 AND 16384
           AND p_refs=jsonb_build_array(jsonb_build_object('kind','account','id',p_refs#>>'{0,id}'))))$part$, $part$  AND ((p_kind='resource' AND (p_refs='[]'::jsonb OR (octet_length(p_refs#>>'{0,id}') BETWEEN 1 AND 16384
           AND p_refs=jsonb_build_array(jsonb_build_object('kind','account','id',p_refs#>>'{0,id}')))))
       OR (p_kind='group' AND octet_length(p_refs#>>'{0,id}') BETWEEN 1 AND 16384
           AND (p_refs=jsonb_build_array(jsonb_build_object('kind','group','id',p_refs#>>'{0,id}'))
             OR (octet_length(p_refs#>>'{1,id}') BETWEEN 1 AND 16384
               AND p_refs=jsonb_build_array(jsonb_build_object('kind','group','id',p_refs#>>'{0,id}'),
                 jsonb_build_object('kind','service_account','id',p_refs#>>'{1,id}'))))))$part$),
           pg_catalog.jsonb_build_array($part$         AND f.oid=ANY(CASE WHEN p_refs='[]'::jsonb THEN ARRAY[$part$, $part$         AND f.oid=ANY(CASE WHEN p_kind='group' THEN ARRAY[
             'kaname.authority_group_add_prepare_v3(jsonb,integer,integer)'::regprocedure,
             'kaname.authority_group_add_finalize_v3(jsonb,integer,integer)'::regprocedure]
           WHEN p_refs='[]'::jsonb THEN ARRAY[$part$))),
        (3, '_authority_crud_storage_v3()',
         '11adaf7f36d30d78dfb9c4902f14504b16e56bb2fc9d4d3df655839fa99917a8',
         '4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$0a589a702209216c10ad4c70fc58a045eda38a065f3c53e2d959df7a4b2d8980$part$, $part$9227f5c33911a3318349d381078e84feb087b6e4fc76920b2ec0cdb388b18bf2$part$))),
        (4, '_authority_full_contract_storage_v3()',
         'a7622f0b6e939cca6da3b99c4a1b9b183f2e0eeb8bcb2d9859eba67889f3240a',
         '77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$11adaf7f36d30d78dfb9c4902f14504b16e56bb2fc9d4d3df655839fa99917a8$part$, $part$4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e$part$),
           pg_catalog.jsonb_build_array($part$a49aef21b2828081c2953fbb2698e8444fe085d8be20add01eab3343033af5c6$part$, $part$b730068ec62e2d5371bc79ac24d7aec12f876483395cc693258c2653b1c05fc8$part$))),
        (5, 'authority_metadata_service_account_access_label_ready_v1()',
         '10dbd7d501801d0452e8b41c119ee84a95a24a414762739aad7fd10987283b6a',
         '9322b27e514c9f94547371e07eba0dca59a57c8d0df1edd8a0869683705f55a6',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$11adaf7f36d30d78dfb9c4902f14504b16e56bb2fc9d4d3df655839fa99917a8$part$, $part$4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e$part$),
           pg_catalog.jsonb_build_array($part$a7622f0b6e939cca6da3b99c4a1b9b183f2e0eeb8bcb2d9859eba67889f3240a$part$, $part$77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b$part$))),
        (6, '_authority_metadata_user_exports_v1(oid,boolean)',
         '3c51143426d3627eb6ecfa9122d88432dbf904fb557a8493b8b33cad0fa6a9de',
         '2232a9561ce0b50424b42f591d0b6674c1cbdbe730a14dde61ec4d77c3725acb',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$a7622f0b6e939cca6da3b99c4a1b9b183f2e0eeb8bcb2d9859eba67889f3240a$part$, $part$77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b$part$))),
        (7, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'dd20c67e13aa76f3dfadc4b1259104c12d871dfda385a9d443d0da33fcffe029',
         '0bfd74c64703dbd515d153e7a57f54c6c42206e016ff4ee8283589177502475c',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$3c51143426d3627eb6ecfa9122d88432dbf904fb557a8493b8b33cad0fa6a9de$part$, $part$2232a9561ce0b50424b42f591d0b6674c1cbdbe730a14dde61ec4d77c3725acb$part$)))
    ) AS changes(step, signature, before_sha, after_sha, substitutions)
    ORDER BY CASE WHEN migrating_up THEN step ELSE -step END
    LOOP
        target := ('kaname.' || patch.signature)::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p WHERE p.oid=target AND p.proowner=current_user::regrole;
        expected_sha := CASE WHEN migrating_up THEN patch.before_sha ELSE patch.after_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex') IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'group reservation predecessor differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        updated := original;
        FOR pair IN SELECT value FROM pg_catalog.jsonb_array_elements(patch.substitutions)
                    WITH ORDINALITY AS e(value, position)
                    ORDER BY CASE WHEN migrating_up THEN position ELSE -position END
        LOOP
            needle := CASE WHEN migrating_up THEN pair->>0 ELSE pair->>1 END;
            replacement := CASE WHEN migrating_up THEN pair->>1 ELSE pair->>0 END;
            IF pg_catalog.length(updated)-pg_catalog.length(pg_catalog.replace(updated,needle,'')) <> pg_catalog.length(needle) THEN
                RAISE EXCEPTION 'group reservation pin substitution differs for %', patch.signature USING ERRCODE='55000';
            END IF;
            updated := pg_catalog.replace(updated,needle,replacement);
        END LOOP;
        expected_sha := CASE WHEN migrating_up THEN patch.after_sha ELSE patch.before_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM expected_sha
        OR pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,original,'')) <> pg_catalog.length(original) THEN
            RAISE EXCEPTION 'group reservation replacement differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition,original,updated);
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group reservation storage closure differs' USING ERRCODE='55000';
    END IF;
END;
$group_reservation$;
-- +goose StatementEnd


-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $group_reservation$
DECLARE
    migrating_up constant boolean := false;
    patch record;
    pair jsonb;
    target regprocedure;
    original text;
    updated text;
    needle text;
    replacement text;
    definition text;
    expected_sha text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group reservation predecessor closure differs' USING ERRCODE='55000';
    END IF;
    FOR patch IN SELECT * FROM (VALUES
        (1, '_authority_policy_reserved_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer)',
         '0a589a702209216c10ad4c70fc58a045eda38a065f3c53e2d959df7a4b2d8980',
         '9227f5c33911a3318349d381078e84feb087b6e4fc76920b2ec0cdb388b18bf2',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$           AND p_refs=jsonb_build_array(jsonb_build_object('kind','account','id',p_refs#>>'{0,id}'))))),false)$part$, $part$           AND p_refs=jsonb_build_array(jsonb_build_object('kind','account','id',p_refs#>>'{0,id}')))))
      OR (p_kind='group' AND p_purpose='decision' AND octet_length(p_refs#>>'{0,id}') BETWEEN 1 AND 16384
           AND (p_refs=jsonb_build_array(jsonb_build_object('kind','group','id',p_refs#>>'{0,id}'))
             OR (octet_length(p_refs#>>'{1,id}') BETWEEN 1 AND 16384
               AND p_refs=jsonb_build_array(jsonb_build_object('kind','group','id',p_refs#>>'{0,id}'),
                 jsonb_build_object('kind','service_account','id',p_refs#>>'{1,id}'))))),false)$part$))),
        (2, '_authority_consumer_enter_contract_v3(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)',
         'a49aef21b2828081c2953fbb2698e8444fe085d8be20add01eab3343033af5c6',
         'b730068ec62e2d5371bc79ac24d7aec12f876483395cc693258c2653b1c05fc8',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$ -- The authorized user metadata and service-account creation seats already$part$, $part$ -- The authorized user metadata, service-account creation and group writers already$part$),
           pg_catalog.jsonb_build_array($part$ -- their exact resource decision shapes and direct owner-issued writer grants.$part$, $part$ -- their exact decision shapes and direct owner-issued writer grants.$part$),
           pg_catalog.jsonb_build_array($part$ IF p_contract=2 AND p_consumer='full' AND p_kind='resource' AND p_purpose='decision'$part$, $part$ IF p_contract=2 AND p_consumer='full' AND p_purpose='decision'$part$),
           pg_catalog.jsonb_build_array($part$  AND (p_refs='[]'::jsonb OR (octet_length(p_refs#>>'{0,id}') BETWEEN 1 AND 16384
           AND p_refs=jsonb_build_array(jsonb_build_object('kind','account','id',p_refs#>>'{0,id}'))))$part$, $part$  AND ((p_kind='resource' AND (p_refs='[]'::jsonb OR (octet_length(p_refs#>>'{0,id}') BETWEEN 1 AND 16384
           AND p_refs=jsonb_build_array(jsonb_build_object('kind','account','id',p_refs#>>'{0,id}')))))
       OR (p_kind='group' AND octet_length(p_refs#>>'{0,id}') BETWEEN 1 AND 16384
           AND (p_refs=jsonb_build_array(jsonb_build_object('kind','group','id',p_refs#>>'{0,id}'))
             OR (octet_length(p_refs#>>'{1,id}') BETWEEN 1 AND 16384
               AND p_refs=jsonb_build_array(jsonb_build_object('kind','group','id',p_refs#>>'{0,id}'),
                 jsonb_build_object('kind','service_account','id',p_refs#>>'{1,id}'))))))$part$),
           pg_catalog.jsonb_build_array($part$         AND f.oid=ANY(CASE WHEN p_refs='[]'::jsonb THEN ARRAY[$part$, $part$         AND f.oid=ANY(CASE WHEN p_kind='group' THEN ARRAY[
             'kaname.authority_group_add_prepare_v3(jsonb,integer,integer)'::regprocedure,
             'kaname.authority_group_add_finalize_v3(jsonb,integer,integer)'::regprocedure]
           WHEN p_refs='[]'::jsonb THEN ARRAY[$part$))),
        (3, '_authority_crud_storage_v3()',
         '11adaf7f36d30d78dfb9c4902f14504b16e56bb2fc9d4d3df655839fa99917a8',
         '4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$0a589a702209216c10ad4c70fc58a045eda38a065f3c53e2d959df7a4b2d8980$part$, $part$9227f5c33911a3318349d381078e84feb087b6e4fc76920b2ec0cdb388b18bf2$part$))),
        (4, '_authority_full_contract_storage_v3()',
         'a7622f0b6e939cca6da3b99c4a1b9b183f2e0eeb8bcb2d9859eba67889f3240a',
         '77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$11adaf7f36d30d78dfb9c4902f14504b16e56bb2fc9d4d3df655839fa99917a8$part$, $part$4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e$part$),
           pg_catalog.jsonb_build_array($part$a49aef21b2828081c2953fbb2698e8444fe085d8be20add01eab3343033af5c6$part$, $part$b730068ec62e2d5371bc79ac24d7aec12f876483395cc693258c2653b1c05fc8$part$))),
        (5, 'authority_metadata_service_account_access_label_ready_v1()',
         '10dbd7d501801d0452e8b41c119ee84a95a24a414762739aad7fd10987283b6a',
         '9322b27e514c9f94547371e07eba0dca59a57c8d0df1edd8a0869683705f55a6',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$11adaf7f36d30d78dfb9c4902f14504b16e56bb2fc9d4d3df655839fa99917a8$part$, $part$4692e3a3c3310bc65f69d27e13e7365bc34804ec56e01c0739c6e59ef969214e$part$),
           pg_catalog.jsonb_build_array($part$a7622f0b6e939cca6da3b99c4a1b9b183f2e0eeb8bcb2d9859eba67889f3240a$part$, $part$77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b$part$))),
        (6, '_authority_metadata_user_exports_v1(oid,boolean)',
         '3c51143426d3627eb6ecfa9122d88432dbf904fb557a8493b8b33cad0fa6a9de',
         '2232a9561ce0b50424b42f591d0b6674c1cbdbe730a14dde61ec4d77c3725acb',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$a7622f0b6e939cca6da3b99c4a1b9b183f2e0eeb8bcb2d9859eba67889f3240a$part$, $part$77bbaa71a6ea4e767d22633c9b18c406e13d1bbe8af3c9e76f642641e3e6e27b$part$))),
        (7, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'dd20c67e13aa76f3dfadc4b1259104c12d871dfda385a9d443d0da33fcffe029',
         '0bfd74c64703dbd515d153e7a57f54c6c42206e016ff4ee8283589177502475c',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$3c51143426d3627eb6ecfa9122d88432dbf904fb557a8493b8b33cad0fa6a9de$part$, $part$2232a9561ce0b50424b42f591d0b6674c1cbdbe730a14dde61ec4d77c3725acb$part$)))
    ) AS changes(step, signature, before_sha, after_sha, substitutions)
    ORDER BY CASE WHEN migrating_up THEN step ELSE -step END
    LOOP
        target := ('kaname.' || patch.signature)::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p WHERE p.oid=target AND p.proowner=current_user::regrole;
        expected_sha := CASE WHEN migrating_up THEN patch.before_sha ELSE patch.after_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex') IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'group reservation predecessor differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        updated := original;
        FOR pair IN SELECT value FROM pg_catalog.jsonb_array_elements(patch.substitutions)
                    WITH ORDINALITY AS e(value, position)
                    ORDER BY CASE WHEN migrating_up THEN position ELSE -position END
        LOOP
            needle := CASE WHEN migrating_up THEN pair->>0 ELSE pair->>1 END;
            replacement := CASE WHEN migrating_up THEN pair->>1 ELSE pair->>0 END;
            IF pg_catalog.length(updated)-pg_catalog.length(pg_catalog.replace(updated,needle,'')) <> pg_catalog.length(needle) THEN
                RAISE EXCEPTION 'group reservation pin substitution differs for %', patch.signature USING ERRCODE='55000';
            END IF;
            updated := pg_catalog.replace(updated,needle,replacement);
        END LOOP;
        expected_sha := CASE WHEN migrating_up THEN patch.after_sha ELSE patch.before_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM expected_sha
        OR pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,original,'')) <> pg_catalog.length(original) THEN
            RAISE EXCEPTION 'group reservation replacement differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition,original,updated);
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'group reservation storage closure differs' USING ERRCODE='55000';
    END IF;
END;
$group_reservation$;
-- +goose StatementEnd
