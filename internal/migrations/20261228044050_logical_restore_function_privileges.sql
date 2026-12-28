-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1200
-- Приёмка: operator/DEFINITION-OF-DONE.md
--
-- pg_dump omits ACLs equivalent to the PostgreSQL function default. After
-- pg_restore a NULL proacl still grants EXECUTE to PUBLIC. Inspect the actual
-- default only for NULL: an explicit REVOKE must continue to fail the checks.
-- No function grants, owners, login identities or application data are changed.

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $function_acl$
DECLARE
    patch record;
    original text;
    updated text;
    definition text;
    previous text[] := ARRAY[]::text[];
    replacement text[] := ARRAY[]::text[];
    idx integer;
    fn regprocedure;
BEGIN
    -- The two predicates and the four callers that pin their bodies form one
    -- contract. Check both endpoints of every edit, including transitive pins.
    FOR patch IN SELECT * FROM (VALUES
        (1, 'kaname._authority_access_label_freshness_storage_v1()',
         '881a04f7b7d17df3933ccbe6a7f850fffd4c81b67f23177c97abc3fbce00277d',
         '391b825c041a4fa86ae7898a3f164cca1b2d9a3e30c8e5f2cc4eb497d05fc362'),
        (2, 'kaname.authority_access_label_storage_valid_v1()',
         '48a90547cb014ff108af5c63c756afd5e52c58494436f68c952eb3ce9b74a804',
         '8d17161ee37c705a6b0a27d81653ae01b1530851e7c9f078572844b500ded849'),
        (3, 'kaname._authority_full_contract_storage_v3()',
         'fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df',
         '5d38c87bc10eae534423227b68550e0995936b544b4877754763c7117b88befd'),
        (4, 'kaname._authority_metadata_user_exports_v1(oid,boolean)',
         '9cf7619b9a5cb2f0d01ae6fb2fcb0f01917a50d113e129a06757c94fbad5f2c0',
         '50cdae2ec11590fe3c226ae6772b39028a0604f063042d6afb4ffff455c29f0d'),
        (5, 'kaname.authority_metadata_service_account_access_label_ready_v1()',
         '5afe451ebefe3096d94ac477b28cccbab11660f34750b0b2c962eb9381f2135c',
         'db9cd20cd53482a750036d5a01f3738fc2d4f33b006ec86930318b358ee713f3'),
        (6, 'kaname.authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '93bcbab82535fc2aebdc49c7a5f2e91e3c22a6b5324fe287446c262b1f7c7bad',
         'dbf45eb76aa0538ded3e21808a3aa846dbd6fab76e2c111684a073323c843bbc')
    ) AS patches(step, signature, from_sha, to_sha) ORDER BY step LOOP
        fn := patch.signature::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
        WHERE p.oid=fn AND n.nspowner=current_user::regrole AND p.proowner=n.nspowner
          AND p.prokind='f' AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
          AND p.prosecdef=(patch.step IN (1,2,3,5))
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex')
            IS DISTINCT FROM patch.from_sha THEN
            RAISE EXCEPTION 'Unexpected authority function before ACL migration: %', fn USING ERRCODE='55000';
        END IF;

        updated := original;
        IF patch.step <= 2 THEN
            updated := pg_catalog.replace(updated, 'aclexplode(p.proacl)',
                'aclexplode(COALESCE(p.proacl, pg_catalog.acldefault(''f'', p.proowner)))');
        ELSE
            FOR idx IN 1..cardinality(previous) LOOP
                updated := pg_catalog.replace(updated, previous[idx], replacement[idx]);
            END LOOP;
        END IF;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex')
            IS DISTINCT FROM patch.to_sha OR strpos(definition, original)=0 THEN
            RAISE EXCEPTION 'Unexpected authority function edit: %', fn USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition, original, updated);
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole)
            IS DISTINCT FROM patch.to_sha THEN
            RAISE EXCEPTION 'Unexpected authority function after ACL migration: %', fn USING ERRCODE='55000';
        END IF;
        previous := array_append(previous, patch.from_sha);
        replacement := array_append(replacement, patch.to_sha);
    END LOOP;

    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Authority storage or effective function privileges differ' USING ERRCODE='55000';
    END IF;
END
$function_acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $function_acl$
DECLARE
    patch record;
    original text;
    updated text;
    definition text;
    previous text[] := ARRAY[]::text[];
    replacement text[] := ARRAY[]::text[];
    idx integer;
    fn regprocedure;
BEGIN
    -- The old SQL and binary require an explicit ACL. Never make a restored
    -- database unusable by reverting to them or issuing grants on its behalf.
    IF EXISTS (SELECT FROM pg_catalog.pg_proc WHERE proacl IS NULL AND oid IN (
        'kaname.authority_access_label_fact_fresh_v1(text,text,text,text)'::regprocedure,
        'kaname.authority_role_own_retention_prepare_v1(integer,integer,integer)'::regprocedure,
        'kaname.authority_role_own_retention_verify_v1(jsonb,integer)'::regprocedure,
        'kaname.authority_role_gen1_installation_required_v1()'::regprocedure)) THEN
        RAISE EXCEPTION 'Previous Kaname requires explicit function ACLs. Use a compatible pre-upgrade backup.'
            USING ERRCODE='55000';
    END IF;

    -- The two predicates and the four callers that pin their bodies form one
    -- contract. Check both endpoints of every edit, including transitive pins.
    FOR patch IN SELECT * FROM (VALUES
        (1, 'kaname._authority_access_label_freshness_storage_v1()',
         '391b825c041a4fa86ae7898a3f164cca1b2d9a3e30c8e5f2cc4eb497d05fc362',
         '881a04f7b7d17df3933ccbe6a7f850fffd4c81b67f23177c97abc3fbce00277d'),
        (2, 'kaname.authority_access_label_storage_valid_v1()',
         '8d17161ee37c705a6b0a27d81653ae01b1530851e7c9f078572844b500ded849',
         '48a90547cb014ff108af5c63c756afd5e52c58494436f68c952eb3ce9b74a804'),
        (3, 'kaname._authority_full_contract_storage_v3()',
         '5d38c87bc10eae534423227b68550e0995936b544b4877754763c7117b88befd',
         'fa5ec2bf6a59941fee52b1454778863e859c6106d2825164a517d0ebb95811df'),
        (4, 'kaname._authority_metadata_user_exports_v1(oid,boolean)',
         '50cdae2ec11590fe3c226ae6772b39028a0604f063042d6afb4ffff455c29f0d',
         '9cf7619b9a5cb2f0d01ae6fb2fcb0f01917a50d113e129a06757c94fbad5f2c0'),
        (5, 'kaname.authority_metadata_service_account_access_label_ready_v1()',
         'db9cd20cd53482a750036d5a01f3738fc2d4f33b006ec86930318b358ee713f3',
         '5afe451ebefe3096d94ac477b28cccbab11660f34750b0b2c962eb9381f2135c'),
        (6, 'kaname.authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'dbf45eb76aa0538ded3e21808a3aa846dbd6fab76e2c111684a073323c843bbc',
         '93bcbab82535fc2aebdc49c7a5f2e91e3c22a6b5324fe287446c262b1f7c7bad')
    ) AS patches(step, signature, from_sha, to_sha) ORDER BY step LOOP
        fn := patch.signature::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
        WHERE p.oid=fn AND n.nspowner=current_user::regrole AND p.proowner=n.nspowner
          AND p.prokind='f' AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
          AND p.prosecdef=(patch.step IN (1,2,3,5))
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex')
            IS DISTINCT FROM patch.from_sha THEN
            RAISE EXCEPTION 'Unexpected authority function before ACL migration: %', fn USING ERRCODE='55000';
        END IF;

        updated := original;
        IF patch.step <= 2 THEN
            updated := pg_catalog.replace(updated, 'aclexplode(COALESCE(p.proacl, pg_catalog.acldefault(''f'', p.proowner)))',
                'aclexplode(p.proacl)');
        ELSE
            FOR idx IN 1..cardinality(previous) LOOP
                updated := pg_catalog.replace(updated, previous[idx], replacement[idx]);
            END LOOP;
        END IF;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex')
            IS DISTINCT FROM patch.to_sha OR strpos(definition, original)=0 THEN
            RAISE EXCEPTION 'Unexpected authority function edit: %', fn USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition, original, updated);
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole)
            IS DISTINCT FROM patch.to_sha THEN
            RAISE EXCEPTION 'Unexpected authority function after ACL migration: %', fn USING ERRCODE='55000';
        END IF;
        previous := array_append(previous, patch.from_sha);
        replacement := array_append(replacement, patch.to_sha);
    END LOOP;

    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Authority storage or effective function privileges differ' USING ERRCODE='55000';
    END IF;
END
$function_acl$;
-- +goose StatementEnd
