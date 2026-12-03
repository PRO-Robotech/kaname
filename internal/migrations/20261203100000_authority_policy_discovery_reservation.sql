-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- See docs/engineering/acceptance/grant-authority-matches-the-whole-effect.md (§8.3).
-- A full policy retry can hold the canonical exclusive global advisory key
-- on its session before opening repeatable-read discovery. The signed writer
-- then takes transaction ownership of the same key before its normal
-- compatibility and population locks. Discovery and both policy comparisons
-- still cover the entire footprint. The reservation carries no attestation.

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $policy_reservation_entry$
DECLARE
    patch record;
    source record;
    body text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'policy reservation predecessor closure differs' USING ERRCODE='55000';
    END IF;
    -- Derive private peers from the exact deployed entry bodies. The old
    -- functions, including their fresh transaction checks, retain their OIDs.
    FOR patch IN SELECT * FROM (VALUES
        (1, 'kaname._authority_protocol_enter_contract_v3(text,text[],jsonb,text,text,text,text,integer,text,integer)',
         '_authority_policy_reserved_protocol_v1',
         '1eae08ffff7b4eb936b224dfa08ed3e49679e968033a8e823e0bd3ef6d9786cf',
         'b06ab656668c97f30fc85acdeccc441ff6c677d4a4bcffe0186c58d177835fca',
         $part$ -- Уже назначенный xid или advisory lock означает слишком поздний вход.
 -- SELECT FOR UPDATE/предыдущие mutations и legacy advisory locks сюда не проходят.
 IF current_setting('transaction_isolation')<>'read committed'
 OR pg_current_xact_id_if_assigned() IS NOT NULL
 OR EXISTS(SELECT 1 FROM pg_catalog.pg_locks WHERE pid=pg_backend_pid() AND (locktype='advisory' OR (locktype='relation' AND mode<>'AccessShareLock'))) THEN
  RAISE EXCEPTION 'authority entry requires a fresh unlocked transaction' USING ERRCODE='25001';
 END IF;$part$,
         $part$ -- Only the already-held canonical exclusive root may precede signed entry.
 -- The ordinary body acquires that same key at transaction level below.
 IF current_setting('transaction_isolation')<>'read committed'
 OR current_setting('transaction_read_only')<>'off'
 OR pg_current_xact_id_if_assigned() IS NOT NULL
 OR p_mode IS DISTINCT FROM 'global' OR p_contract IS DISTINCT FROM 2
 OR NOT coalesce((p_kind='binding' AND p_purpose='decision') OR (p_kind IN ('identity','delegation') AND p_purpose='participant'),false)
 OR (SELECT count(*)=1 AND bool_and((l.locktype='advisory'
       AND l.database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
       AND l.classid=1262569283::oid AND l.objid=0::oid AND l.objsubid=2 AND l.mode='ExclusiveLock' AND l.granted) IS TRUE)
     FROM pg_catalog.pg_locks l
     WHERE l.pid=pg_backend_pid() AND (l.locktype='advisory' OR (l.locktype='relation' AND l.mode<>'AccessShareLock'))) IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'reserved policy entry requires a fresh transaction holding only the global reservation' USING ERRCODE='25001';
 END IF;$part$),
        (2, 'kaname._authority_consumer_enter_contract_v3(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)',
         '_authority_policy_reserved_consumer_v1',
         '7109bc396aeecee56a015a868826ebcf88bc15a050fceacf033b73971ff50aca',
         '1cc224745e70f9d5f594b4037bda6a78e3c9f4f993cc5cf09be5a3bce644ab4a',
         $part$kaname._authority_protocol_enter_contract_v3($part$,
         $part$kaname._authority_policy_reserved_protocol_v1($part$)
    ) AS changes(step, signature, name, before_sha, after_sha, needle, replacement) ORDER BY step
    LOOP
        SELECT p.oid, p.prosrc INTO STRICT source
        FROM pg_catalog.pg_proc p
        WHERE p.oid=pg_catalog.to_regprocedure(patch.signature) AND p.proowner=current_user::regrole
          AND p.prosecdef AND p.provolatile='v' AND p.prokind='f' AND NOT p.proretset
          AND p.prorettype='timestamptz'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(source.prosrc,'UTF8')),'hex') IS DISTINCT FROM patch.before_sha
        OR pg_catalog.length(source.prosrc)-pg_catalog.length(pg_catalog.replace(source.prosrc,patch.needle,'')) <> pg_catalog.length(patch.needle) THEN
            RAISE EXCEPTION 'policy reservation entry source differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        body := pg_catalog.replace(source.prosrc,patch.needle,patch.replacement);
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(body,'UTF8')),'hex') IS DISTINCT FROM patch.after_sha THEN
            RAISE EXCEPTION 'policy reservation entry replacement differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.format('CREATE FUNCTION kaname.%I(%s) RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY INVOKER '
            'SET search_path=pg_catalog,pg_temp AS %L', patch.name, pg_catalog.pg_get_function_arguments(source.oid), body);
    END LOOP;
END;
$policy_reservation_entry$;

CREATE FUNCTION kaname.authority_policy_reserved_enter_v1(p_refs jsonb,p_kind text,p_model text,p_catalog text,p_projector text,p_population jsonb)
RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $reserved$
DECLARE
    invoker oid;
    purpose text;
BEGIN
    CASE p_kind
        WHEN 'binding' THEN purpose := 'decision';
        WHEN 'identity' THEN purpose := 'participant';
        WHEN 'delegation' THEN purpose := 'participant';
        ELSE RAISE EXCEPTION 'invalid reserved policy entry kind' USING ERRCODE='22023';
    END CASE;
    SELECT oid INTO STRICT invoker FROM pg_catalog.pg_roles
    WHERE rolname=coalesce(nullif(current_setting('role'),'none'),session_user);
    IF pg_trigger_depth()<>0 OR NOT has_function_privilege(invoker,
        'kaname.authority_protocol_enter_full_v3(text,text[],jsonb,text,text,text,text,text,jsonb)'::regprocedure,'EXECUTE') THEN
        RAISE EXCEPTION 'reserved policy entry requires full writer entry privilege' USING ERRCODE='42501';
    END IF;
    RETURN kaname._authority_policy_reserved_consumer_v1('global',ARRAY[]::text[],p_refs,p_kind,
        p_model,p_catalog,p_projector,purpose,'full',p_population,2);
END;
$reserved$;

DO $policy_reservation_acl$
DECLARE
    target regprocedure;
    grantee name;
BEGIN
    FOR target IN SELECT unnest(ARRAY[
        'kaname._authority_policy_reserved_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer)'::regprocedure,
        'kaname._authority_policy_reserved_consumer_v1(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)'::regprocedure,
        'kaname.authority_policy_reserved_enter_v1(jsonb,text,text,text,text,jsonb)'::regprocedure])
    LOOP
        EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', target);
        FOR grantee IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a
            JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=target AND a.grantee<>p.proowner
        LOOP
            EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %s FROM %I', target, grantee);
        END LOOP;
    END LOOP;
    FOR grantee IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a
        JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE p.oid='kaname.authority_protocol_enter_full_v3(text,text[],jsonb,text,text,text,text,text,jsonb)'::regprocedure
          AND a.grantee<>p.proowner AND a.grantor=p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable
          AND pg_catalog.has_function_privilege(r.oid,
              'kaname.authority_protocol_enter_typed_v3(text,text[],jsonb,text,text,text,text,text)'::regprocedure,'EXECUTE')
    LOOP
        EXECUTE pg_catalog.format('GRANT EXECUTE ON FUNCTION kaname.authority_policy_reserved_enter_v1(jsonb,text,text,text,text,jsonb) TO %I', grantee);
    END LOOP;
END;
$policy_reservation_acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $policy_reservation_pins$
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
    FOR patch IN SELECT * FROM (VALUES
        (1, 'authority_protocol_grant_runtime(regrole)',
         '13b59035032b92d943940d9cd2951f57f30dd28b0020da03ed99f46dd646d538',
         'b399456d0656c8b76002a6a059cc1374ac67587ff96e44be92268038f4798e35',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$  'authority_protocol_enter_full_v3(text,text[],jsonb,text,text,text,text,text,jsonb)',$part$, $part$  'authority_protocol_enter_full_v3(text,text[],jsonb,text,text,text,text,text,jsonb)',
  'authority_policy_reserved_enter_v1(jsonb,text,text,text,text,jsonb)',$part$))),
        (2, '_authority_crud_storage_v3()',
         'cbfe8075453088bfdea948a10fb7e7d92c35a9b15a2426fb2c6710f4b025798a',
         'c80d052e527ca4d5d35d175b7a98830c290106d48a9b9271a75645a16a24a96f',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$ ('authority_binding_sequence_finalize_v3()',$part$, $part$ ('_authority_policy_reserved_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer)','b06ab656668c97f30fc85acdeccc441ff6c677d4a4bcffe0186c58d177835fca',false,'v',true,'private'),
 ('_authority_policy_reserved_consumer_v1(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)','1cc224745e70f9d5f594b4037bda6a78e3c9f4f993cc5cf09be5a3bce644ab4a',false,'v',true,'private'),
 ('authority_policy_reserved_enter_v1(jsonb,text,text,text,text,jsonb)','217051decdc4f1cebbbc005a54c064aca81bfd2bc3b74a275d1ced3fa7f6bcd9',true,'v',true,'export'),
 ('authority_binding_sequence_finalize_v3()',$part$),
           pg_catalog.jsonb_build_array($part$  ('access_label_rules_valid_v1(jsonb)','boolean',1,ARRAY['p_rules']),$part$, $part$  ('_authority_policy_reserved_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer)','timestamptz',10,ARRAY['p_mode','p_accounts','p_refs','p_kind','p_model','p_catalog','p_projector','p_version','p_purpose','p_contract']),
  ('_authority_policy_reserved_consumer_v1(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)','timestamptz',11,ARRAY['p_mode','p_accounts','p_refs','p_kind','p_model','p_catalog','p_projector','p_purpose','p_consumer','p_population','p_contract']),
  ('authority_policy_reserved_enter_v1(jsonb,text,text,text,text,jsonb)','timestamptz',6,ARRAY['p_refs','p_kind','p_model','p_catalog','p_projector','p_population']),
  ('access_label_rules_valid_v1(jsonb)','boolean',1,ARRAY['p_rules']),$part$),
           pg_catalog.jsonb_build_array($part$  'kaname.authority_resource_ordinary_registration_ready_v1(oid,text)'::regprocedure$part$, $part$  'kaname.authority_resource_ordinary_registration_ready_v1(oid,text)'::regprocedure,
  'kaname._authority_policy_reserved_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer)'::regprocedure,
  'kaname._authority_policy_reserved_consumer_v1(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)'::regprocedure,
  'kaname.authority_policy_reserved_enter_v1(jsonb,text,text,text,text,jsonb)'::regprocedure$part$),
           pg_catalog.jsonb_build_array($part$13b59035032b92d943940d9cd2951f57f30dd28b0020da03ed99f46dd646d538$part$, $part$b399456d0656c8b76002a6a059cc1374ac67587ff96e44be92268038f4798e35$part$))),
        (3, '_authority_full_contract_storage_v3()',
         '2c346abb0ddc974e252dbac37b696f27475da7d9d439981f90fb184c09c47257',
         '09c5a5da2fef4190ed3b96b74bcb637c3d558fe238f1b08aabbe044c3011ec92',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$cbfe8075453088bfdea948a10fb7e7d92c35a9b15a2426fb2c6710f4b025798a$part$, $part$c80d052e527ca4d5d35d175b7a98830c290106d48a9b9271a75645a16a24a96f$part$))),
        (4, 'authority_metadata_service_account_access_label_ready_v1()',
         '7578e0d22e199ac13513221ea41f4b57a76cfb131dd3748007469686f57b6468',
         '7618692cea23c112a0234db43fe7de082ebcd724ede2607206008ad8debf0f98',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$cbfe8075453088bfdea948a10fb7e7d92c35a9b15a2426fb2c6710f4b025798a$part$, $part$c80d052e527ca4d5d35d175b7a98830c290106d48a9b9271a75645a16a24a96f$part$),
           pg_catalog.jsonb_build_array($part$2c346abb0ddc974e252dbac37b696f27475da7d9d439981f90fb184c09c47257$part$, $part$09c5a5da2fef4190ed3b96b74bcb637c3d558fe238f1b08aabbe044c3011ec92$part$))),
        (5, '_authority_metadata_user_exports_v1(oid,boolean)',
         'b1f2b5b2f2a2915ebe3c1e30544d5ca6151f26d336bf6ff23c7fe5ccc40a2a0d',
         '7048e153f4a5df007c53886e5c4389ab679851be663b2d75fe4451465e4fbcce',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$2c346abb0ddc974e252dbac37b696f27475da7d9d439981f90fb184c09c47257$part$, $part$09c5a5da2fef4190ed3b96b74bcb637c3d558fe238f1b08aabbe044c3011ec92$part$))),
        (6, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '71605dc97b426f23b5c57ac521bf2bf3e8729d8636edfd2efc22e0a479b8c83c',
         '0dbb5a83230a1192206cda3662c8b6cbeb242237b7715262e96542fa0db562e9',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$b1f2b5b2f2a2915ebe3c1e30544d5ca6151f26d336bf6ff23c7fe5ccc40a2a0d$part$, $part$7048e153f4a5df007c53886e5c4389ab679851be663b2d75fe4451465e4fbcce$part$)))
    ) AS changes(step, signature, before_sha, after_sha, substitutions)
    ORDER BY CASE WHEN migrating_up THEN step ELSE -step END
    LOOP
        target := ('kaname.' || patch.signature)::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p WHERE p.oid=target AND p.proowner=current_user::regrole;
        expected_sha := CASE WHEN migrating_up THEN patch.before_sha ELSE patch.after_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex') IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'policy reservation predecessor differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        updated := original;
        FOR pair IN SELECT value FROM pg_catalog.jsonb_array_elements(patch.substitutions)
                    WITH ORDINALITY AS e(value, position)
                    ORDER BY CASE WHEN migrating_up THEN position ELSE -position END
        LOOP
            needle := CASE WHEN migrating_up THEN pair->>0 ELSE pair->>1 END;
            replacement := CASE WHEN migrating_up THEN pair->>1 ELSE pair->>0 END;
            IF pg_catalog.length(updated)-pg_catalog.length(pg_catalog.replace(updated,needle,'')) <> pg_catalog.length(needle) THEN
                RAISE EXCEPTION 'policy reservation pin substitution differs for %', patch.signature USING ERRCODE='55000';
            END IF;
            updated := pg_catalog.replace(updated,needle,replacement);
        END LOOP;
        expected_sha := CASE WHEN migrating_up THEN patch.after_sha ELSE patch.before_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM expected_sha
        OR pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,original,'')) <> pg_catalog.length(original) THEN
            RAISE EXCEPTION 'policy reservation replacement differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition,original,updated);
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'policy reservation storage closure differs' USING ERRCODE='55000';
    END IF;
END;
$policy_reservation_pins$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $policy_reservation_pins$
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
    FOR patch IN SELECT * FROM (VALUES
        (1, 'authority_protocol_grant_runtime(regrole)',
         '13b59035032b92d943940d9cd2951f57f30dd28b0020da03ed99f46dd646d538',
         'b399456d0656c8b76002a6a059cc1374ac67587ff96e44be92268038f4798e35',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$  'authority_protocol_enter_full_v3(text,text[],jsonb,text,text,text,text,text,jsonb)',$part$, $part$  'authority_protocol_enter_full_v3(text,text[],jsonb,text,text,text,text,text,jsonb)',
  'authority_policy_reserved_enter_v1(jsonb,text,text,text,text,jsonb)',$part$))),
        (2, '_authority_crud_storage_v3()',
         'cbfe8075453088bfdea948a10fb7e7d92c35a9b15a2426fb2c6710f4b025798a',
         'c80d052e527ca4d5d35d175b7a98830c290106d48a9b9271a75645a16a24a96f',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$ ('authority_binding_sequence_finalize_v3()',$part$, $part$ ('_authority_policy_reserved_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer)','b06ab656668c97f30fc85acdeccc441ff6c677d4a4bcffe0186c58d177835fca',false,'v',true,'private'),
 ('_authority_policy_reserved_consumer_v1(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)','1cc224745e70f9d5f594b4037bda6a78e3c9f4f993cc5cf09be5a3bce644ab4a',false,'v',true,'private'),
 ('authority_policy_reserved_enter_v1(jsonb,text,text,text,text,jsonb)','217051decdc4f1cebbbc005a54c064aca81bfd2bc3b74a275d1ced3fa7f6bcd9',true,'v',true,'export'),
 ('authority_binding_sequence_finalize_v3()',$part$),
           pg_catalog.jsonb_build_array($part$  ('access_label_rules_valid_v1(jsonb)','boolean',1,ARRAY['p_rules']),$part$, $part$  ('_authority_policy_reserved_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer)','timestamptz',10,ARRAY['p_mode','p_accounts','p_refs','p_kind','p_model','p_catalog','p_projector','p_version','p_purpose','p_contract']),
  ('_authority_policy_reserved_consumer_v1(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)','timestamptz',11,ARRAY['p_mode','p_accounts','p_refs','p_kind','p_model','p_catalog','p_projector','p_purpose','p_consumer','p_population','p_contract']),
  ('authority_policy_reserved_enter_v1(jsonb,text,text,text,text,jsonb)','timestamptz',6,ARRAY['p_refs','p_kind','p_model','p_catalog','p_projector','p_population']),
  ('access_label_rules_valid_v1(jsonb)','boolean',1,ARRAY['p_rules']),$part$),
           pg_catalog.jsonb_build_array($part$  'kaname.authority_resource_ordinary_registration_ready_v1(oid,text)'::regprocedure$part$, $part$  'kaname.authority_resource_ordinary_registration_ready_v1(oid,text)'::regprocedure,
  'kaname._authority_policy_reserved_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer)'::regprocedure,
  'kaname._authority_policy_reserved_consumer_v1(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)'::regprocedure,
  'kaname.authority_policy_reserved_enter_v1(jsonb,text,text,text,text,jsonb)'::regprocedure$part$),
           pg_catalog.jsonb_build_array($part$13b59035032b92d943940d9cd2951f57f30dd28b0020da03ed99f46dd646d538$part$, $part$b399456d0656c8b76002a6a059cc1374ac67587ff96e44be92268038f4798e35$part$))),
        (3, '_authority_full_contract_storage_v3()',
         '2c346abb0ddc974e252dbac37b696f27475da7d9d439981f90fb184c09c47257',
         '09c5a5da2fef4190ed3b96b74bcb637c3d558fe238f1b08aabbe044c3011ec92',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$cbfe8075453088bfdea948a10fb7e7d92c35a9b15a2426fb2c6710f4b025798a$part$, $part$c80d052e527ca4d5d35d175b7a98830c290106d48a9b9271a75645a16a24a96f$part$))),
        (4, 'authority_metadata_service_account_access_label_ready_v1()',
         '7578e0d22e199ac13513221ea41f4b57a76cfb131dd3748007469686f57b6468',
         '7618692cea23c112a0234db43fe7de082ebcd724ede2607206008ad8debf0f98',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$cbfe8075453088bfdea948a10fb7e7d92c35a9b15a2426fb2c6710f4b025798a$part$, $part$c80d052e527ca4d5d35d175b7a98830c290106d48a9b9271a75645a16a24a96f$part$),
           pg_catalog.jsonb_build_array($part$2c346abb0ddc974e252dbac37b696f27475da7d9d439981f90fb184c09c47257$part$, $part$09c5a5da2fef4190ed3b96b74bcb637c3d558fe238f1b08aabbe044c3011ec92$part$))),
        (5, '_authority_metadata_user_exports_v1(oid,boolean)',
         'b1f2b5b2f2a2915ebe3c1e30544d5ca6151f26d336bf6ff23c7fe5ccc40a2a0d',
         '7048e153f4a5df007c53886e5c4389ab679851be663b2d75fe4451465e4fbcce',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$2c346abb0ddc974e252dbac37b696f27475da7d9d439981f90fb184c09c47257$part$, $part$09c5a5da2fef4190ed3b96b74bcb637c3d558fe238f1b08aabbe044c3011ec92$part$))),
        (6, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '71605dc97b426f23b5c57ac521bf2bf3e8729d8636edfd2efc22e0a479b8c83c',
         '0dbb5a83230a1192206cda3662c8b6cbeb242237b7715262e96542fa0db562e9',
         pg_catalog.jsonb_build_array(
           pg_catalog.jsonb_build_array($part$b1f2b5b2f2a2915ebe3c1e30544d5ca6151f26d336bf6ff23c7fe5ccc40a2a0d$part$, $part$7048e153f4a5df007c53886e5c4389ab679851be663b2d75fe4451465e4fbcce$part$)))
    ) AS changes(step, signature, before_sha, after_sha, substitutions)
    ORDER BY CASE WHEN migrating_up THEN step ELSE -step END
    LOOP
        target := ('kaname.' || patch.signature)::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p WHERE p.oid=target AND p.proowner=current_user::regrole;
        expected_sha := CASE WHEN migrating_up THEN patch.before_sha ELSE patch.after_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex') IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'policy reservation predecessor differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        updated := original;
        FOR pair IN SELECT value FROM pg_catalog.jsonb_array_elements(patch.substitutions)
                    WITH ORDINALITY AS e(value, position)
                    ORDER BY CASE WHEN migrating_up THEN position ELSE -position END
        LOOP
            needle := CASE WHEN migrating_up THEN pair->>0 ELSE pair->>1 END;
            replacement := CASE WHEN migrating_up THEN pair->>1 ELSE pair->>0 END;
            IF pg_catalog.length(updated)-pg_catalog.length(pg_catalog.replace(updated,needle,'')) <> pg_catalog.length(needle) THEN
                RAISE EXCEPTION 'policy reservation pin substitution differs for %', patch.signature USING ERRCODE='55000';
            END IF;
            updated := pg_catalog.replace(updated,needle,replacement);
        END LOOP;
        expected_sha := CASE WHEN migrating_up THEN patch.after_sha ELSE patch.before_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM expected_sha
        OR pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,original,'')) <> pg_catalog.length(original) THEN
            RAISE EXCEPTION 'policy reservation replacement differs for %', patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition,original,updated);
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'policy reservation storage closure differs' USING ERRCODE='55000';
    END IF;
END;
$policy_reservation_pins$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_policy_reserved_enter_v1(jsonb,text,text,text,text,jsonb);
DROP FUNCTION kaname._authority_policy_reserved_consumer_v1(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer);
DROP FUNCTION kaname._authority_policy_reserved_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer);
