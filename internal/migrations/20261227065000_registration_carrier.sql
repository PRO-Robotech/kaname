-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md (S05, S06)
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $carrier$
DECLARE
    item record;
    prior text;
    proposed text;
    placeholder constant text:=$marker$ -- Первый callback видит весь metadata set TX, независимо от порядка OLD/NEW$marker$;
    defer_guard constant text:=$guard$ -- Only a verified fresh registration may leave this set to its final
 -- epoch callback. SET CONSTRAINTS on this trigger must not flush a subset.
 IF to_regclass('pg_temp.kaname_parallel_registration') IS NOT NULL AND
    kaname._authority_parallel_registration_state_v1() IS NOT NULL THEN
  RETURN NULL;
 END IF;
$guard$;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_parallel_registration_state_v1', 'jsonb', '173fee1f46d8bd2b3d790733ebb3f5e61c1cd64356945ee18c4118fe7d86129a', NULL),
        ('_authority_parallel_personal_state_v2', 'jsonb', '4fe8a08e4b26b380058b8bdc5b0e4df4d46de80c66872d5ceaa4964490555c1e', NULL),
        ('authority_policy_carrier_flush', 'trigger', 'a7c37c306eab607cb0946ec362223ac2e7a3aef89eab24adec452287a84c546c', '44d505666892219f81e6982694215597ff8c69b38a251cf8cb7cb0436785b22a'),
        ('_authority_parallel_registration_epoch_flush_v1', 'trigger', '11ebf68f1e3cee2036ea688d39a01892c30e75d3251e185474cfb47846d3eced', '6975f9aba07c3d38dd39eca032208b5ab2916093282eb6da8e73b20db24166f1')
    ) AS expected(fn, result, before_hash, after_hash) LOOP
        SELECT p.prosrc INTO prior FROM pg_catalog.pg_proc p
        WHERE p.oid=to_regprocedure(format('kaname.%I()',item.fn))
          AND p.proowner=current_user::regrole AND p.prosecdef AND p.provolatile='v'
          AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
          AND p.prokind='f' AND p.prorettype=item.result::regtype AND NOT p.proretset
          AND NOT p.proisstrict AND NOT p.proleakproof AND p.proparallel='u'
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                          WHERE a.grantee<>p.proowner);
        IF encode(sha256(convert_to(prior,'UTF8')),'hex') IS DISTINCT FROM item.before_hash THEN
            RAISE EXCEPTION 'registration carrier predecessor differs: %',item.fn USING ERRCODE='55000';
        END IF;
        IF item.after_hash IS NULL THEN CONTINUE; END IF;
        IF item.fn='authority_policy_carrier_flush' THEN
            proposed:=replace(prior,placeholder,defer_guard||placeholder);
        ELSE
            proposed:=$epoch$
DECLARE
    held jsonb;
    roles text[];
    r text;
    coordinate integer;
    prior text:=current_setting('lock_timeout');
    budget interval:=least(NULLIF(prior::interval,interval '0'),interval '250 milliseconds');
    deadline timestamptz;
    remaining integer;
    removed integer;
BEGIN
    held:=kaname._authority_parallel_registration_state_v1();
    IF TG_RELID IS DISTINCT FROM to_regclass('pg_temp.kaname_parallel_registration') OR TG_WHEN<>'AFTER'
       OR TG_LEVEL<>'ROW' OR TG_OP<>'UPDATE' OR NEW.binding_root_bumps<1
       OR OLD.finished OR NOT NEW.finished OR held IS DISTINCT FROM to_jsonb(NEW)
       OR NEW.backend<>pg_backend_pid() OR NEW.transaction_id<>pg_current_xact_id()
       OR jsonb_typeof(NEW.intent) IS DISTINCT FROM 'object'
       OR (NEW.enrolled AND kaname._authority_parallel_personal_state_v2()->>'phase' IS DISTINCT FROM 'completed') THEN
        RAISE EXCEPTION 'parallel registration epoch requires a sealed transaction' USING ERRCODE='42501';
    END IF;

    -- The final deferred event, including when the earlier carrier trigger
    -- ran IMMEDIATE. No other transaction can append to this backend/XID.
    SELECT array_agg(role_id ORDER BY role_id COLLATE "C") INTO roles FROM (
        SELECT role_id FROM ONLY kaname.authority_policy_carrier_pending
        WHERE transaction_id=NEW.transaction_id AND backend_pid=NEW.backend
        ORDER BY role_id COLLATE "C" LIMIT 3
    ) pending;
    IF roles IS DISTINCT FROM ARRAY['rol21232f297a57a5a74','rol72122ce96bfec66e2']::text[] THEN
        RAISE EXCEPTION 'registration carrier pair differs' USING ERRCODE='42501';
    END IF;

    -- Queue only competing finalizers, after business writes and all checks.
    -- One deadline for both coordinates and the final epoch update. A free
    -- key is usable even when the caller allows only a single millisecond.
    deadline:=clock_timestamp()+budget;
    FOR coordinate IN SELECT DISTINCT hashtext(role_id) FROM unnest(roles) AS inputs(role_id) ORDER BY 1 LOOP
        IF NOT pg_try_advisory_xact_lock(1262569345,coordinate) THEN
            remaining:=floor(extract(epoch FROM deadline-clock_timestamp())*1000)::integer;
            IF remaining<1 THEN RAISE EXCEPTION 'carrier revision is busy' USING ERRCODE='40001'; END IF;
            PERFORM set_config('lock_timeout',remaining::text||'ms',true);
            PERFORM pg_advisory_xact_lock(1262569345,coordinate);
        END IF;
    END LOOP;

    -- Other policy writers do not own these advisory keys. Preserve the
    -- physical NOWAIT contract and own the complete pair before either bump.
    FOREACH r IN ARRAY roles LOOP
        PERFORM key FROM ONLY kaname.authority_policy_epoch WHERE key='carriers:role:'||r FOR UPDATE NOWAIT;
        IF NOT FOUND THEN RAISE EXCEPTION 'carrier revision missing' USING ERRCODE='40001'; END IF;
    END LOOP;
    FOREACH r IN ARRAY roles LOOP
        UPDATE ONLY kaname.authority_policy_epoch SET revision=revision+1 WHERE key='carriers:role:'||r;
        IF NOT FOUND THEN RAISE EXCEPTION 'carrier revision missing' USING ERRCODE='40001'; END IF;
    END LOOP;
    DELETE FROM ONLY kaname.authority_policy_carrier_pending
        WHERE transaction_id=NEW.transaction_id AND backend_pid=NEW.backend;
    GET DIAGNOSTICS removed=ROW_COUNT;
    IF removed<>2 THEN RAISE EXCEPTION 'registration carrier pair differs' USING ERRCODE='42501'; END IF;

    remaining:=floor(extract(epoch FROM deadline-clock_timestamp())*1000)::integer;
    IF remaining<1 THEN
        PERFORM scope FROM ONLY kaname.authority_binding_epoch WHERE scope='' FOR NO KEY UPDATE NOWAIT;
    END IF;
    PERFORM set_config('lock_timeout',greatest(remaining,1)::text||'ms',true);
    UPDATE ONLY kaname.authority_binding_epoch SET revision=revision+NEW.binding_root_bumps WHERE scope='';
    IF NOT FOUND THEN RAISE EXCEPTION 'binding root epoch is missing' USING ERRCODE='40001'; END IF;
    PERFORM set_config('lock_timeout',prior,true);
    RETURN NULL;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'carrier revision is busy' USING ERRCODE='40001';
END;
$epoch$;
        END IF;
        IF encode(sha256(convert_to(proposed,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'registration carrier definition differs: %',item.fn USING ERRCODE='55000';
        END IF;
        EXECUTE format('CREATE OR REPLACE FUNCTION kaname.%I() RETURNS trigger '
           'LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L',item.fn,proposed);
    END LOOP;
END;
$carrier$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $carrier$
DECLARE
    item record;
    prior text;
    proposed text;
    placeholder constant text:=$marker$ -- Первый callback видит весь metadata set TX, независимо от порядка OLD/NEW$marker$;
    defer_guard constant text:=$guard$ -- Only a verified fresh registration may leave this set to its final
 -- epoch callback. SET CONSTRAINTS on this trigger must not flush a subset.
 IF to_regclass('pg_temp.kaname_parallel_registration') IS NOT NULL AND
    kaname._authority_parallel_registration_state_v1() IS NOT NULL THEN
  RETURN NULL;
 END IF;
$guard$;
BEGIN
    IF NOT pg_catalog.pg_try_advisory_xact_lock(1262569283,0) THEN
        RAISE EXCEPTION 'registration carrier writer is busy' USING ERRCODE='55P03';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_parallel_registration_state_v1', 'jsonb', '173fee1f46d8bd2b3d790733ebb3f5e61c1cd64356945ee18c4118fe7d86129a', NULL),
        ('_authority_parallel_personal_state_v2', 'jsonb', '4fe8a08e4b26b380058b8bdc5b0e4df4d46de80c66872d5ceaa4964490555c1e', NULL),
        ('authority_policy_carrier_flush', 'trigger', '44d505666892219f81e6982694215597ff8c69b38a251cf8cb7cb0436785b22a', 'a7c37c306eab607cb0946ec362223ac2e7a3aef89eab24adec452287a84c546c'),
        ('_authority_parallel_registration_epoch_flush_v1', 'trigger', '6975f9aba07c3d38dd39eca032208b5ab2916093282eb6da8e73b20db24166f1', '11ebf68f1e3cee2036ea688d39a01892c30e75d3251e185474cfb47846d3eced')
    ) AS expected(fn, result, before_hash, after_hash) LOOP
        SELECT p.prosrc INTO prior FROM pg_catalog.pg_proc p
        WHERE p.oid=to_regprocedure(format('kaname.%I()',item.fn))
          AND p.proowner=current_user::regrole AND p.prosecdef AND p.provolatile='v'
          AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
          AND p.prokind='f' AND p.prorettype=item.result::regtype AND NOT p.proretset
          AND NOT p.proisstrict AND NOT p.proleakproof AND p.proparallel='u'
          AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                          WHERE a.grantee<>p.proowner);
        IF encode(sha256(convert_to(prior,'UTF8')),'hex') IS DISTINCT FROM item.before_hash THEN
            RAISE EXCEPTION 'registration carrier predecessor differs: %',item.fn USING ERRCODE='55000';
        END IF;
        IF item.after_hash IS NULL THEN CONTINUE; END IF;
        IF item.fn='authority_policy_carrier_flush' THEN
            proposed:=replace(prior,defer_guard||placeholder,placeholder);
        ELSE
            proposed:=$epoch$
BEGIN
    IF TG_RELID IS DISTINCT FROM to_regclass('pg_temp.kaname_parallel_registration') OR TG_WHEN<>'AFTER'
       OR TG_LEVEL<>'ROW' OR TG_OP<>'UPDATE' OR NEW.binding_root_bumps<1
       OR kaname._authority_parallel_registration_state_v1()->'finished' IS DISTINCT FROM 'true'::jsonb THEN
        RAISE EXCEPTION 'parallel registration epoch requires a sealed transaction' USING ERRCODE='42501';
    END IF;
    -- The seal is the final SQL operation before COMMIT. Deferred ticket,
    -- quota, and carrier work precede the mandatory root revision update.
    UPDATE ONLY kaname.authority_binding_epoch SET revision=revision+NEW.binding_root_bumps WHERE scope='';
    IF NOT FOUND THEN RAISE EXCEPTION 'binding root epoch is missing' USING ERRCODE='40001'; END IF;
    RETURN NULL;
END;
$epoch$;
        END IF;
        IF encode(sha256(convert_to(proposed,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'registration carrier definition differs: %',item.fn USING ERRCODE='55000';
        END IF;
        EXECUTE format('CREATE OR REPLACE FUNCTION kaname.%I() RETURNS trigger '
           'LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L',item.fn,proposed);
    END LOOP;
END;
$carrier$;
-- +goose StatementEnd
