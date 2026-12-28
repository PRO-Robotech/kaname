-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md (S05, S06)
-- v1 takes the shared authority root before the address. A waiting GLOBAL
-- writer then prevents a duplicate from reaching its actual conflict. v2
-- first queues on the registration coordinates, in a separate namespace.
-- It retains v1's full lock sequence, including the late identity keys.
-- Reusing the old keys before the root would invert the mixed-version order.
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $registration_order$
DECLARE
    change record;
    source record;
    installed regprocedure;
    actor record;
    body text;
    args text;
BEGIN
    FOR change IN SELECT * FROM (VALUES
        (1,'kaname._authority_parallel_registration_protocol_v1(text,text[],jsonb,text,text,text,text,integer,text,integer)',
         '_authority_parallel_registration_protocol_v2',
         '8a510e136d82b572ae05058a78615376074b45a8d1f469c0e98b57d463b58d82',
         '57797caa78b38f24dfc7a4674569bd6eacd4d5427cc61ffd2cad67828b583b55',
         $before$ PERFORM pg_advisory_xact_lock_shared(1262569283,0);$before$,
         $after$ -- Rollback must see entrants that are still in the identity queue.
 -- This shared key never serializes two registration writers.
 IF NOT pg_try_advisory_xact_lock_shared(1262569344,0) THEN
  RAISE EXCEPTION 'registration protocol is changing' USING ERRCODE='55P03';
 END IF;
 IF to_regprocedure('kaname.authority_parallel_registration_enter_v2(text,text,text,text,text,text,integer)') IS NULL THEN
  RAISE EXCEPTION 'registration protocol was removed' USING ERRCODE='42883';
 END IF;
 -- Wait for a conflicting registration before joining the shared root.
 -- The old key set remains later in the transaction for v1 callers.
 FOR k IN SELECT DISTINCT hashtext(v) FROM unnest(p_identity) v ORDER BY 1 LOOP
  PERFORM pg_advisory_xact_lock(1262569343,k);
 END LOOP;
 PERFORM pg_advisory_xact_lock_shared(1262569283,0);$after$),
        (2,'kaname._authority_parallel_registration_consumer_v1(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer)',
         '_authority_parallel_registration_consumer_v2',
         '1295f6d0f9ddedbc714f99f3b30bebaebf7b6efd047f6d7a04f5b93fa7c65b69',
         '7cc7189b9224797faf8bc8e0330da32b667b7602c30991437ebe5639e757c74b',
         $before$at_time:=kaname._authority_parallel_registration_protocol_v1(p_mode,p_accounts,p_refs,p_kind,p_model,p_catalog,p_projector,1,p_purpose,p_contract);$before$,
         $after$at_time:=kaname._authority_parallel_registration_protocol_v2(p_mode,p_accounts,p_refs,p_kind,p_model,p_catalog,p_projector,1,p_purpose,p_contract,p_identity);$after$),
        (3,'kaname.authority_parallel_registration_enter_v1(text,text,text,text,text,text,integer)',
         'authority_parallel_registration_enter_v2',
         '85010d2ea3a419568d5cb11d342d70a6a5843e20532ba18849d3cbaf230f9dfa',
         '49322bd353bc67b90a45c5d77f84ed297af36aeb7aa8de5f77a8a4d57788a1cf',
         $before$at_time:=kaname._authority_parallel_registration_consumer_v1('registration',ARRAY[]::text[],'[]'::jsonb,
        'identity',p_model,p_catalog,p_projector,'participant','typed',NULL,p_contract);$before$,
         $after$at_time:=kaname._authority_parallel_registration_consumer_v2('registration',ARRAY[]::text[],'[]'::jsonb,
        'identity',p_model,p_catalog,p_projector,'participant','typed',NULL,p_contract,
        ARRAY['email:'||lower(p_email),'user:'||p_user,'subject:'||p_external]);$after$)
    ) AS edits(step,signature,target,expected,result,needle,replacement) ORDER BY step LOOP
        SELECT p.prosrc,pg_get_function_arguments(p.oid) AS args INTO STRICT source
          FROM pg_proc p
         WHERE p.oid=to_regprocedure(change.signature) AND p.proowner=current_user::regrole
           AND p.prosecdef=(change.step=3) AND p.prokind='f' AND p.provolatile='v'
           AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
           AND p.prorettype='timestamptz'::regtype AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql');
        IF encode(sha256(convert_to(source.prosrc,'UTF8')),'hex') IS DISTINCT FROM change.expected THEN
            RAISE EXCEPTION 'registration order predecessor differs at step %',change.step USING ERRCODE='55000';
        END IF;
        body:=replace(source.prosrc,change.needle,change.replacement);
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM change.result THEN
            RAISE EXCEPTION 'registration order definition differs at step %',change.step USING ERRCODE='55000';
        END IF;
        args:=source.args || CASE WHEN change.step=3 THEN '' ELSE ', p_identity text[]' END;
        EXECUTE format('CREATE FUNCTION kaname.%I(%s) RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY %s '
            'SET search_path=pg_catalog,pg_temp AS %L',change.target,args,
            CASE WHEN change.step=3 THEN 'DEFINER' ELSE 'INVOKER' END,body);
        SELECT p.oid::regprocedure INTO STRICT installed
          FROM pg_proc p WHERE p.pronamespace='kaname'::regnamespace AND p.proname=change.target;
        FOR actor IN SELECT DISTINCT g.grantee FROM pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) g
            WHERE p.oid=installed AND g.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',installed,
                CASE WHEN actor.grantee=0 THEN 'PUBLIC' ELSE actor.grantee::regrole::text END);
        END LOOP;
    END LOOP;
END
$registration_order$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION kaname.authority_parallel_registration_enter_v2(text,text,text,text,text,text,integer) TO PUBLIC;

-- +goose Down
-- +goose StatementBegin
DO $registration_order_down$
BEGIN
    IF NOT pg_catalog.pg_try_advisory_xact_lock(1262569344,0)
        OR NOT pg_catalog.pg_try_advisory_xact_lock(1262569283,0) THEN
        RAISE EXCEPTION 'registration authority is busy' USING ERRCODE='55P03';
    END IF;
END
$registration_order_down$;
-- +goose StatementEnd
DROP FUNCTION kaname.authority_parallel_registration_enter_v2(text,text,text,text,text,text,integer);
DROP FUNCTION kaname._authority_parallel_registration_consumer_v2(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer,text[]);
DROP FUNCTION kaname._authority_parallel_registration_protocol_v2(text,text[],jsonb,text,text,text,text,integer,text,integer,text[]);
