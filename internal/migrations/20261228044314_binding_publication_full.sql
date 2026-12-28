-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-binding-account-create.md (C01, C06)
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- Both typed writer contracts use the same owner-prepared and finalized stage.
-- Its frozen binding, selected program and decision time identify the same
-- derived changes under either contract.
-- +goose StatementBegin
DO $producer$
DECLARE
    producer constant regprocedure := 'kaname._authority_binding_record_publication_delta_v1(text,text[],jsonb,jsonb)'::regprocedure;
    body text;
    definition text;
    replacement text;
    delimiter text;
BEGIN
    SELECT p.prosrc,pg_get_functiondef(p.oid) INTO body,definition
    FROM pg_proc p
    WHERE p.oid=producer AND p.proowner=current_user::regrole
      AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
      AND p.prokind='f' AND NOT p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
      AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
      AND p.prorettype='void'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner);
    IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM 'ffbfdc1b65bb191ffc12242ca98aa35a69765e5b497eb905c32e39be6760426d' THEN
        RAISE EXCEPTION 'unexpected binding publication producer' USING ERRCODE='55000';
    END IF;
    replacement:=replace(body,$old$proof->>'writer_contract' IS DISTINCT FROM '1'$old$,
                              $new$coalesce(proof->>'writer_contract','') NOT IN ('1','2')$new$);
    delimiter:=substring(left(definition,strpos(definition,body)-1) FROM '([$][[:alnum:]_]*[$])$');
    IF delimiter IS NULL OR strpos(definition,delimiter||body||delimiter)=0
       OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM '51be21134ae3495c5f5ceb4697fc5eb82f58b8bac8e5678c4d5ce498444274c5' THEN
        RAISE EXCEPTION 'unexpected binding publication producer replacement' USING ERRCODE='55000';
    END IF;
    EXECUTE replace(definition,delimiter||body||delimiter,quote_literal(replacement));
END;
$producer$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();

-- Restore the exact Gen1 producer required by the preceding migrations.
-- Existing journal rows still attest committed changes and keep their format.
-- +goose StatementBegin
DO $producer$
DECLARE
    producer constant regprocedure := 'kaname._authority_binding_record_publication_delta_v1(text,text[],jsonb,jsonb)'::regprocedure;
    body text;
    definition text;
    replacement text;
    delimiter text;
BEGIN
    SELECT p.prosrc,pg_get_functiondef(p.oid) INTO body,definition
    FROM pg_proc p
    WHERE p.oid=producer AND p.proowner=current_user::regrole
      AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
      AND p.prokind='f' AND NOT p.prosecdef AND p.provolatile='v' AND p.proparallel='u'
      AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
      AND p.prorettype='void'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
      AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner);
    IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM '51be21134ae3495c5f5ceb4697fc5eb82f58b8bac8e5678c4d5ce498444274c5' THEN
        RAISE EXCEPTION 'unexpected binding publication producer' USING ERRCODE='55000';
    END IF;
    replacement:=replace(body,$old$coalesce(proof->>'writer_contract','') NOT IN ('1','2')$old$,
                              $new$proof->>'writer_contract' IS DISTINCT FROM '1'$new$);
    delimiter:=substring(left(definition,strpos(definition,body)-1) FROM '([$][[:alnum:]_]*[$])$');
    IF delimiter IS NULL OR strpos(definition,delimiter||body||delimiter)=0
       OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM 'ffbfdc1b65bb191ffc12242ca98aa35a69765e5b497eb905c32e39be6760426d' THEN
        RAISE EXCEPTION 'unexpected binding publication producer replacement' USING ERRCODE='55000';
    END IF;
    EXECUTE replace(definition,delimiter||body||delimiter,quote_literal(replacement));
END;
$producer$;
-- +goose StatementEnd
