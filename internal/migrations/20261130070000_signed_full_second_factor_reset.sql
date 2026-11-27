-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SET LOCAL check_function_bodies = on;

ALTER TABLE kaname.operations ADD COLUMN second_factor_reset_full_pin jsonb,
    ADD CONSTRAINT operations_second_factor_reset_full_pin_check CHECK (second_factor_reset_full_pin IS NULL OR
        (signed_second_factor_reset AND jsonb_typeof(second_factor_reset_full_pin)='array'));

-- A pending FULL command keeps the generation that admitted it. Its final
-- receipt still uses the same custody guard as Gen1.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_reset_second_factor_full_pin_guard_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE proof jsonb;
BEGIN
    IF NEW.second_factor_reset_full_pin IS DISTINCT FROM OLD.second_factor_reset_full_pin THEN
        RAISE EXCEPTION 'full reset generation is immutable' USING ERRCODE='42501',CONSTRAINT='reset_second_factor_full_pin';
    END IF;
    IF NEW.second_factor_reset_audit_id IS NOT NULL THEN
        PERFORM kaname.authority_protocol_require_owner();
        proof:=kaname.authority_protocol_attestation();
        IF proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'kind' IS DISTINCT FROM 'identity'
           OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'purpose' IS DISTINCT FROM 'participant'
           OR OLD.second_factor_reset_full_pin->>0 IS DISTINCT FROM proof->>'model_id'
           OR OLD.second_factor_reset_full_pin->>1 IS DISTINCT FROM proof->>'catalog_id'
           OR OLD.second_factor_reset_full_pin->>2 IS DISTINCT FROM proof->>'projector_version' THEN
            RAISE EXCEPTION 'full reset requires its full generation' USING ERRCODE='42501',CONSTRAINT='reset_second_factor_full_pin';
        END IF;
    END IF;
    RETURN NEW;
END;
$guard$;
-- +goose StatementEnd
CREATE TRIGGER full_second_factor_reset_pin BEFORE UPDATE ON kaname.operations FOR EACH ROW
    WHEN (OLD.second_factor_reset_full_pin IS NOT NULL OR NEW.second_factor_reset_full_pin IS NOT NULL)
    EXECUTE FUNCTION kaname._authority_reset_second_factor_full_pin_guard_v1();
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER full_second_factor_reset_pin;

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_reset_second_factor_full_exports_v1() RETURNS regprocedure[]
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $exports$
SELECT ARRAY[
    to_regprocedure('kaname.authority_reset_second_factor_full_ready_v1(oid,text,text,text,text,bigint,text)'),
    to_regprocedure('kaname.authority_reset_second_factor_full_create_v1(oid,text,text,text,text,text,text,text,bytea,text,text,text,timestamptz,bigint,text)'),
    to_regprocedure('kaname.authority_reset_second_factor_full_apply_v1(oid,text,text,text,text,text,text,bytea,text,text,text,timestamptz,text,text,bytea,bigint,text)')
];
$exports$;

CREATE FUNCTION kaname.authority_reset_second_factor_full_ready_v1(
    p_runtime oid,p_login text,p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE executor oid:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
BEGIN
    RETURN executor IS NOT NULL AND NOT pg_is_in_recovery()
       AND kaname.authority_role_actor_pair_ready_v1(p_runtime,p_login) IS TRUE
       AND kaname.authority_full_contract_validate_v3(p_model,p_catalog,p_projector) IS TRUE
       AND p_revision>=0 AND p_digest IS NOT DISTINCT FROM (CASE WHEN p_revision=0 THEN '' ELSE 'sha256:'||p_model END)
       AND coalesce((SELECT (p.revision,p.digest,p.catalog_id)=(p_revision,p_digest,p_catalog)
                    FROM ONLY kaname.publication_model_revision p ORDER BY p.revision DESC LIMIT 1),p_revision=0)
       AND (p_revision=0 OR EXISTS(SELECT FROM ONLY kaname.authority_publication_activation a
                                   WHERE a.singleton AND a.revision=p_revision AND NOT a.manual_hold))
       AND NOT EXISTS (SELECT FROM unnest(kaname._authority_reset_second_factor_full_exports_v1()) f(oid)
            LEFT JOIN pg_catalog.pg_proc p ON p.oid=f.oid WHERE p.oid IS NULL OR p.proowner<>current_user::regrole OR NOT p.prosecdef
            OR NOT has_function_privilege(executor,p.oid,'EXECUTE')
            OR EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) acl
                WHERE acl.grantee<>p.proowner AND (acl.grantee<>executor OR acl.grantor<>p.proowner OR acl.is_grantable)));
END;
$ready$;

CREATE FUNCTION kaname._authority_reset_second_factor_full_enter_v1(
    p_runtime oid,p_login text,p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text
) RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $enter$
BEGIN
    IF kaname.authority_reset_second_factor_full_ready_v1(p_runtime,p_login,p_model,p_catalog,p_projector,p_revision,p_digest) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'full reset executor is unavailable for this generation' USING ERRCODE='P1036';
    END IF;
    PERFORM kaname.authority_protocol_enter_typed_v3('global',ARRAY[]::text[],'[]'::jsonb,
        'identity',p_model,p_catalog,p_projector,'participant');
    LOCK TABLE kaname.publication_model_revision,kaname.authority_publication_activation IN SHARE MODE;
    IF kaname.authority_reset_second_factor_full_ready_v1(p_runtime,p_login,p_model,p_catalog,p_projector,p_revision,p_digest) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'full reset generation changed under admission' USING ERRCODE='P1036';
    END IF;
    RETURN (kaname.authority_protocol_attestation()->>'nonce')::uuid;
END;
$enter$;
-- +goose StatementEnd

-- Reuse the staged custody program with the FULL entry and saved generation.
-- +goose StatementBegin
DO $program$
DECLARE item record; body text; edit jsonb; anchor text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_reset_second_factor_staged_prepare_v1(uuid,text,text,text,text,bytea,bigint,text,text)',
         '21ff8922f5bdb12bc0b56ce78f33b5e74dfad5a5b07051e41613832424a50343',
         '_authority_reset_second_factor_full_prepare_v1(p_nonce uuid,p_actor_type text,p_actor_id text,p_user text,p_op text,p_metadata bytea,p_revision bigint,p_digest text,p_audit text)',
         'timestamptz','INVOKER',$edits$[
           ["c.required_contract=1","c.required_contract=2"],
           ["o.id=p_op AND o.signed_second_factor_reset","o.id=p_op AND o.second_factor_reset_full_pin=jsonb_build_array(proof->>'model_id',proof->>'catalog_id',proof->>'projector_version',p_revision,p_digest) AND o.signed_second_factor_reset"]
         ]$edits$::jsonb),
        ('_authority_reset_second_factor_staged_effect_v1(uuid,text,text,text,text,bytea,bigint,text,text,timestamptz,text,text,bytea)',
         '7eb47a15a1d01ef07811ed90d273a03e3bca9980f7126fa1e1b199c89b4d9d94',
         '_authority_reset_second_factor_full_effect_v1(p_nonce uuid,p_actor_type text,p_actor_id text,p_user text,p_op text,p_metadata bytea,p_revision bigint,p_digest text,p_audit text,p_created_at timestamptz,p_user_xmin text,p_user_ctid text,p_response bytea)',
         'timestamptz','INVOKER',$edits$[
           ["kaname._authority_reset_second_factor_staged_prepare_v1(","kaname._authority_reset_second_factor_full_prepare_v1("]
         ]$edits$::jsonb),
        ('authority_reset_second_factor_staged_create_v1(oid,text,text,text,text,text,text,text,bytea,text,text,text,timestamptz)',
         '2df41e5a6fc82d6353d1f6fee520a58290e6c02cd43301669e4214f11ed239ac',
         'authority_reset_second_factor_full_create_v1(p_runtime oid,p_login text,p_model text,p_catalog text,p_projector text,p_user text,p_account text,p_op text,p_metadata bytea,p_actor_type text,p_actor_id text,p_display_name text,p_created_at timestamptz,p_revision bigint,p_digest text)',
         'void','DEFINER',$edits$[
           ["kaname._authority_reset_second_factor_staged_enter_v1(p_runtime,p_login,p_model,p_catalog,p_projector)","kaname._authority_reset_second_factor_full_enter_v1(p_runtime,p_login,p_model,p_catalog,p_projector,p_revision,p_digest)"],
           ["principal_display_name,signed_second_factor_reset)","principal_display_name,signed_second_factor_reset,second_factor_reset_full_pin)"],
           ["p_actor_id,p_display_name,true","p_actor_id,p_display_name,true,jsonb_build_array(p_model,p_catalog,p_projector,p_revision,p_digest)"]
         ]$edits$::jsonb)
    ) p(signature,digest,program,return_type,security_mode,edits) LOOP
        SELECT p.prosrc INTO STRICT body FROM pg_catalog.pg_proc p WHERE p.oid=('kaname.'||item.signature)::regprocedure;
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.digest THEN
            RAISE EXCEPTION 'full reset predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            anchor:=edit->>0;
            IF length(body)-length(replace(body,anchor,''))<>length(anchor) THEN
                RAISE EXCEPTION 'full reset predecessor shape differs: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,anchor,edit->>1);
        END LOOP;
        EXECUTE format('CREATE FUNCTION kaname.%s RETURNS %s LANGUAGE plpgsql VOLATILE SECURITY %s SET search_path=pg_catalog,pg_temp AS %L',
            item.program,item.return_type,item.security_mode,body);
    END LOOP;
END;
$program$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_reset_second_factor_full_apply_v1(
    p_runtime oid,p_login text,p_model text,p_catalog text,p_projector text,
    p_user text,p_op text,p_metadata bytea,p_actor_type text,p_actor_id text,p_audit text,p_created_at timestamptz,
    p_user_xmin text,p_user_ctid text,p_response bytea,p_revision bigint,p_digest text
) RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE nonce uuid;
BEGIN
    nonce:=kaname._authority_reset_second_factor_full_enter_v1(p_runtime,p_login,p_model,p_catalog,p_projector,p_revision,p_digest);
    RETURN kaname._authority_reset_second_factor_full_effect_v1(nonce,p_actor_type,p_actor_id,p_user,p_op,p_metadata,
        p_revision,p_digest,p_audit,p_created_at,p_user_xmin,p_user_ctid,p_response);
END;
$apply$;

CREATE FUNCTION kaname.authority_reset_second_factor_full_install_v1(p_runtime regrole,p_executor regrole,p_enable boolean)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE seat name; fn regprocedure; grantee record;
BEGIN
    PERFORM kaname.authority_protocol_drain();
    SELECT e.role_name INTO seat FROM ONLY kaname.authority_role_actor_login e
        JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(e.role_oid,e.role_name)
        WHERE e.singleton AND e.runtime_oid=p_runtime::oid AND e.role_oid=p_executor::oid AND e.runtime_oid<>e.role_oid
          AND kaname._authority_role_actor_ordinary_login_v1(e.runtime_oid) AND kaname._authority_role_actor_ordinary_login_v1(e.role_oid)
          AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=e.role_oid);
    IF p_enable IS NULL OR (p_enable AND (seat IS NULL OR NOT EXISTS (SELECT FROM ONLY kaname.authority_writer_contract c
          WHERE c.singleton AND c.required_contract=2 AND c.staged_contract=2))) THEN
        RAISE EXCEPTION 'full reset installation requires its full executor' USING ERRCODE='42501';
    END IF;
    FOREACH fn IN ARRAY kaname._authority_reset_second_factor_full_exports_v1() LOOP
        IF fn IS NULL THEN RAISE EXCEPTION 'full reset export is absent' USING ERRCODE='55000'; END IF;
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
        IF p_enable THEN EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,seat); END IF;
    END LOOP;
END;
$install$;

DO $private$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY kaname._authority_reset_second_factor_full_exports_v1() || ARRAY[
        'kaname._authority_reset_second_factor_full_exports_v1()'::regprocedure,
        'kaname._authority_reset_second_factor_full_pin_guard_v1()'::regprocedure,
        'kaname._authority_reset_second_factor_full_prepare_v1(uuid,text,text,text,text,bytea,bigint,text,text)'::regprocedure,
        'kaname._authority_reset_second_factor_full_effect_v1(uuid,text,text,text,text,bytea,bigint,text,text,timestamptz,text,text,bytea)'::regprocedure,
        'kaname._authority_reset_second_factor_full_enter_v1(oid,text,text,text,text,bigint,text)'::regprocedure,
        'kaname.authority_reset_second_factor_full_install_v1(regrole,regrole,boolean)'::regprocedure
    ] LOOP
        IF fn IS NULL THEN RAISE EXCEPTION 'full reset export is absent' USING ERRCODE='55000'; END IF;
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
-- +goose StatementBegin
DO $pending$
BEGIN
    LOCK TABLE kaname.operations IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT FROM ONLY kaname.operations WHERE second_factor_reset_full_pin IS NOT NULL AND NOT done) THEN
        RAISE EXCEPTION 'complete or cancel full resets before downgrade' USING ERRCODE='55000';
    END IF;
END;
$pending$;
-- +goose StatementEnd
DROP FUNCTION kaname.authority_reset_second_factor_full_install_v1(regrole,regrole,boolean);
DROP FUNCTION kaname.authority_reset_second_factor_full_apply_v1(oid,text,text,text,text,text,text,bytea,text,text,text,timestamptz,text,text,bytea,bigint,text);
DROP FUNCTION kaname.authority_reset_second_factor_full_create_v1(oid,text,text,text,text,text,text,text,bytea,text,text,text,timestamptz,bigint,text);
DROP FUNCTION kaname._authority_reset_second_factor_full_enter_v1(oid,text,text,text,text,bigint,text);
DROP FUNCTION kaname.authority_reset_second_factor_full_ready_v1(oid,text,text,text,text,bigint,text);
DROP FUNCTION kaname._authority_reset_second_factor_full_exports_v1();
DROP FUNCTION kaname._authority_reset_second_factor_full_effect_v1(uuid,text,text,text,text,bytea,bigint,text,text,timestamptz,text,text,bytea);
DROP FUNCTION kaname._authority_reset_second_factor_full_prepare_v1(uuid,text,text,text,text,bytea,bigint,text,text);
DROP TRIGGER full_second_factor_reset_pin ON kaname.operations;
DROP FUNCTION kaname._authority_reset_second_factor_full_pin_guard_v1();
ALTER TABLE kaname.operations DROP COLUMN second_factor_reset_full_pin;
