-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SET LOCAL check_function_bodies = on;

ALTER TABLE kaname.operations
    ADD COLUMN signed_second_factor_reset boolean NOT NULL DEFAULT false,
    ADD COLUMN second_factor_reset_audit_id text;
CREATE UNIQUE INDEX operations_second_factor_reset_audit_once ON kaname.operations(second_factor_reset_audit_id)
    WHERE second_factor_reset_audit_id IS NOT NULL;

-- The operation is the durable custody record. An ordinary reconciler or
-- worker may mark a pending reset interrupted, but success has a receipt
-- supplied by the same transaction as the reset. Audit retention can run later.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_reset_second_factor_custody_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $custody$
BEGIN
    IF TG_OP='TRUNCATE' THEN
        IF EXISTS (SELECT FROM ONLY kaname.operations WHERE signed_second_factor_reset AND NOT done) THEN
            RAISE EXCEPTION 'pending signed resets prevent operation truncation' USING ERRCODE='42501';
        END IF;
        RETURN NULL;
    END IF;
    IF TG_OP='DELETE' THEN
        RAISE EXCEPTION 'pending signed reset cannot be deleted' USING ERRCODE='42501';
    END IF;
    IF TG_OP='INSERT' THEN
        PERFORM kaname.authority_protocol_require_owner();
        IF NOT NEW.signed_second_factor_reset OR NEW.second_factor_reset_audit_id IS NOT NULL OR NEW.done
           OR NEW.user_access_labels OR NEW.metadata_type IS DISTINCT FROM 'type.googleapis.com/kaname.cloud.iam.v1.ResetSecondFactorMetadata'
           OR NEW.resource_id IS NULL OR NEW.metadata_data IS NULL OR NEW.response_type IS NOT NULL OR NEW.response_data IS NOT NULL
           OR NEW.error_code IS NOT NULL OR NEW.error_message IS NOT NULL OR NEW.error_details IS NOT NULL THEN
            RAISE EXCEPTION 'signed reset must start as one pending operation' USING ERRCODE='42501';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.done OR NOT OLD.signed_second_factor_reset OR NOT NEW.signed_second_factor_reset
       OR ROW(NEW.id,NEW.description,NEW.created_at,NEW.created_by,NEW.principal_type,NEW.principal_id,
              NEW.principal_display_name,NEW.account_id,NEW.resource_id,NEW.metadata_type,NEW.metadata_data,NEW.user_access_labels)
          IS DISTINCT FROM ROW(OLD.id,OLD.description,OLD.created_at,OLD.created_by,OLD.principal_type,OLD.principal_id,
              OLD.principal_display_name,OLD.account_id,OLD.resource_id,OLD.metadata_type,OLD.metadata_data,OLD.user_access_labels) THEN
        RAISE EXCEPTION 'signed reset operation identity is immutable' USING ERRCODE='42501';
    END IF;

    IF NEW.second_factor_reset_audit_id IS NOT NULL THEN
        PERFORM kaname.authority_protocol_require_owner();
        IF NOT NEW.done OR NEW.error_code IS NOT NULL OR NEW.error_message IS NOT NULL OR NEW.error_details IS NOT NULL
           OR NEW.response_type IS DISTINCT FROM 'type.googleapis.com/kaname.cloud.iam.v1.User'
           OR coalesce(octet_length(NEW.response_data),0)=0
           OR NOT EXISTS (SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=NEW.second_factor_reset_audit_id
                AND a.xmin=pg_current_xact_id()::xid AND a.created_at=NEW.modified_at
                AND a.event_type='iam.user.second_factor_reset' AND a.tenant_account_id IS NOT DISTINCT FROM NEW.account_id
                AND a.event_payload=jsonb_build_object('actor',NEW.principal_id,'user_id',NEW.resource_id,'reason','second-factor-reset'))
           OR NOT EXISTS (SELECT FROM ONLY kaname.user_token_revocations c WHERE c.user_id=NEW.resource_id AND c.revoke_before>=NEW.modified_at)
           OR NOT EXISTS (SELECT FROM ONLY kaname.minted_token_revocations c WHERE c.subject=NEW.resource_id AND c.revoke_before>=NEW.modified_at)
           OR EXISTS (SELECT FROM ONLY kaname.user_login_methods m WHERE m.user_id=NEW.resource_id AND m.kind IN ('totp','lookup_secret')) THEN
            RAISE EXCEPTION 'signed reset success lacks its atomic effect' USING ERRCODE='42501';
        END IF;
    ELSIF NEW.done AND NEW.error_code IS NULL THEN
        IF EXISTS (SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_roles r ON r.oid=c.relowner
                   WHERE c.oid='kaname.authority_writer_protocol'::regclass AND r.rolname=current_user) THEN
            RAISE EXCEPTION 'owner terminal reset requires its effect receipt'
                USING ERRCODE='42501',CONSTRAINT='reset_second_factor_custody';
        END IF;
        -- An older sweeper can still try to derive success from the User.
        NEW.error_code := 13;
        NEW.error_message := 'operation interrupted before completion';
        NEW.error_details := NULL;
        NEW.response_type := NULL;
        NEW.response_data := NULL;
    ELSIF NEW.response_type IS NOT NULL OR NEW.response_data IS NOT NULL
       OR (NEW.done AND NEW.error_code NOT BETWEEN 1 AND 16)
       OR (NOT NEW.done AND (NEW.error_code IS NOT NULL OR NEW.error_message IS NOT NULL OR NEW.error_details IS NOT NULL)) THEN
        RAISE EXCEPTION 'invalid signed reset operation transition' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END;
$custody$;
-- +goose StatementEnd

CREATE TRIGGER signed_second_factor_reset_insert BEFORE INSERT ON kaname.operations FOR EACH ROW
    WHEN (NEW.signed_second_factor_reset OR NEW.second_factor_reset_audit_id IS NOT NULL)
    EXECUTE FUNCTION kaname._authority_reset_second_factor_custody_v1();
CREATE TRIGGER signed_second_factor_reset_update BEFORE UPDATE ON kaname.operations FOR EACH ROW
    WHEN (OLD.signed_second_factor_reset OR NEW.signed_second_factor_reset OR NEW.second_factor_reset_audit_id IS NOT NULL)
    EXECUTE FUNCTION kaname._authority_reset_second_factor_custody_v1();
CREATE TRIGGER signed_second_factor_reset_delete BEFORE DELETE ON kaname.operations FOR EACH ROW
    WHEN (OLD.signed_second_factor_reset AND NOT OLD.done) EXECUTE FUNCTION kaname._authority_reset_second_factor_custody_v1();
CREATE TRIGGER signed_second_factor_reset_truncate BEFORE TRUNCATE ON kaname.operations FOR EACH STATEMENT
    EXECUTE FUNCTION kaname._authority_reset_second_factor_custody_v1();
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER signed_second_factor_reset_insert;
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER signed_second_factor_reset_update;
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER signed_second_factor_reset_delete;
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER signed_second_factor_reset_truncate;

-- The staged program uses the exact owner effect with a different invoker
-- proof and a required custody row. The published and static FULL owner paths
-- keep their own independently verified entry points.
-- +goose StatementBegin
DO $program$
DECLARE
    item record;
    body text;
    edit jsonb;
    anchor text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_reset_second_factor_effect_prepare_v1(uuid,text,text,text,text,bytea,bigint,text,text)',
         '29ad29cf4693b0e452eecda277fb9f9dff001a7ca5febab7b75a5944baceff7b',
         '_authority_reset_second_factor_staged_prepare_v1(p_nonce uuid,p_actor_type text,p_actor_id text,p_user text,p_op text,p_metadata bytea,p_revision bigint,p_digest text,p_audit text)',
         $edits$[
           ["session_user IS DISTINCT FROM current_user","kaname._authority_role_actor_login_current_v1() IS NULL"],
           ["(SELECT oid::text FROM pg_catalog.pg_roles WHERE rolname=current_user)","kaname._authority_role_actor_login_current_v1()->>'invoker_oid'"],
           ["c.required_contract IN (1,2)","c.required_contract=1"],
           ["o.id=p_op AND NOT o.done","o.id=p_op AND o.signed_second_factor_reset AND o.second_factor_reset_audit_id IS NULL AND NOT o.done"]
         ]$edits$::jsonb),
        ('_authority_reset_second_factor_effect_v1(uuid,text,text,text,text,bytea,bigint,text,text,timestamptz,text,text,bytea)',
         '695b4ee69a6d1d3b47a20f4873073fd36e1c4bb658f1c07f49ea33b4eb3b5942',
         '_authority_reset_second_factor_staged_effect_v1(p_nonce uuid,p_actor_type text,p_actor_id text,p_user text,p_op text,p_metadata bytea,p_revision bigint,p_digest text,p_audit text,p_created_at timestamptz,p_user_xmin text,p_user_ctid text,p_response bytea)',
         $edits$[
           ["kaname._authority_reset_second_factor_effect_prepare_v1(","kaname._authority_reset_second_factor_staged_prepare_v1("],
           ["SET done=true,modified_at=decision_at,","SET done=true,modified_at=decision_at,second_factor_reset_audit_id=p_audit,"],
           ["o.id=p_op AND NOT o.done","o.id=p_op AND o.signed_second_factor_reset AND o.second_factor_reset_audit_id IS NULL AND NOT o.done"]
         ]$edits$::jsonb)
    ) p(signature,digest,program,edits) LOOP
        SELECT p.prosrc INTO STRICT body FROM pg_catalog.pg_proc p WHERE p.oid=('kaname.'||item.signature)::regprocedure;
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.digest THEN
            RAISE EXCEPTION 'staged reset predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            anchor:=edit->>0;
            IF length(body)-length(replace(body,anchor,''))<>length(anchor) THEN
                RAISE EXCEPTION 'staged reset predecessor shape differs: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,anchor,edit->>1);
        END LOOP;
        EXECUTE format('CREATE FUNCTION kaname.%s RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS %L',item.program,body);
    END LOOP;
END;
$program$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_reset_second_factor_staged_exports_v1() RETURNS regprocedure[]
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $exports$
SELECT ARRAY[
    to_regprocedure('kaname.authority_reset_second_factor_staged_ready_v1(oid,text,text,text,text)'),
    to_regprocedure('kaname.authority_reset_second_factor_staged_create_v1(oid,text,text,text,text,text,text,text,bytea,text,text,text,timestamptz)'),
    to_regprocedure('kaname.authority_reset_second_factor_staged_apply_v1(oid,text,text,text,text,text,text,bytea,text,text,text,timestamptz,text,text,bytea)')
];
$exports$;

CREATE FUNCTION kaname.authority_reset_second_factor_staged_ready_v1(
    p_runtime oid,p_login text,p_model text,p_catalog text,p_projector text
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE executor oid:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
BEGIN
    RETURN executor IS NOT NULL AND NOT pg_is_in_recovery()
       AND kaname.authority_role_actor_pair_ready_v1(p_runtime,p_login) IS TRUE
       AND NOT EXISTS (SELECT FROM ONLY kaname.publication_model_revision)
       AND EXISTS (SELECT FROM ONLY kaname.authority_writer_contract c
            CROSS JOIN ONLY kaname.authority_writer_protocol w CROSS JOIN ONLY kaname.authority_semantic_identity a
            CROSS JOIN ONLY kaname.authority_bundle_handoff b
            WHERE c.singleton AND w.singleton AND a.singleton AND b.singleton AND c.required_contract=1 AND c.staged_contract=1
              AND w.protocol_version=1 AND a.protocol_version=1
              AND ((w.enforcement='compatibility' AND a.phase='prepared') OR (w.enforcement='strict' AND a.phase='active'))
              AND (a.model_id,a.catalog_id,a.projector_version)=(p_model,p_catalog,p_projector)
              AND (b.model_id,b.catalog_id,b.projector_version)=(p_model,p_catalog,p_projector))
       AND NOT EXISTS (SELECT FROM unnest(kaname._authority_reset_second_factor_staged_exports_v1()) f(oid)
            LEFT JOIN pg_catalog.pg_proc p ON p.oid=f.oid WHERE p.oid IS NULL OR p.proowner<>current_user::regrole OR NOT p.prosecdef
            OR NOT has_function_privilege(executor,p.oid,'EXECUTE')
            OR EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) acl
                WHERE acl.grantee<>p.proowner AND (acl.grantee<>executor OR acl.grantor<>p.proowner OR acl.is_grantable)));
END;
$ready$;

CREATE FUNCTION kaname._authority_reset_second_factor_staged_enter_v1(
    p_runtime oid,p_login text,p_model text,p_catalog text,p_projector text
) RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $enter$
BEGIN
    IF kaname.authority_reset_second_factor_staged_ready_v1(p_runtime,p_login,p_model,p_catalog,p_projector) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'staged reset executor is unavailable' USING ERRCODE='P1036';
    END IF;
    PERFORM kaname.authority_protocol_enter_typed_v2('global',ARRAY[]::text[],'[]'::jsonb,
        'identity',p_model,p_catalog,p_projector,'participant');
    IF kaname.authority_reset_second_factor_staged_ready_v1(p_runtime,p_login,p_model,p_catalog,p_projector) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'staged reset executor changed' USING ERRCODE='P1036';
    END IF;
    RETURN (kaname.authority_protocol_attestation()->>'nonce')::uuid;
END;
$enter$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_reset_second_factor_staged_create_v1(
    p_runtime oid,p_login text,p_model text,p_catalog text,p_projector text,
    p_user text,p_account text,p_op text,p_metadata bytea,p_actor_type text,p_actor_id text,p_display_name text,p_created_at timestamptz
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $create$
BEGIN
    PERFORM kaname._authority_reset_second_factor_staged_enter_v1(p_runtime,p_login,p_model,p_catalog,p_projector);
    IF coalesce(p_user,'') COLLATE "C" !~ '^usr[a-zA-Z0-9_-]{1,61}$'
       OR coalesce(p_op,'') COLLATE "C" !~ '^iop[0-9a-hjkmnp-tv-z]{17}$'
       OR coalesce(octet_length(p_metadata),0) NOT BETWEEN 1 AND 1024 OR p_created_at IS NULL OR NOT isfinite(p_created_at)
       OR coalesce(p_actor_type,'') NOT IN ('user','service_account') OR coalesce(octet_length(p_actor_id),0) NOT BETWEEN 1 AND 64
       OR p_actor_id ~ '[:#*[:space:][:cntrl:]]' OR p_display_name IS NULL THEN
        RAISE EXCEPTION 'invalid staged reset operation' USING ERRCODE='22023';
    END IF;
    IF NOT EXISTS (SELECT FROM ONLY kaname.cluster_admin_grants g JOIN ONLY kaname.relation_fact f
        ON f.object_type='cluster' AND f.object_id=g.cluster_id AND f.relation='system_admin'
        AND f.subject=g.subject_type||':'||g.subject_id AND f.condition_name='' AND f.condition_params='{}'::jsonb
        WHERE g.cluster_id='cluster_root' AND g.subject_type=p_actor_type AND g.subject_id=p_actor_id
          AND (g.granted_until IS NULL OR g.granted_until>clock_timestamp()))
       OR (p_actor_type='user' AND NOT EXISTS (SELECT FROM ONLY kaname.users WHERE id=p_actor_id AND invite_status='ACTIVE'))
       OR (p_actor_type='service_account' AND NOT EXISTS (SELECT FROM ONLY kaname.service_accounts WHERE id=p_actor_id AND enabled)) THEN
        RAISE EXCEPTION 'staged reset actor lacks platform authority' USING ERRCODE='42501',CONSTRAINT='reset_second_factor_actor';
    END IF;
    INSERT INTO kaname.operations(id,description,created_at,created_by,modified_at,metadata_type,metadata_data,
        resource_id,account_id,principal_type,principal_id,principal_display_name,signed_second_factor_reset)
    SELECT p_op,'Reset second factor of user '||u.id,p_created_at,p_actor_id,p_created_at,
        'type.googleapis.com/kaname.cloud.iam.v1.ResetSecondFactorMetadata',p_metadata,
        u.id,nullif(u.account_id,''),p_actor_type,p_actor_id,p_display_name,true
    FROM ONLY kaname.users u WHERE u.id=p_user AND nullif(u.account_id,'') IS NOT DISTINCT FROM nullif(p_account,'')
        AND EXISTS (SELECT FROM ONLY kaname.user_login_methods m WHERE m.user_id=u.id AND m.kind='totp' AND m.state='active');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'staged reset target second factor is not enrolled'
            USING ERRCODE='55000',CONSTRAINT='reset_second_factor_not_enrolled';
    END IF;
END;
$create$;

CREATE FUNCTION kaname.authority_reset_second_factor_staged_apply_v1(
    p_runtime oid,p_login text,p_model text,p_catalog text,p_projector text,
    p_user text,p_op text,p_metadata bytea,p_actor_type text,p_actor_id text,p_audit text,p_created_at timestamptz,
    p_user_xmin text,p_user_ctid text,p_response bytea
) RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE nonce uuid;
BEGIN
    nonce:=kaname._authority_reset_second_factor_staged_enter_v1(p_runtime,p_login,p_model,p_catalog,p_projector);
    RETURN kaname._authority_reset_second_factor_staged_effect_v1(nonce,p_actor_type,p_actor_id,p_user,p_op,p_metadata,
        0,'',p_audit,p_created_at,p_user_xmin,p_user_ctid,p_response);
END;
$apply$;

CREATE FUNCTION kaname.authority_reset_second_factor_staged_install_v1(p_runtime regrole,p_executor regrole,p_enable boolean)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE seat name; fn regprocedure; grantee record;
BEGIN
    PERFORM kaname.authority_protocol_drain();
    SELECT e.role_name INTO seat FROM ONLY kaname.authority_role_actor_login e
        JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(e.role_oid,e.role_name)
        WHERE e.singleton AND e.runtime_oid=p_runtime::oid AND e.role_oid=p_executor::oid AND e.runtime_oid<>e.role_oid
          AND kaname._authority_role_actor_ordinary_login_v1(e.runtime_oid)
          AND kaname._authority_role_actor_ordinary_login_v1(e.role_oid)
          AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=e.role_oid);
    IF p_enable IS NULL OR (p_enable AND (seat IS NULL OR kaname.authority_staged_contract_validate_v3() IS DISTINCT FROM true)) THEN
        RAISE EXCEPTION 'staged reset installation requires its Gen1 executor' USING ERRCODE='42501';
    END IF;
    FOREACH fn IN ARRAY kaname._authority_reset_second_factor_staged_exports_v1() LOOP
        IF fn IS NULL THEN RAISE EXCEPTION 'staged reset export is absent' USING ERRCODE='55000'; END IF;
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
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY kaname._authority_reset_second_factor_staged_exports_v1() || ARRAY[
        'kaname._authority_reset_second_factor_staged_exports_v1()'::regprocedure,
        'kaname._authority_reset_second_factor_custody_v1()'::regprocedure,
        'kaname._authority_reset_second_factor_staged_prepare_v1(uuid,text,text,text,text,bytea,bigint,text,text)'::regprocedure,
        'kaname._authority_reset_second_factor_staged_effect_v1(uuid,text,text,text,text,bytea,bigint,text,text,timestamptz,text,text,bytea)'::regprocedure,
        'kaname._authority_reset_second_factor_staged_enter_v1(oid,text,text,text,text)'::regprocedure,
        'kaname.authority_reset_second_factor_staged_install_v1(regrole,regrole,boolean)'::regprocedure
    ] LOOP
        IF fn IS NULL THEN RAISE EXCEPTION 'staged reset export is absent' USING ERRCODE='55000'; END IF;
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
SELECT kaname.authority_protocol_require_owner();
-- +goose StatementBegin
DO $pending$
BEGIN
    LOCK TABLE kaname.operations IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT FROM ONLY kaname.operations WHERE signed_second_factor_reset AND NOT done) THEN
        RAISE EXCEPTION 'complete or cancel signed resets before downgrade' USING ERRCODE='55000';
    END IF;
END;
$pending$;
-- +goose StatementEnd
DROP FUNCTION kaname.authority_reset_second_factor_staged_install_v1(regrole,regrole,boolean);
DROP FUNCTION kaname.authority_reset_second_factor_staged_apply_v1(oid,text,text,text,text,text,text,bytea,text,text,text,timestamptz,text,text,bytea);
DROP FUNCTION kaname.authority_reset_second_factor_staged_create_v1(oid,text,text,text,text,text,text,text,bytea,text,text,text,timestamptz);
DROP FUNCTION kaname._authority_reset_second_factor_staged_enter_v1(oid,text,text,text,text);
DROP FUNCTION kaname.authority_reset_second_factor_staged_ready_v1(oid,text,text,text,text);
DROP FUNCTION kaname._authority_reset_second_factor_staged_exports_v1();
DROP FUNCTION kaname._authority_reset_second_factor_staged_effect_v1(uuid,text,text,text,text,bytea,bigint,text,text,timestamptz,text,text,bytea);
DROP FUNCTION kaname._authority_reset_second_factor_staged_prepare_v1(uuid,text,text,text,text,bytea,bigint,text,text);
DROP TRIGGER signed_second_factor_reset_insert ON kaname.operations;
DROP TRIGGER signed_second_factor_reset_update ON kaname.operations;
DROP TRIGGER signed_second_factor_reset_delete ON kaname.operations;
DROP TRIGGER signed_second_factor_reset_truncate ON kaname.operations;
DROP FUNCTION kaname._authority_reset_second_factor_custody_v1();
DROP INDEX kaname.operations_second_factor_reset_audit_once;
ALTER TABLE kaname.operations DROP COLUMN second_factor_reset_audit_id,DROP COLUMN signed_second_factor_reset;
