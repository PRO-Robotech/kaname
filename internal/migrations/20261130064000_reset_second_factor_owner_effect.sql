-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();

-- Build the effect preparation from the exact reviewed preflight. Its only
-- additions are the keys taken by the cutoff and audit INSERT triggers.
-- +goose StatementBegin
DO $prepare$
DECLARE
    original text;
    body text;
    minted constant text := '        PERFORM 1 FROM ONLY kaname.minted_token_revocations r WHERE r.subject=p_user FOR UPDATE;';
    pending constant text := '        operation_matches := FOUND;';
BEGIN
    SELECT p.prosrc INTO STRICT original FROM pg_catalog.pg_proc p
    WHERE p.oid='kaname._authority_reset_second_factor_preflight_v1(uuid,text,text,text,text,bytea,bigint,text)'::regprocedure;
    IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM
          '09dda423f76d2639d0afb2eaef66401e234125074831d3de6edb42aa315af9bb'
       OR strpos(original,minted)=0 OR strpos(original,pending)=0 THEN
        RAISE EXCEPTION 'reset effect preflight predecessor differs' USING ERRCODE='55000';
    END IF;
    body := replace(original,minted,
        '        PERFORM kaname._authority_minted_cutoff_key_v3(p_user);' || chr(10) || minted);
    body := replace(body,pending,pending || $hold$
        IF operation_matches AND factor_state='active' THEN
            -- Match the audit trigger's relation → key order. Like the
            -- source preflight, the final clock follows every actual wait.
            LOCK TABLE kaname.audit_outbox IN ROW EXCLUSIVE MODE;
            PERFORM pg_advisory_xact_lock(1262569298,hashtext(p_audit));
            IF EXISTS (SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=p_audit) THEN
                RAISE EXCEPTION 'reset audit identifier is already in use' USING ERRCODE='P1034';
            END IF;
        END IF;$hold$);
    EXECUTE format($create$
        CREATE FUNCTION kaname._authority_reset_second_factor_effect_prepare_v1(
            p_nonce uuid,p_actor_type text,p_actor_id text,p_user text,p_op text,p_metadata bytea,
            p_revision bigint,p_digest text,p_audit text
        ) RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS %L
        $create$,body);
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_reset_second_factor_effect_v1(
    p_nonce uuid,p_actor_type text,p_actor_id text,p_user text,p_op text,p_metadata bytea,
    p_revision bigint,p_digest text,p_audit text,p_created_at timestamptz,
    p_user_xmin text,p_user_ctid text,p_response bytea
) RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $reset$
DECLARE
    decision_at timestamptz;
    target_account text;
    cutoff_reason constant text := 'second-factor-reset';
    removed bigint;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF coalesce(p_audit,'') !~ '^evt_[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{20,30}$'
       OR p_created_at IS NULL OR coalesce(octet_length(p_response),0)=0 THEN
        RAISE EXCEPTION 'invalid reset effect coordinates' USING ERRCODE='22023';
    END IF;
    decision_at := kaname._authority_reset_second_factor_effect_prepare_v1(
        p_nonce,p_actor_type,p_actor_id,p_user,p_op,p_metadata,p_revision,p_digest,p_audit);

    -- The canonical User Any was encoded from these physical coordinates.
    -- The preparation already holds the row and all mutation wait points.
    SELECT u.account_id INTO target_account FROM ONLY kaname.users u
    WHERE u.id=p_user AND u.xmin::text=p_user_xmin AND u.ctid::text=p_user_ctid;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'reset target response image changed' USING ERRCODE='40001';
    END IF;

    WITH factor AS (
        DELETE FROM ONLY kaname.user_login_methods WHERE user_id=p_user AND kind='totp' AND state='active' RETURNING 1
    ), codes AS (
        DELETE FROM ONLY kaname.user_login_methods WHERE user_id=p_user AND kind='lookup_secret'
          AND EXISTS (SELECT FROM factor) RETURNING 1
    ) SELECT count(*) INTO removed FROM factor;
    IF removed<>1 THEN
        RAISE EXCEPTION 'reset target second factor is not enrolled'
            USING ERRCODE='55000', CONSTRAINT='reset_second_factor_not_enrolled';
    END IF;

    -- Match the shared cutoff writer: advance each cutoff monotonically and
    -- replace its reason and decider only when this cutoff wins, ties included.
    INSERT INTO kaname.user_token_revocations AS r(user_id,revoke_before,reason,revoked_by_user_id,updated_at)
    VALUES(p_user,decision_at,cutoff_reason,p_actor_id,decision_at)
    ON CONFLICT(user_id) DO UPDATE SET revoke_before=excluded.revoke_before,reason=excluded.reason,
        revoked_by_user_id=excluded.revoked_by_user_id,updated_at=excluded.updated_at
    WHERE r.revoke_before<=excluded.revoke_before;

    INSERT INTO kaname.minted_token_revocations AS r(subject,revoke_before,reason,revoked_by,updated_at)
    VALUES(p_user,decision_at,cutoff_reason,p_actor_id,decision_at)
    ON CONFLICT(subject) DO UPDATE SET revoke_before=excluded.revoke_before,reason=excluded.reason,
        revoked_by=excluded.revoked_by,updated_at=excluded.updated_at
    WHERE r.revoke_before<=excluded.revoke_before;

    INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload,created_at,next_attempt_at)
    VALUES(p_audit,'iam.user.second_factor_reset',nullif(target_account,''),
        jsonb_build_object('actor',p_actor_id,'user_id',p_user,'reason',cutoff_reason),decision_at,decision_at);

    UPDATE ONLY kaname.operations o SET done=true,modified_at=decision_at,
        response_type='type.googleapis.com/kaname.cloud.iam.v1.User',response_data=p_response
    WHERE o.id=p_op AND NOT o.done AND o.created_at=p_created_at
      AND o.description='Reset second factor of user '||p_user
      AND o.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.ResetSecondFactorMetadata' AND o.metadata_data=p_metadata
      AND o.resource_id=p_user AND o.account_id IS NOT DISTINCT FROM nullif(target_account,'')
      AND o.principal_type=p_actor_type AND o.principal_id=p_actor_id AND o.created_by=p_actor_id
      AND o.error_code IS NULL AND o.error_message IS NULL AND o.error_details IS NULL
      AND o.response_type IS NULL AND o.response_data IS NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'reset pending operation changed before completion'
            USING ERRCODE='42501', CONSTRAINT='reset_second_factor_operation';
    END IF;
    RETURN decision_at;
END;
$reset$;

DO $private$
DECLARE
    fn regprocedure;
    grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_reset_second_factor_effect_prepare_v1(uuid,text,text,text,text,bytea,bigint,text,text)'::regprocedure,
        'kaname._authority_reset_second_factor_effect_v1(uuid,text,text,text,text,bytea,bigint,text,text,timestamptz,text,text,bytea)'::regprocedure
    ] LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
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
DROP FUNCTION kaname._authority_reset_second_factor_effect_v1(uuid,text,text,text,text,bytea,bigint,text,text,timestamptz,text,text,bytea);
DROP FUNCTION kaname._authority_reset_second_factor_effect_prepare_v1(uuid,text,text,text,text,bytea,bigint,text,text);
