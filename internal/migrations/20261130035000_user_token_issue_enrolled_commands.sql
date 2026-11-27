-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- The credential service commands have no default role grants. A process
-- using the ordinary pool cannot select a recipient through these functions.
-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_token_issue_prewait_v1(
    p_actor_type text,p_actor_id text,p_image kaname.user_oauth_clients,p_audit text,
    p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prewait$
DECLARE caller jsonb; proof jsonb;
BEGIN
    caller:=kaname._authority_role_actor_login_current_v1();
    IF caller IS NULL OR current_setting('transaction_isolation')<>'read committed' OR pg_trigger_depth()<>0 THEN
        RAISE EXCEPTION 'user token preparation requires enrolled service' USING ERRCODE='42501';
    END IF;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'
       OR proof->>'invoker_oid' IS DISTINCT FROM caller->>'invoker_oid'
       OR proof->>'model_id' IS DISTINCT FROM p_model OR proof->>'catalog_id' IS DISTINCT FROM p_catalog
       OR proof->>'projector_version' IS DISTINCT FROM p_projector THEN
        RAISE EXCEPTION 'user token preparation lacks its signed decision' USING ERRCODE='42501';
    END IF;
    IF kaname._authority_user_token_issue_write_code_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user token writer implementation changed' USING ERRCODE='55000';
    END IF;
    PERFORM kaname._authority_user_token_issue_prepare_image_v1(p_actor_type,p_actor_id,p_image,p_audit);
    PERFORM kaname._authority_user_token_unique_reserve_v1(p_image.id,p_image.credential_kind,p_image.secret_hash);
    PERFORM kaname._authority_user_token_issue_receipt_v1(p_actor_type,p_actor_id,p_image,p_audit,
        p_model,p_catalog,p_projector,p_revision,p_digest,NULL);
END;
$prewait$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_token_issue_execute_v1(
    p_actor_type text,p_actor_id text,p_image kaname.user_oauth_clients,p_audit text,
    p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text,p_decision_at timestamptz,p_rows integer
) RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $execute$
BEGIN
    IF kaname._authority_role_actor_login_current_v1() IS NULL OR pg_trigger_depth()<>0 THEN
        RAISE EXCEPTION 'user token write requires enrolled service' USING ERRCODE='42501';
    END IF;
    RETURN kaname._authority_user_token_issue_apply_v1(p_actor_type,p_actor_id,p_image,p_audit,
        p_model,p_catalog,p_projector,p_revision,p_digest,p_decision_at,p_rows);
END;
$execute$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure; target record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
       'kaname.authority_user_token_issue_prewait_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text)'::regprocedure,
       'kaname.authority_user_token_issue_execute_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer)'::regprocedure
    ] LOOP
        FOR target IN SELECT DISTINCT a.grantee,r.rolname FROM pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN target.grantee=0 THEN 'PUBLIC' ELSE quote_ident(target.rolname) END);
        END LOOP;
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname.authority_user_token_issue_execute_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer);
DROP FUNCTION kaname.authority_user_token_issue_prewait_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text);
