-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();

-- This owner-only preparation holds the direct platform authority and the
-- pending reset. The public listener remains responsible for the verified
-- principal and its ACR. The returned clock neither finalizes the generic
-- attestation nor commits any part of the reset.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_reset_second_factor_preflight_v1(
    p_nonce uuid, p_actor_type text, p_actor_id text, p_user text, p_op text, p_metadata bytea,
    p_revision bigint, p_digest text
) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $preflight$
DECLARE
    proof jsonb;
    cluster_root constant text := 'cluster_root';
    grant_until timestamptz;
    target_account text;
    target_found boolean;
    factor_state text;
    operation_matches boolean;
    decision_at timestamptz;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    proof := kaname.authority_protocol_attestation();
    IF pg_is_in_recovery() OR session_user IS DISTINCT FROM current_user
       OR p_nonce IS NULL OR proof->>'nonce' IS DISTINCT FROM p_nonce::text
       OR proof->>'invoker_oid' IS DISTINCT FROM (SELECT oid::text FROM pg_catalog.pg_roles WHERE rolname=current_user)
       OR proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'protocol' IS DISTINCT FROM '1'
       OR proof->>'purpose' IS DISTINCT FROM 'participant' OR proof->>'consumer_profile' IS DISTINCT FROM 'typed'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'
       OR NOT EXISTS (SELECT FROM ONLY kaname.authority_writer_contract c WHERE c.singleton
                      AND c.required_contract IN (1,2) AND c.required_contract=c.staged_contract
                      AND c.required_contract::text=proof->>'writer_contract') THEN
        RAISE EXCEPTION 'reset requires a signed identity participant owned by this login'
            USING ERRCODE='42501', CONSTRAINT='reset_second_factor_preflight';
    END IF;
    IF coalesce(p_actor_type,'') NOT IN ('user','service_account')
       OR coalesce(octet_length(p_actor_id),0) NOT BETWEEN 1 AND 64
       OR p_actor_id ~ '[:#*[:space:][:cntrl:]]' OR coalesce(p_user,'') NOT LIKE 'usr%'
       OR octet_length(p_user) NOT BETWEEN 4 AND 64 OR coalesce(octet_length(p_op),0) NOT BETWEEN 1 AND 64
       OR coalesce(octet_length(p_metadata),0) NOT BETWEEN 1 AND 1024 THEN
        RAISE EXCEPTION 'invalid reset preparation coordinates' USING ERRCODE='22023';
    END IF;

    -- The signed identity pins model, catalog and projector. The caller also
    -- pins the publication, as two revisions may carry identical content.
    LOCK TABLE kaname.publication_model_revision,kaname.authority_publication_activation IN SHARE MODE;
    IF p_revision IS NULL OR p_revision<0 OR p_digest IS DISTINCT FROM
          (CASE WHEN p_revision=0 THEN '' ELSE 'sha256:'||(proof->>'model_id') END)
       OR (p_revision>0 AND proof->>'writer_contract' IS DISTINCT FROM '2')
       OR NOT coalesce((SELECT (p.revision,p.digest,p.catalog_id)=(p_revision,p_digest,proof->>'catalog_id')
                        FROM ONLY kaname.publication_model_revision p ORDER BY p.revision DESC LIMIT 1),p_revision=0)
       OR (p_revision>0 AND NOT EXISTS (SELECT FROM ONLY kaname.authority_publication_activation a
                                        WHERE a.singleton AND a.revision=p_revision AND NOT a.manual_hold)) THEN
        RAISE EXCEPTION 'reset publication is not current and active'
            USING ERRCODE='42501', CONSTRAINT='reset_second_factor_publication';
    END IF;

    -- Take the target before its children, as in the login and reset writers.
    -- FOR UPDATE also fences FK inserts of a missing lookup secret.
    SELECT u.account_id INTO target_account FROM ONLY kaname.users u WHERE u.id=p_user FOR UPDATE;
    target_found := FOUND;
    CASE p_actor_type
        WHEN 'user' THEN
            PERFORM 1 FROM ONLY kaname.users u WHERE u.id=p_actor_id AND u.invite_status='ACTIVE' FOR SHARE;
        WHEN 'service_account' THEN
            PERFORM 1 FROM ONLY kaname.service_accounts s WHERE s.id=p_actor_id AND s.enabled FOR SHARE;
    END CASE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'reset actor is unavailable' USING ERRCODE='42501', CONSTRAINT='reset_second_factor_actor';
    END IF;
    PERFORM 1 FROM ONLY kaname.clusters c WHERE c.id=cluster_root FOR KEY SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'reset platform root is unavailable' USING ERRCODE='42501', CONSTRAINT='reset_second_factor_actor';
    END IF;
    SELECT g.granted_until INTO grant_until FROM ONLY kaname.cluster_admin_grants g
    WHERE g.cluster_id=cluster_root AND g.subject_type=p_actor_type AND g.subject_id=p_actor_id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'reset actor has no canonical platform grant'
            USING ERRCODE='42501', CONSTRAINT='reset_second_factor_actor';
    END IF;
    PERFORM 1 FROM ONLY kaname.relation_fact f
    WHERE f.object_type='cluster' AND f.object_id=cluster_root AND f.relation='system_admin'
      AND f.subject=p_actor_type||':'||p_actor_id AND f.condition_name='' AND f.condition_params='{}'::jsonb FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'reset actor has no matching platform fact'
            USING ERRCODE='42501', CONSTRAINT='reset_second_factor_actor';
    END IF;

    IF target_found THEN
        LOCK TABLE kaname.user_login_methods,kaname.operations IN ROW EXCLUSIVE MODE;
        SELECT m.state INTO factor_state FROM ONLY kaname.user_login_methods m
        WHERE m.user_id=p_user AND m.kind='totp' FOR UPDATE;
        PERFORM 1 FROM ONLY kaname.user_login_methods m WHERE m.user_id=p_user AND m.kind='lookup_secret' FOR UPDATE;

        -- Pool cutoff writers may skip the person lock. Fence both missing
        -- keys as well as the existing rows. NOWAIT avoids a lock cycle with
        -- a cutoff writer that already entered storage and needs the person.
        LOCK TABLE kaname.user_token_revocations,kaname.minted_token_revocations IN SHARE ROW EXCLUSIVE MODE NOWAIT;
        PERFORM 1 FROM ONLY kaname.user_token_revocations r WHERE r.user_id=p_user FOR UPDATE;
        PERFORM 1 FROM ONLY kaname.minted_token_revocations r WHERE r.subject=p_user FOR UPDATE;
        -- The caller supplies the canonical request metadata, and the
        -- operation must still have both the same bytes and the same owner.
        PERFORM 1 FROM ONLY kaname.operations o
        WHERE o.id=p_op AND NOT o.done AND o.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.ResetSecondFactorMetadata'
          AND o.metadata_data=p_metadata AND o.resource_id=p_user AND o.account_id IS NOT DISTINCT FROM nullif(target_account,'')
          AND o.principal_type=p_actor_type AND o.principal_id=p_actor_id AND o.created_by=p_actor_id
          AND o.error_code IS NULL AND o.error_message IS NULL AND o.error_details IS NULL
          AND o.response_type IS NULL AND o.response_data IS NULL FOR UPDATE;
        operation_matches := FOUND;
    END IF;

    decision_at := clock_timestamp();
    IF grant_until IS NOT NULL AND grant_until<=decision_at THEN
        RAISE EXCEPTION 'reset actor platform grant expired' USING ERRCODE='42501', CONSTRAINT='reset_second_factor_actor';
    END IF;
    IF NOT target_found THEN
        RAISE EXCEPTION 'reset target is absent' USING ERRCODE='P0002';
    END IF;
    IF NOT operation_matches THEN
        RAISE EXCEPTION 'reset pending operation does not match the held request'
            USING ERRCODE='42501', CONSTRAINT='reset_second_factor_operation';
    END IF;
    IF factor_state IS DISTINCT FROM 'active' THEN
        RAISE EXCEPTION 'reset target second factor is not enrolled'
            USING ERRCODE='55000', CONSTRAINT='reset_second_factor_not_enrolled';
    END IF;
    RETURN decision_at;
END;
$preflight$;

DO $private$
DECLARE
    fn constant regprocedure := 'kaname._authority_reset_second_factor_preflight_v1(uuid,text,text,text,text,bytea,bigint,text)'::regprocedure;
    grantee record;
BEGIN
    FOR grantee IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
            CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname._authority_reset_second_factor_preflight_v1(uuid,text,text,text,text,bytea,bigint,text);
