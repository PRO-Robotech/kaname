-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- Owner-only completion for the enrolled writer. No private key, cleartext
-- secret, SQL command or caller-selected audit payload enters this interface.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_token_issue_apply_v1(
    p_actor_type text,p_actor_id text,p_image kaname.user_oauth_clients,p_audit text,
    p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text,p_decision_at timestamptz,
    p_rows integer
) RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE
    scope_root constant text:='cluster_root';
    actor text:=p_actor_type||':'||p_actor_id;
    business_oid oid;
    allowed boolean;
    used_rows integer:=64;
    candidates integer;
    maximum integer;
    prior_clients integer;
    prior_used bigint;
    audit jsonb;
    credential_xmin xid;
    audit_xmin xid;
    failed_constraint text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_decision_at IS NULL OR NOT isfinite(p_decision_at) THEN
        RAISE EXCEPTION 'user token write requires final decision time' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000 THEN
        RAISE EXCEPTION 'user token write exceeds its budget' USING ERRCODE='54000';
    END IF;
    -- Deletion of the one-shot receipt and both business rows share this
    -- statement. Any error restores the prepared state on savepoint rollback.
    PERFORM kaname._authority_user_token_issue_receipt_v1(p_actor_type,p_actor_id,p_image,p_audit,
        p_model,p_catalog,p_projector,p_revision,p_digest,p_decision_at);
    SELECT e.runtime_oid INTO STRICT business_oid FROM ONLY kaname.authority_role_actor_login e
       WHERE e.singleton AND e.role_oid=session_user::regrole AND e.role_name=session_user;
    IF NOT has_schema_privilege(business_oid,'kaname','USAGE') OR EXISTS (
        SELECT FROM (VALUES ('user_oauth_clients','INSERT'),('user_oauth_clients','SELECT'),
           ('audit_outbox','INSERT'),('audit_outbox','SELECT'),('own_ceilings','SELECT'),
           ('users','SELECT'),('service_accounts','SELECT'),('project_resource_quotas','INSERT'),
           ('project_resource_quotas','UPDATE'),('project_resource_quotas','SELECT')) req(tab,priv)
        WHERE NOT has_table_privilege(business_oid,('kaname.'||req.tab)::regclass,req.priv)) THEN
        RAISE EXCEPTION 'user token linked runtime lacks write privileges' USING ERRCODE='42501';
    END IF;
    IF p_image.expires_at IS NOT NULL AND p_image.expires_at<=p_decision_at THEN
        RAISE EXCEPTION 'user token lifetime ended before the decision' USING ERRCODE='22023';
    END IF;
    IF NOT EXISTS (SELECT FROM ONLY kaname.users WHERE id=p_image.user_id AND invite_status='ACTIVE')
       OR (CASE p_actor_type WHEN 'user' THEN NOT EXISTS (
                 SELECT FROM ONLY kaname.users WHERE id=p_actor_id AND invite_status='ACTIVE' AND email_verified_at IS NOT NULL)
              WHEN 'service_account' THEN NOT EXISTS (SELECT FROM ONLY kaname.service_accounts WHERE id=p_actor_id AND enabled)
              ELSE true END) THEN
        RAISE EXCEPTION 'user token principal is not eligible' USING ERRCODE='42501';
    END IF;
    SELECT p_actor_type='user' AND p_actor_id=p_image.user_id AND EXISTS (
        SELECT FROM ONLY kaname.relation_fact WHERE object_type='iam_user' AND object_id=p_image.user_id
        AND relation='subject' AND subject=actor AND condition_name='' AND condition_params='{}'::jsonb) INTO allowed;
    IF NOT allowed AND EXISTS (SELECT FROM ONLY kaname.clusters WHERE id=scope_root) AND EXISTS (
        SELECT FROM ONLY kaname.relation_fact WHERE object_type='cluster' AND object_id=scope_root
        AND relation='system_admin' AND subject=actor AND condition_name='' AND condition_params='{}'::jsonb) THEN
        SELECT EXISTS (SELECT FROM ONLY kaname.cluster_admin_grants g WHERE g.cluster_id=scope_root
          AND g.subject_type=p_actor_type AND g.subject_id=p_actor_id
          AND (g.granted_until IS NULL OR g.granted_until>p_decision_at)) INTO allowed;
        IF NOT allowed THEN
            -- Ledger rows only locate candidate carriers. Each candidate is
            -- independently checked against the current recipient and grant.
            maximum:=(p_rows-used_rows)/4;
            WITH holders AS MATERIALIZED (
                SELECT t.binding_id FROM ONLY kaname.access_binding_emitted_tuples t
                WHERE t.fga_user=actor AND t.relation='system_admin' AND t.object='cluster:'||scope_root LIMIT maximum+1
            ) SELECT count(*),coalesce(bool_or(EXISTS (
                SELECT FROM ONLY kaname.access_bindings b JOIN ONLY kaname.access_binding_subjects s ON s.binding_id=b.id
                WHERE b.id=h.binding_id AND b.status='ACTIVE' AND b.revoked_at IS NULL
                  AND (b.expires_at IS NULL OR b.expires_at>p_decision_at) AND b.role_id IS NULL AND b.is_system
                  AND b.granted_relation='system_admin' AND b.resource_type='cluster' AND b.resource_id=scope_root
                  AND b.target='{"allInScope":true}'::jsonb AND s.subject_type=p_actor_type AND s.subject_id=p_actor_id
            )),false) INTO candidates,allowed FROM holders h;
            IF candidates>maximum THEN
                RAISE EXCEPTION 'user token authority exceeds its budget' USING ERRCODE='54000';
            END IF;
            used_rows:=used_rows+4*candidates;
        END IF;
    END IF;
    IF allowed IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user token requires an explicit credential grant'
            USING ERRCODE='42501', CONSTRAINT='user_token_issue_grant_source';
    END IF;
    -- The installed quota callback counts other credentials, including when
    -- recreating a missing counter. Bound both this probe and the actual scan.
    maximum:=(p_rows-used_rows)/2;
    SELECT count(*) INTO prior_clients FROM (SELECT FROM ONLY kaname.user_oauth_clients
        WHERE user_id=p_image.user_id LIMIT maximum+1) clients;
    IF prior_clients>maximum THEN
        RAISE EXCEPTION 'user token quota scan exceeds its budget' USING ERRCODE='54000';
    END IF;
    used_rows:=used_rows+2*prior_clients;
    SELECT q.used INTO prior_used FROM ONLY kaname.project_resource_quotas q WHERE q.carrier_type='iam.user'
       AND q.carrier_id=p_image.user_id AND q.kind='iam.user.credential';
    INSERT INTO kaname.user_oauth_clients
       (id,user_id,description,created_by_user_id,created_at,expires_at,last_used_at,public_key_pem,key_algorithm,name,labels,credential_kind,secret_hash)
    SELECT p_image.id,p_image.user_id,p_image.description,p_image.created_by_user_id,p_image.created_at,p_image.expires_at,
       p_image.last_used_at,p_image.public_key_pem,p_image.key_algorithm,p_image.name,p_image.labels,p_image.credential_kind,p_image.secret_hash
    RETURNING xmin INTO STRICT credential_xmin;
    audit:=jsonb_build_object('actor',p_actor_id,'resource_type','user_token','resource_id',p_image.id,'user_id',p_image.user_id,
                              'token_id',p_image.id,'key_algorithm',p_image.key_algorithm);
    INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload,status,attempts,created_at,next_attempt_at)
       VALUES(p_audit,'iam.user_token.issued',NULL,audit,'pending',0,transaction_timestamp(),transaction_timestamp())
       RETURNING xmin INTO STRICT audit_xmin;
    IF NOT EXISTS (SELECT FROM ONLY kaname.user_oauth_clients c WHERE c.id=p_image.id AND c.xmin=credential_xmin
             AND sha256(record_send(c))=sha256(record_send(p_image)))
       OR NOT EXISTS (SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=p_audit AND a.xmin=audit_xmin
             AND a.event_type='iam.user_token.issued' AND a.tenant_account_id IS NULL AND a.event_payload=audit
             AND a.status='pending' AND a.attempts=0 AND a.created_at=transaction_timestamp() AND a.next_attempt_at=transaction_timestamp()
             AND a.sent_at IS NULL AND a.last_error IS NULL)
       OR NOT EXISTS (SELECT FROM ONLY kaname.project_resource_quotas q WHERE q.carrier_type='iam.user'
             AND q.carrier_id=p_image.user_id AND q.kind='iam.user.credential' AND q.used=coalesce(prior_used,prior_clients)+1) THEN
        RAISE EXCEPTION 'user token write result differs from reserved action' USING ERRCODE='42501';
    END IF;
    RETURN used_rows;
EXCEPTION WHEN integrity_constraint_violation THEN
    -- Preserve the constraint for application classification without relaying
    -- PostgreSQL's DETAIL containing a verifier or an entire failed row.
    GET STACKED DIAGNOSTICS failed_constraint=CONSTRAINT_NAME;
    RAISE EXCEPTION 'user token write failed a storage constraint' USING ERRCODE=SQLSTATE,CONSTRAINT=failed_constraint;
END;
$apply$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure:='kaname._authority_user_token_issue_apply_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer)'::regprocedure; grantee record;
BEGIN
    FOR grantee IN SELECT DISTINCT acl.grantee,r.rolname FROM pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) acl
        LEFT JOIN pg_roles r ON r.oid=acl.grantee WHERE p.oid=fn AND acl.grantee<>p.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname._authority_user_token_issue_apply_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer);
