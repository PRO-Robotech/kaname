-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- This predicate runs inside the credential command after its signed
-- receipt, actor and unconditioned cluster fact have been confirmed. An explicit
-- system binding can grant a portable credential. A role-derived method does
-- not convey that Grant, even when its ledger folds to the same relation.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_token_issue_holder_v1(
    p_type text,p_id text,p_at timestamptz,p_rows integer
) RETURNS TABLE(allowed boolean,logical_rows integer)
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $holder$
DECLARE result record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_type IS NULL OR p_type NOT IN ('user','service_account') OR p_id IS NULL OR p_at IS NULL OR NOT isfinite(p_at) THEN
        RAISE EXCEPTION 'user token holder scope missing' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN 0 AND 100000 THEN
        RAISE EXCEPTION 'user token holder exceeds its budget' USING ERRCODE='54000';
    END IF;
    WITH candidates AS MATERIALIZED (
        SELECT t.binding_id FROM ONLY kaname.access_binding_emitted_tuples t
        WHERE t.fga_user=p_type||':'||p_id AND t.relation='system_admin' AND t.object='cluster:cluster_root'
        LIMIT p_rows/43+1
    ), holders AS MATERIALIZED (
        SELECT recipients.n,recipients.matches
        FROM (SELECT DISTINCT binding_id FROM candidates) t JOIN ONLY kaname.access_bindings b ON b.id=t.binding_id
        CROSS JOIN LATERAL (SELECT count(*) AS n,bool_or(s.subject_type=p_type AND s.subject_id=p_id) AS matches
            FROM (SELECT subject_type,subject_id FROM ONLY kaname.access_binding_subjects
                  WHERE binding_id=b.id LIMIT 33) s) recipients
        WHERE (SELECT count(*) FROM candidates)<=p_rows/43 AND b.status='ACTIVE' AND b.revoked_at IS NULL AND (b.expires_at IS NULL OR b.expires_at>p_at)
          AND b.resource_type='cluster' AND b.resource_id='cluster_root'
          AND b.role_id IS NULL AND b.is_system AND b.granted_relation='system_admin'
          -- DecodeTarget treats absent/empty resources as the historical anchor.
          AND jsonb_typeof(b.target)='object'
          AND (NOT b.target?'allInScope' OR jsonb_typeof(b.target->'allInScope')='boolean')
          AND (NOT b.target?'resources' OR b.target->'resources'='[]'::jsonb)
    ), cost AS (
        SELECT (SELECT CASE WHEN count(*)>p_rows/43 THEN p_rows+1 ELSE count(*) END FROM candidates)
            + (SELECT coalesce(sum(2+n),0) FROM holders) AS rows
    )
    SELECT cost.rows,CASE WHEN cost.rows>p_rows THEN false ELSE
        EXISTS (SELECT FROM holders WHERE matches AND n<=32)
        END AS permits INTO STRICT result FROM cost;
    IF result.rows>p_rows THEN
        RAISE EXCEPTION 'user token holder exceeds its budget' USING ERRCODE='54000';
    END IF;
    RETURN QUERY SELECT result.permits,result.rows::integer;
END;
$holder$;
-- +goose StatementEnd

-- Replace only the holder branch of the installed atomic writer.
-- +goose StatementBegin
DO $upgrade$
DECLARE fn regprocedure:='kaname._authority_user_token_issue_apply_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer)'::regprocedure; original text; revised text; start_at integer; end_at integer;
BEGIN
    SELECT p.prosrc INTO STRICT original FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(original,'UTF8')),'hex')<>'1dce32e1d96f8d9e8877d41f8e4baa2af73ea8297889c6a7be9915e89c9d4fe6' THEN
        RAISE EXCEPTION 'unexpected user token apply implementation' USING ERRCODE='55000';
    END IF;
    start_at:=strpos(original,$start$            -- Ledger rows only locate candidate carriers. Each candidate is$start$);
    end_at:=strpos(original,$end$            used_rows:=used_rows+4*candidates;$end$)+length($end$            used_rows:=used_rows+4*candidates;$end$);
    revised:=overlay(original placing $fragment$            SELECT h.allowed,h.logical_rows INTO STRICT allowed,candidates
              FROM kaname._authority_user_token_issue_holder_v1(p_actor_type,p_actor_id,p_decision_at,p_rows-used_rows) h;
            IF candidates NOT BETWEEN 0 AND p_rows-used_rows THEN
                RAISE EXCEPTION 'user token holder cost differs' USING ERRCODE='54000';
            END IF;
            used_rows:=used_rows+candidates;$fragment$ from start_at for end_at-start_at);
    IF encode(sha256(convert_to(revised,'UTF8')),'hex')<>'b10dfb64badeae162322c19b7e5a6dc3f749bc66afa191f7cf0cf3d80d9d7ea4' THEN
        RAISE EXCEPTION 'user token apply edit differs' USING ERRCODE='55000';
    END IF;
    EXECUTE replace(pg_get_functiondef(fn),original,revised);
END;
$upgrade$;
-- +goose StatementEnd

-- Private code identity only. Enrollment, table callbacks and compatibility
-- modes are separate deployment checks.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_token_issue_write_code_v1() RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $code$
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF EXISTS (SELECT FROM (VALUES
        ('_authority_user_token_issue_reservation_contract_v1()','boolean'::regtype,'s',NULL::text[],'84c3e6940edf9bc1a727cffcc6f67b5e8e3b82aa4b0f4b2220e27eef155a83c1'),
        ('_authority_user_token_issue_prepare_image_v1(text,text,kaname.user_oauth_clients,text)','void'::regtype,'v',ARRAY['p_actor_type','p_actor_id','p_image','p_audit'],'10586e70886dd9839b7585bf1c10b58a261d8b5b90dfe495886ffe643b536b14'),
        ('_authority_user_token_issue_receipt_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz)','void'::regtype,'v',ARRAY['p_actor_type','p_actor_id','p_image','p_audit','p_model','p_catalog','p_projector','p_revision','p_digest','p_decision_at'],'ae69d38189d61ce00ef5848919d793bd34c6d0dfe71b643eecd63edc1feffd7a'),
        ('_authority_user_token_issue_holder_v1(text,text,timestamptz,integer)','record'::regtype,'s',ARRAY['p_type','p_id','p_at','p_rows','allowed','logical_rows'],'3397af078fc049fa051880050b5b8c76e9fc5b0cdd7a02c3c7f4aecad3be0c1e'),
        ('_authority_user_token_issue_apply_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer)','integer'::regtype,'v',ARRAY['p_actor_type','p_actor_id','p_image','p_audit','p_model','p_catalog','p_projector','p_revision','p_digest','p_decision_at','p_rows'],'b10dfb64badeae162322c19b7e5a6dc3f749bc66afa191f7cf0cf3d80d9d7ea4')
    ) e(signature,result,volatility,args,digest) WHERE NOT EXISTS (
        SELECT FROM pg_proc p JOIN pg_language l ON l.oid=p.prolang
        WHERE p.oid=to_regprocedure('kaname.'||e.signature) AND p.pronamespace='kaname'::regnamespace
          AND p.proowner=current_user::regrole AND l.lanname='plpgsql' AND p.prokind='f'
          AND p.prorettype=e.result AND p.provolatile::text=e.volatility AND NOT p.prosecdef
          AND NOT (p.proisstrict OR p.proleakproof) AND p.proparallel='u' AND p.prosupport=0
          AND p.provariadic=0 AND p.pronargdefaults=0 AND p.probin IS NULL AND p.prosqlbody IS NULL
          AND p.proargnames IS NOT DISTINCT FROM e.args AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
          AND CASE WHEN e.result='record'::regtype THEN
              p.proretset AND p.proargmodes=ARRAY['i','i','i','i','t','t']::"char"[]
              AND p.proallargtypes=ARRAY['text'::regtype,'text'::regtype,'timestamptz'::regtype,
                     'integer'::regtype,'boolean'::regtype,'integer'::regtype]::oid[]
              ELSE NOT p.proretset AND p.proargmodes IS NULL AND p.proallargtypes IS NULL END
          AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest
          AND NOT EXISTS (SELECT FROM pg_proc sibling WHERE sibling.pronamespace=p.pronamespace
                          AND sibling.proname=p.proname AND sibling.oid<>p.oid)
          AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
    )) THEN RETURN false;END IF;
    RETURN kaname._authority_user_token_issue_reservation_contract_v1() IS TRUE;
END;
$code$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY['kaname._authority_user_token_issue_write_code_v1()'::regprocedure,
        'kaname._authority_user_token_issue_holder_v1(text,text,timestamptz,integer)'::regprocedure] LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
              CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
    IF kaname._authority_user_token_issue_write_code_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user token private writer implementation differs' USING ERRCODE='55000';
    END IF;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname._authority_user_token_issue_write_code_v1();
-- +goose StatementBegin
DO $upgrade$
DECLARE fn regprocedure:='kaname._authority_user_token_issue_apply_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer)'::regprocedure; original text; revised text; start_at integer; end_at integer;
BEGIN
    SELECT p.prosrc INTO STRICT original FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(original,'UTF8')),'hex')<>'b10dfb64badeae162322c19b7e5a6dc3f749bc66afa191f7cf0cf3d80d9d7ea4' THEN
        RAISE EXCEPTION 'unexpected user token apply implementation' USING ERRCODE='55000';
    END IF;
    start_at:=strpos(original,$start$            SELECT h.allowed,h.logical_rows INTO STRICT allowed,candidates$start$);
    end_at:=strpos(original,$end$            used_rows:=used_rows+candidates;$end$)+length($end$            used_rows:=used_rows+candidates;$end$);
    revised:=overlay(original placing $fragment$            -- Ledger rows only locate candidate carriers. Each candidate is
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
            used_rows:=used_rows+4*candidates;$fragment$ from start_at for end_at-start_at);
    IF encode(sha256(convert_to(revised,'UTF8')),'hex')<>'1dce32e1d96f8d9e8877d41f8e4baa2af73ea8297889c6a7be9915e89c9d4fe6' THEN
        RAISE EXCEPTION 'user token apply edit differs' USING ERRCODE='55000';
    END IF;
    EXECUTE replace(pg_get_functiondef(fn),original,revised);
END;
$upgrade$;
-- +goose StatementEnd
DROP FUNCTION kaname._authority_user_token_issue_holder_v1(text,text,timestamptz,integer);
