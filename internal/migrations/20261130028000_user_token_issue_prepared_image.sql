-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- Сохраняется отпечаток полного значения INSERT, до выбора момента решения.
-- Ответ о совпадении строки нужен писателю аудита и сам не разрешает выдачу.
-- Эти шаги остаются частными для будущего исполнителя конкретного профиля.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_token_issue_prepare_image_v1(
    p_actor_type text, p_actor_id text, p_image kaname.user_oauth_clients, p_audit text
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $prepare$
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
       OR to_regclass('pg_temp.kaname_user_token_issue_image') IS NOT NULL THEN
        RAISE EXCEPTION 'user token image requires a fresh preparation' USING ERRCODE='42501';
    END IF;
    IF kaname._authority_user_token_issue_reservation_contract_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user token reservation contract differs' USING ERRCODE='55000';
    END IF;
    IF p_image.id IS NULL OR p_image.user_id IS NULL OR p_image.created_by_user_id IS NULL
       OR p_image.description IS NULL OR p_image.name IS NULL OR jsonb_typeof(p_image.labels) IS DISTINCT FROM 'object'
       OR p_image.created_at IS NULL OR NOT isfinite(p_image.created_at) OR p_image.last_used_at IS NOT NULL
       OR (p_image.expires_at IS NOT NULL AND (NOT isfinite(p_image.expires_at) OR p_image.expires_at<=p_image.created_at))
       OR (CASE p_actor_type WHEN 'user' THEN p_image.created_by_user_id IS DISTINCT FROM p_actor_id
              WHEN 'service_account' THEN p_image.created_by_user_id IS DISTINCT FROM p_image.user_id ELSE true END)
       OR (CASE p_image.credential_kind
              WHEN 'KEYPAIR' THEN p_image.key_algorithm IS DISTINCT FROM 'ES256' OR coalesce(p_image.public_key_pem,'')=''
                               OR octet_length(p_image.secret_hash) IS DISTINCT FROM 0
              WHEN 'SECRET' THEN p_image.key_algorithm IS DISTINCT FROM '' OR p_image.public_key_pem IS DISTINCT FROM ''
                               OR octet_length(p_image.secret_hash) IS DISTINCT FROM 32 OR p_image.expires_at IS NULL
              ELSE true END) THEN
        RAISE EXCEPTION 'invalid user token issue image' USING ERRCODE='22023';
    END IF;
    PERFORM kaname._authority_user_token_issue_storage_wait_v1(p_actor_type,p_actor_id,p_image.user_id,p_audit);
    CREATE TEMPORARY TABLE pg_temp.kaname_user_token_issue_image (
        singleton boolean PRIMARY KEY CHECK (singleton),
        backend integer NOT NULL, transaction_id xid8 NOT NULL, login_oid oid NOT NULL,
        actor_type text NOT NULL, actor_id text NOT NULL, credential text NOT NULL, audit text NOT NULL,
        image_digest bytea NOT NULL
    ) ON COMMIT DROP;
    IF EXISTS (SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
               WHERE c.oid='pg_temp.kaname_user_token_issue_image'::regclass AND a.grantee<>c.relowner) THEN
        RAISE EXCEPTION 'user token image storage has unexpected privileges' USING ERRCODE='42501';
    END IF;
    INSERT INTO pg_temp.kaname_user_token_issue_image
    VALUES (true,pg_backend_pid(),pg_current_xact_id(),session_user::regrole,p_actor_type,p_actor_id,
            p_image.id,p_audit,sha256(record_send(p_image)));
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_token_issue_matches_image_v1(
    p_actor_type text, p_actor_id text, p_credential text, p_audit text
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $matches$
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
       OR NOT EXISTS (SELECT FROM pg_class c WHERE c.oid=to_regclass('pg_temp.kaname_user_token_issue_image')
          AND c.relkind='r' AND c.relpersistence='t' AND c.relnamespace=pg_my_temp_schema()
          AND c.relowner=current_user::regrole AND NOT EXISTS (
                SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)) THEN
        RETURN false;
    END IF;
    RETURN EXISTS (SELECT FROM ONLY pg_temp.kaname_user_token_issue_image p JOIN ONLY kaname.user_oauth_clients c ON c.id=p.credential
        WHERE p.singleton AND p.backend=pg_backend_pid() AND p.transaction_id=pg_current_xact_id_if_assigned()
          AND p.login_oid=session_user::regrole AND p.actor_type=p_actor_type AND p.actor_id=p_actor_id
          AND p.credential=p_credential AND p.audit=p_audit AND c.xmin=pg_current_xact_id_if_assigned()::xid
          AND p.image_digest=sha256(record_send(c)));
END;
$matches$;
-- +goose StatementEnd

-- Установка может иметь собственные ALTER DEFAULT PRIVILEGES.
-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure; target record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_user_token_issue_prepare_image_v1(text,text,kaname.user_oauth_clients,text)'::regprocedure,
        'kaname._authority_user_token_issue_matches_image_v1(text,text,text,text)'::regprocedure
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
DROP FUNCTION kaname._authority_user_token_issue_matches_image_v1(text,text,text,text);
DROP FUNCTION kaname._authority_user_token_issue_prepare_image_v1(text,text,kaname.user_oauth_clients,text);
