-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- Обе фазы вызываются из кода владельца. NULL-часам соответствует только
-- незавершённый FULL consumer, часам решения — завершённый на той же TX.
-- Подготовка не публикует команду INSERT и не утверждает полномочие актора.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_token_issue_receipt_v1(
    p_actor_type text,p_actor_id text,p_image kaname.user_oauth_clients,p_audit text,
    p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text,p_decision_at timestamptz
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $receipt$
DECLARE
    caller jsonb;
    proof jsonb;
    pair kaname.authority_role_actor_login%ROWTYPE;
    expected_scope jsonb;
    rel oid;
    private_tables text[]:=ARRAY['pg_temp.kaname_authority_attestation','pg_temp.kaname_authority_consumer',
                                  'pg_temp.kaname_user_token_issue_image'];
    table_name text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    caller:=kaname._authority_role_actor_login_current_v1();
    IF caller IS NULL OR current_setting('transaction_isolation')<>'read committed' OR pg_trigger_depth()<>0 THEN
        RAISE EXCEPTION 'user token consumer requires the enrolled login' USING ERRCODE='42501';
    END IF;
    IF p_decision_at IS NOT NULL THEN
        private_tables:=array_append(private_tables,'pg_temp.kaname_user_token_issue_consumer');
    ELSIF to_regclass('pg_temp.kaname_user_token_issue_consumer') IS NOT NULL THEN
        RAISE EXCEPTION 'user token consumer already bound' USING ERRCODE='42501';
    END IF;
    FOREACH table_name IN ARRAY private_tables LOOP
        rel:=to_regclass(table_name);
        IF NOT EXISTS (SELECT FROM pg_class c WHERE c.oid=rel AND c.relnamespace=pg_my_temp_schema()
            AND c.relkind='r' AND c.relpersistence='t' AND c.relowner=current_user::regrole
            AND NOT EXISTS (SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
                            WHERE a.grantee<>c.relowner)) THEN
            RAISE EXCEPTION 'user token consumer storage is unavailable' USING ERRCODE='42501';
        END IF;
    END LOOP;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'protocol' IS DISTINCT FROM '1'
       OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'consumer_abi' IS DISTINCT FROM '2'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR (proof->>'consumer_finalized')::boolean IS DISTINCT FROM (p_decision_at IS NOT NULL)
       OR (p_decision_at IS NOT NULL AND (proof->>'decision_at')::timestamptz IS DISTINCT FROM p_decision_at)
       OR proof->>'invoker_oid' IS DISTINCT FROM caller->>'invoker_oid' THEN
        RAISE EXCEPTION 'user token consumer has no matching decision frame' USING ERRCODE='42501';
    END IF;
    IF proof->>'model_id' IS DISTINCT FROM p_model OR proof->>'catalog_id' IS DISTINCT FROM p_catalog
       OR proof->>'projector_version' IS DISTINCT FROM p_projector
       OR p_revision IS NULL OR p_revision<0 OR p_digest IS DISTINCT FROM
          (CASE WHEN p_revision=0 THEN '' ELSE 'sha256:'||p_model END)
       OR kaname.authority_role_actor_publication_matches_v1(p_revision,p_digest,p_catalog) IS DISTINCT FROM true
       OR (p_revision>0 AND NOT EXISTS (SELECT FROM ONLY kaname.authority_publication_activation
            WHERE singleton AND revision=p_revision AND NOT manual_hold)) THEN
        RAISE EXCEPTION 'user token publication changed' USING ERRCODE='P1036';
    END IF;
    -- Конфигурация исполнителя блокируется до выбора часов. При проверке
    -- читаем те же четыре координаты без нового ожидания строковой блокировки.
    IF p_decision_at IS NULL THEN
        SELECT * INTO STRICT pair FROM ONLY kaname.authority_role_actor_login WHERE singleton FOR SHARE NOWAIT;
    ELSE
        SELECT * INTO STRICT pair FROM ONLY kaname.authority_role_actor_login WHERE singleton;
    END IF;
    IF pair.role_oid IS DISTINCT FROM (caller->>'invoker_oid')::oid OR pair.role_name IS DISTINCT FROM session_user
       OR kaname.authority_role_actor_pair_ready_v1(pair.runtime_oid,pair.runtime_name::text) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user token executor pair changed' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS (SELECT FROM ONLY pg_temp.kaname_user_token_issue_image i WHERE i.singleton
        AND i.backend=pg_backend_pid() AND i.transaction_id=pg_current_xact_id_if_assigned()
        AND i.login_oid=pair.role_oid AND i.actor_type=p_actor_type AND i.actor_id=p_actor_id
        AND i.credential=p_image.id AND i.audit=p_audit AND i.image_digest=sha256(record_send(p_image))) THEN
        RAISE EXCEPTION 'user token prepared image changed' USING ERRCODE='42501';
    END IF;
    -- unique_reserve и storage_wait должны уже завершиться в этой же TX.
    IF p_image.id !~ '^uoc_?[0-9a-hjkmnp-tv-z]{17}$'
       OR EXISTS (SELECT FROM ONLY kaname.user_oauth_clients WHERE id=p_image.id)
       OR (p_image.credential_kind='SECRET' AND EXISTS (SELECT FROM ONLY kaname.user_oauth_clients
                WHERE credential_kind='SECRET' AND secret_hash=p_image.secret_hash)) THEN
        RAISE EXCEPTION 'user token reservation differs' USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_resource_preheld_key_v2(k.space,k.key_value COLLATE "C",true)
       FROM kaname._authority_user_token_unique_keys_v1(p_image.id,p_image.credential_kind,p_image.secret_hash) k;
    PERFORM kaname._authority_resource_preheld_key_v2(1262569298,p_audit,true);
    expected_scope:=jsonb_build_object('profile','user_token_issue_v1','backend',proof->'backend','xid',proof->'transaction_id',
        'nonce',proof->'nonce','executor_oid',pair.role_oid,'executor_name',pair.role_name,
        'runtime_oid',pair.runtime_oid,'runtime_name',pair.runtime_name,'model',p_model,'catalog',p_catalog,
        'projector',p_projector,'revision',p_revision,'digest',p_digest,'actor_type',p_actor_type,'actor_id',p_actor_id,
        'owner',p_image.user_id,'credential',p_image.id,'audit',p_audit,'image_sha256',encode(sha256(record_send(p_image)),'hex'));
    IF p_decision_at IS NULL THEN
        CREATE TEMP TABLE pg_temp.kaname_user_token_issue_consumer (
            singleton boolean PRIMARY KEY CHECK(singleton), scope jsonb NOT NULL
        ) ON COMMIT DROP;
        IF EXISTS (SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
                   WHERE c.oid='pg_temp.kaname_user_token_issue_consumer'::regclass AND a.grantee<>c.relowner) THEN
            RAISE EXCEPTION 'user token consumer storage has unexpected privileges' USING ERRCODE='42501';
        END IF;
        INSERT INTO pg_temp.kaname_user_token_issue_consumer VALUES(true,expected_scope);
    ELSE
        DELETE FROM ONLY pg_temp.kaname_user_token_issue_consumer c WHERE c.singleton AND c.scope=expected_scope;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'user token consumer changed or was consumed' USING ERRCODE='42501';
        END IF;
    END IF;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'user token enrollment is busy' USING ERRCODE='40001';
END;
$receipt$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure:='kaname._authority_user_token_issue_receipt_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz)'::regprocedure; target record;
BEGIN
    FOR target IN SELECT DISTINCT a.grantee,r.rolname FROM pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
            CASE WHEN target.grantee=0 THEN 'PUBLIC' ELSE quote_ident(target.rolname) END);
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname._authority_user_token_issue_receipt_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz);
