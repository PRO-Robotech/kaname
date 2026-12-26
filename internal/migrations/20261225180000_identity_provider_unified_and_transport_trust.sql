-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/workload-federation-r4.md
-- PRO-Robotech/kaname#1185, PRO-Robotech/kaname#1186, PRO-Robotech/kaname#1194, PRO-Robotech/kaname#1256

-- Р4 · Волна 6 (ADR-0008): переход на общий ресурс аккаунта IdentityProvider
-- (purpose = WORKLOAD | HUMAN_LOGIN), типизированное доверие transportTrust.origins[]
-- и ужесточение проверки purpose = WORKLOAD на уровне БД и защищённого писателя SAKey.
--
-- Аддитивно расширяет kaname.external_issuers и kaname.external_issuer_policies,
-- сохраняя без изменений все ранее выданные wip_* ID, assertion_audience, версии
-- политик, policy_digest, ключи, запреты, привязки и барьеры.

-- +goose Up

ALTER TABLE kaname.external_issuers
    ADD COLUMN purpose text NOT NULL DEFAULT 'WORKLOAD'::text,
    ADD COLUMN human_protocol text,
    ADD COLUMN oidc_config jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN saml_config jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN transport_trust jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN config_revision bigint NOT NULL DEFAULT 1,
    ADD COLUMN trust_epoch bigint NOT NULL DEFAULT 1,
    ADD COLUMN last_test_result jsonb,
    ADD COLUMN verification_profile_id text NOT NULL DEFAULT ''::text,
    ALTER COLUMN profile DROP NOT NULL,
    ALTER COLUMN assertion_audience DROP NOT NULL,
    DROP CONSTRAINT external_issuers_id_check,
    DROP CONSTRAINT external_issuers_issuer_check,
    DROP CONSTRAINT external_issuers_profile_check,
    DROP CONSTRAINT external_issuers_assertion_audience_check,
    DROP CONSTRAINT external_issuers_state_check,
    ADD CONSTRAINT external_issuers_purpose_check CHECK (
        purpose = ANY (ARRAY['WORKLOAD'::text, 'HUMAN_LOGIN'::text])
    ),
    ADD CONSTRAINT external_issuers_id_check CHECK (
        (purpose = 'WORKLOAD'::text AND id ~ '^wip_[a-zA-Z0-9_-]{3,60}$'::text)
        OR (purpose = 'HUMAN_LOGIN'::text AND id ~ '^idp_[a-zA-Z0-9_-]{3,60}$'::text)
    ),
    ADD CONSTRAINT external_issuers_issuer_check CHECK (
        length(issuer) BETWEEN 1 AND 512
        AND (
            issuer ~ '^https://'::text
            OR (purpose = 'HUMAN_LOGIN'::text AND human_protocol = 'SAML'::text AND issuer ~ '^urn:'::text)
        )
    ),
    ADD CONSTRAINT external_issuers_profile_check CHECK (
        (purpose = 'WORKLOAD'::text AND profile = ANY (ARRAY['KUBERNETES'::text, 'IORI'::text, 'GITHUB_ACTIONS'::text, 'GITLAB_CI'::text, 'JWT_WORKLOAD'::text]))
        OR (purpose = 'HUMAN_LOGIN'::text AND profile IS NULL)
    ),
    ADD CONSTRAINT external_issuers_assertion_audience_check CHECK (
        (purpose = 'WORKLOAD'::text AND assertion_audience IS NOT NULL AND length(assertion_audience) BETWEEN 1 AND 512)
        OR (purpose = 'HUMAN_LOGIN'::text AND assertion_audience IS NULL)
    ),
    ADD CONSTRAINT external_issuers_state_check CHECK (
        (purpose = 'WORKLOAD'::text AND state = ANY (ARRAY['PENDING_KEYS'::text, 'ACTIVE'::text, 'DISABLED'::text, 'RETIRED'::text]))
        OR (purpose = 'HUMAN_LOGIN'::text AND state = ANY (ARRAY['DRAFT'::text, 'ENABLED'::text, 'DISABLED'::text, 'RETIRED'::text]))
    ),
    ADD CONSTRAINT external_issuers_human_protocol_check CHECK (
        (purpose = 'WORKLOAD'::text AND human_protocol IS NULL AND oidc_config = '{}'::jsonb AND saml_config = '{}'::jsonb)
        OR (
            purpose = 'HUMAN_LOGIN'::text AND (
                (human_protocol = 'OIDC'::text AND jsonb_typeof(oidc_config) = 'object'::text AND oidc_config <> '{}'::jsonb AND saml_config = '{}'::jsonb)
                OR (human_protocol = 'SAML'::text AND jsonb_typeof(saml_config) = 'object'::text AND saml_config <> '{}'::jsonb AND oidc_config = '{}'::jsonb)
            )
        )
    ),
    ADD CONSTRAINT external_issuers_transport_trust_ck CHECK (jsonb_typeof(transport_trust) = 'object'::text),
    ADD CONSTRAINT external_issuers_config_revision_ck CHECK (config_revision >= 1),
    ADD CONSTRAINT external_issuers_trust_epoch_ck CHECK (trust_epoch >= 1),
    ADD CONSTRAINT external_issuers_last_test_result_ck CHECK (
        last_test_result IS NULL OR jsonb_typeof(last_test_result) = 'object'::text
    ),
    ADD CONSTRAINT external_issuers_id_account_purpose_uq UNIQUE (id, account_id, purpose);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.external_issuers_immutable_identity_guard()
RETURNS trigger LANGUAGE plpgsql AS $guard$
BEGIN
    IF NEW.purpose IS DISTINCT FROM OLD.purpose
       OR NEW.account_id IS DISTINCT FROM OLD.account_id
       OR NEW.issuer IS DISTINCT FROM OLD.issuer
       OR NEW.profile IS DISTINCT FROM OLD.profile
       OR NEW.human_protocol IS DISTINCT FROM OLD.human_protocol
       OR NEW.assertion_audience IS DISTINCT FROM OLD.assertion_audience THEN
        RAISE EXCEPTION 'identity provider immutable fields cannot be modified' USING ERRCODE = '22023';
    END IF;
    RETURN NEW;
END;
$guard$;
-- +goose StatementEnd

CREATE TRIGGER external_issuers_immutable_identity
    BEFORE UPDATE ON kaname.external_issuers
    FOR EACH ROW
    EXECUTE FUNCTION kaname.external_issuers_immutable_identity_guard();

ALTER TABLE kaname.external_issuer_policies
    ADD COLUMN provider_purpose text NOT NULL DEFAULT 'WORKLOAD'::text,
    ADD COLUMN transport_trust jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN verification_profile_id text NOT NULL DEFAULT ''::text,
    ADD CONSTRAINT external_issuer_policies_purpose_ck CHECK (provider_purpose = 'WORKLOAD'::text),
    ADD CONSTRAINT external_issuer_policies_transport_trust_ck CHECK (jsonb_typeof(transport_trust) = 'object'::text),
    ADD CONSTRAINT external_issuer_policies_workload_fk FOREIGN KEY (provider_id, account_id, provider_purpose)
        REFERENCES kaname.external_issuers (id, account_id, purpose) ON DELETE RESTRICT;

ALTER TABLE kaname.external_issuer_command_idempotency
    DROP CONSTRAINT external_issuer_command_idempotency_kind_ck,
    ADD CONSTRAINT external_issuer_command_idempotency_kind_ck CHECK (
        command_kind = ANY (ARRAY[
            'create'::text,
            'prepare_policy'::text,
            'revoke_key'::text,
            'update_config'::text,
            'enable'::text,
            'disable'::text,
            'retire'::text
        ])
    );

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.authority_sa_key_issue_prewait_v1(p_image jsonb,p_trust jsonb,p_actor_type text,p_actor_id text,
    p_audit text,p_runtime oid,p_runtime_name text,p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prewait$
DECLARE
    proof jsonb; image kaname.service_account_oauth_clients%ROWTYPE; target_account text; target_enabled boolean;
    target_owner text; trust_summary jsonb; quota_key text; trust_rows integer; held_rows integer;
    v_provider_id text; v_policy_ver_text text; v_policy_version bigint; v_policy_digest text;
    v_subject text; v_replaces text; v_not_after timestamptz;
    v_issuer_account text; v_issuer_purpose text; v_issuer_state text; v_issuer_not_after timestamptz; v_actual_digest text; v_active_gen bigint; v_policy_not_after timestamptz;
BEGIN
    IF kaname.authority_sa_key_issue_ready_v1(p_runtime,p_runtime_name,p_model,p_catalog,p_projector,p_revision,p_digest) IS DISTINCT FROM true
       OR to_regclass('pg_temp.kaname_sa_key_prepared') IS NOT NULL
       OR to_regclass('pg_temp.kaname_sa_key_exact_effects') IS NOT NULL
       OR p_actor_type IS NULL OR p_actor_type NOT IN ('user','service_account')
       OR coalesce(p_actor_id,'') COLLATE "C" !~ '^[a-zA-Z0-9_-]{1,64}$'
       OR coalesce(p_audit,'') COLLATE "C" !~ '^evt_[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{20,30}$' THEN
        RAISE EXCEPTION 'invalid SA credential preparation' USING ERRCODE='42501';
    END IF;
    proof:=kaname._authority_sa_key_proof_v1(p_model,p_catalog,p_projector,p_revision,p_digest);
    IF jsonb_typeof(p_image) IS DISTINCT FROM 'object' OR jsonb_typeof(p_trust) NOT IN ('array','object')
       OR octet_length(p_image::text)>4194304 OR octet_length(p_trust::text)>4194304 THEN
        RAISE EXCEPTION 'SA credential input exceeds its bounds' USING ERRCODE='22023';
    END IF;
    image:=jsonb_populate_record(NULL::kaname.service_account_oauth_clients,
        p_image||jsonb_build_object('created_at',transaction_timestamp()));
    IF coalesce(image.id,'') COLLATE "C" !~ '^soc_?[0-9a-hjkmnp-tv-z]{17}$' OR image.id='soc_db27d17291ff453b6'
       OR coalesce(image.sva_id,'') COLLATE "C" !~ '^sva[a-zA-Z0-9_-]{1,61}$'
       OR image.last_used_at IS NOT NULL OR image.credential_kind IS NULL OR image.credential_kind NOT IN ('SECRET','KEYPAIR','FEDERATED')
       OR image.trust_format IS NULL OR image.trust_format NOT IN ('INLINE','PROVIDER_REF') THEN
        RAISE EXCEPTION 'invalid SA credential image' USING ERRCODE='22023';
    END IF;

    IF image.trust_format='INLINE' THEN
        IF jsonb_typeof(p_trust) IS DISTINCT FROM 'array' THEN
            RAISE EXCEPTION 'invalid SA credential image' USING ERRCODE='22023';
        END IF;
        SELECT count(*),coalesce(jsonb_agg(jsonb_build_object('issuer',x->>'issuer','subject_pattern',x->>'pattern') ORDER BY idx),'[]'::jsonb)
            INTO trust_rows,trust_summary FROM jsonb_array_elements(p_trust) WITH ORDINALITY e(x,idx);
        IF image.trusted_subjects IS DISTINCT FROM trust_summary
           OR (image.credential_kind='FEDERATED') IS DISTINCT FROM (trust_rows>0)
           OR EXISTS(SELECT FROM jsonb_array_elements(p_trust) x WHERE jsonb_typeof(x) IS DISTINCT FROM 'object'
                   OR coalesce(x->>'issuer','')='' OR coalesce(x->>'subject','')='' OR coalesce(x->>'public_key_pem','')=''
                   OR coalesce(x->>'key_algorithm','') NOT IN ('ES256','RS256','EdDSA')) THEN
            RAISE EXCEPTION 'invalid SA credential image' USING ERRCODE='22023';
        END IF;
    ELSE
        IF image.credential_kind IS DISTINCT FROM 'FEDERATED'
           OR image.trusted_subjects IS DISTINCT FROM '[]'::jsonb
           OR coalesce(image.key_algorithm,'')<>''
           OR coalesce(image.public_key_pem,'')<>''
           OR coalesce(cardinality(image.declared_audiences),0)<1
           OR jsonb_typeof(p_trust) IS DISTINCT FROM 'object' THEN
            RAISE EXCEPTION 'invalid SA credential provider_ref image' USING ERRCODE='22023';
        END IF;
        v_provider_id:=coalesce(p_trust->>'provider_id','');
        v_policy_ver_text:=coalesce(p_trust->>'policy_version','');
        v_policy_digest:=coalesce(p_trust->>'policy_digest','');
        v_subject:=coalesce(p_trust->>'subject','');
        v_replaces:=coalesce(p_trust->>'replaces_key_id','');
        v_not_after:=NULLIF(coalesce(p_trust->>'not_after',''),'')::timestamptz;
        IF v_provider_id COLLATE "C" !~ '^(wip|idp)_[a-zA-Z0-9_-]{3,60}$'
           OR v_policy_ver_text COLLATE "C" !~ '^[1-9][0-9]*$'
           OR v_policy_digest COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
           OR length(v_subject) NOT BETWEEN 1 AND 512
           OR jsonb_typeof(coalesce(p_trust->'profile_constraints','{}'::jsonb)) IS DISTINCT FROM 'object'
           OR (v_replaces<>'' AND (v_replaces COLLATE "C" !~ '^soc_?[0-9a-hjkmnp-tv-z]{17}$' OR v_replaces=image.id))
           OR (v_not_after IS NOT NULL AND v_not_after<=image.created_at) THEN
            RAISE EXCEPTION 'invalid SA credential provider_ref spec' USING ERRCODE='22023';
        END IF;
        v_policy_version:=v_policy_ver_text::bigint;
    END IF;

    PERFORM 1 FROM ONLY kaname.service_accounts WHERE id IN (image.sva_id,CASE WHEN p_actor_type='service_account' THEN p_actor_id ELSE image.sva_id END)
        ORDER BY id COLLATE "C" FOR SHARE;
    SELECT s.account_id,s.enabled INTO target_account,target_enabled FROM ONLY kaname.service_accounts s WHERE s.id=image.sva_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SA credential target missing' USING ERRCODE='P0002';
    END IF;
    IF target_enabled IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'SA credential target disabled' USING ERRCODE='55000',CONSTRAINT='sa_key_issue_target_disabled';
    END IF;
    SELECT owner_user_id INTO STRICT target_owner FROM ONLY kaname.accounts WHERE id=target_account FOR SHARE;
    PERFORM 1 FROM ONLY kaname.users WHERE id=image.created_by_user_id FOR SHARE;
    GET DIAGNOSTICS held_rows=ROW_COUNT;
    IF held_rows<>1 OR image.created_by_user_id IS DISTINCT FROM (CASE WHEN p_actor_type='user' THEN p_actor_id ELSE target_owner END)
       OR (CASE WHEN p_actor_type='user' THEN NOT EXISTS(
            SELECT FROM ONLY kaname.users WHERE id=p_actor_id AND invite_status='ACTIVE' AND email_verified_at IS NOT NULL)
          ELSE NOT EXISTS(SELECT FROM ONLY kaname.service_accounts WHERE id=p_actor_id AND enabled) END) THEN
        RAISE EXCEPTION 'SA credential actor not eligible' USING ERRCODE='42501',CONSTRAINT='sa_key_issue_actor';
    END IF;

    -- The write locks precede the second policy clock. Serializing key and
    -- trust writers on these relations also covers absent unique tuples.
    LOCK TABLE ONLY kaname.service_account_oauth_clients, ONLY kaname.federated_trusted_issuers IN SHARE ROW EXCLUSIVE MODE;
    IF image.trust_format='PROVIDER_REF' THEN
        SELECT i.account_id,i.purpose,i.state,i.not_after INTO v_issuer_account,v_issuer_purpose,v_issuer_state,v_issuer_not_after
            FROM ONLY kaname.external_issuers i WHERE i.id=v_provider_id FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'SA credential external issuer missing' USING ERRCODE='P0002',CONSTRAINT='sa_key_provider_ref_unknown_provider';
        END IF;
        IF v_issuer_account IS DISTINCT FROM target_account THEN
            RAISE EXCEPTION 'SA credential external issuer account mismatch' USING ERRCODE='22023',CONSTRAINT='sa_key_provider_ref_account_mismatch';
        END IF;
        IF v_issuer_purpose IS DISTINCT FROM 'WORKLOAD' THEN
            RAISE EXCEPTION 'SA credential external issuer purpose mismatch' USING ERRCODE='55000',CONSTRAINT='sa_key_provider_ref_purpose_mismatch';
        END IF;
        IF v_issuer_state IS DISTINCT FROM 'ACTIVE'
           OR (v_issuer_not_after IS NOT NULL AND v_issuer_not_after<=clock_timestamp()) THEN
            RAISE EXCEPTION 'SA credential external issuer inactive' USING ERRCODE='55000',CONSTRAINT='sa_key_provider_ref_chain_inactive';
        END IF;
        SELECT p.digest,p.active_generation,p.not_after INTO v_actual_digest,v_active_gen,v_policy_not_after
            FROM ONLY kaname.external_issuer_policies p
            WHERE p.provider_id=v_provider_id AND p.version=v_policy_version AND p.account_id=target_account FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'SA credential external issuer policy missing' USING ERRCODE='P0002',CONSTRAINT='sa_key_provider_ref_unknown_provider';
        END IF;
        IF v_actual_digest IS DISTINCT FROM v_policy_digest THEN
            RAISE EXCEPTION 'SA credential policy digest mismatch' USING ERRCODE='22023',CONSTRAINT='sa_key_provider_ref_digest_mismatch';
        END IF;
        IF v_active_gen<1
           OR (v_policy_not_after IS NOT NULL AND v_policy_not_after<=clock_timestamp())
           OR NOT EXISTS(
               SELECT 1 FROM ONLY kaname.external_issuer_keyset_snapshots s
                WHERE s.provider_id=v_provider_id
                  AND s.policy_version=v_policy_version
                  AND s.generation=v_active_gen
                  AND (s.stale_after IS NULL OR s.stale_after>clock_timestamp())) THEN
            RAISE EXCEPTION 'SA credential policy keyset not ready' USING ERRCODE='55000',CONSTRAINT='sa_key_provider_ref_policy_not_ready';
        END IF;
        LOCK TABLE ONLY kaname.federated_subject_bindings IN SHARE ROW EXCLUSIVE MODE;
        IF v_replaces<>'' THEN
            PERFORM 1 FROM ONLY kaname.federated_subject_bindings b
                WHERE b.credential_id=v_replaces AND b.sva_id=image.sva_id
                  AND b.provider_id=v_provider_id AND b.subject=v_subject FOR UPDATE;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'SA credential replacement target mismatch' USING ERRCODE='22023',CONSTRAINT='sa_key_provider_ref_replacement_mismatch';
            END IF;
        ELSIF EXISTS(SELECT FROM ONLY kaname.federated_subject_bindings b
            WHERE b.provider_id=v_provider_id AND b.subject=v_subject) THEN
            RAISE EXCEPTION 'SA credential binding already exists' USING ERRCODE='23505',CONSTRAINT='federated_subject_bindings_provider_subject_uq';
        END IF;
    END IF;
    PERFORM 1 FROM ONLY kaname.own_ceilings WHERE kind='iam.serviceAccount.credential' FOR SHARE;
    LOCK TABLE ONLY kaname.project_resource_quotas IN ROW EXCLUSIVE MODE;
    quota_key:=kaname._authority_crud_unique_key_v3('project_resource_quotas',
        jsonb_build_object('carrier_type','iam.serviceAccount','carrier_id',image.sva_id,'kind','iam.serviceAccount.credential'));
    PERFORM pg_advisory_xact_lock(1262569303,hashtext(quota_key));
    PERFORM 1 FROM ONLY kaname.project_resource_quotas
        WHERE carrier_type='iam.serviceAccount' AND carrier_id=image.sva_id AND kind='iam.serviceAccount.credential' FOR UPDATE;
    LOCK TABLE ONLY kaname.audit_outbox IN ROW EXCLUSIVE MODE;
    PERFORM pg_advisory_xact_lock(1262569298,hashtext(p_audit));
    IF EXISTS(SELECT FROM ONLY kaname.audit_outbox WHERE id=p_audit) THEN
        RAISE EXCEPTION 'SA credential audit ID already exists' USING ERRCODE='23505';
    END IF;

    CREATE TEMP TABLE kaname_sa_key_prepared(
        nonce uuid PRIMARY KEY, transaction_id xid8 NOT NULL, backend integer NOT NULL, login oid NOT NULL,
        stage_at timestamptz NOT NULL, model text NOT NULL, catalog text NOT NULL, projector text NOT NULL,
        revision bigint NOT NULL, digest text NOT NULL, actor_type text NOT NULL, actor_id text NOT NULL,
        image kaname.service_account_oauth_clients NOT NULL, trust jsonb NOT NULL, audit text NOT NULL
    ) ON COMMIT DROP;
    PERFORM kaname._authority_sa_key_private_temp_v1('kaname_sa_key_prepared');
    INSERT INTO pg_temp.kaname_sa_key_prepared VALUES((proof->>'nonce')::uuid,pg_current_xact_id(),pg_backend_pid(),
        session_user::regrole,(proof->>'decision_at')::timestamptz,p_model,p_catalog,p_projector,
        p_revision,p_digest,p_actor_type,p_actor_id,image,p_trust,p_audit);
END;
$prewait$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.authority_sa_key_issue_ready_v1(p_runtime oid,p_runtime_name text,p_model text,p_catalog text,
    p_projector text,p_revision bigint,p_digest text)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE root oid:=current_user::regrole; executor oid:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
BEGIN
    RETURN executor IS NOT NULL AND kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS TRUE
       AND kaname._authority_sa_key_generation_v1(p_model,p_catalog,p_projector,p_revision,p_digest) IS TRUE
       AND kaname._authority_sa_key_bootstrap_pin_closed_v1() IS TRUE
       AND EXISTS(SELECT FROM ONLY kaname.authority_sa_key_bootstrap_pin WHERE singleton AND runtime_oid=p_runtime
           AND kaname._authority_sa_key_bootstrap_mapping_matches_v1(pem_sha256) IS TRUE)
       AND NOT EXISTS(SELECT FROM pg_class c WHERE c.oid IN (
           'kaname.service_account_oauth_clients'::regclass,'kaname.federated_trusted_issuers'::regclass)
         AND (c.relowner<>root OR c.relkind<>'r' OR c.relpersistence<>'p' OR c.relrowsecurity OR c.relforcerowsecurity OR
              c.relispartition OR c.relhasrules OR EXISTS(SELECT FROM pg_inherits WHERE c.oid IN(inhrelid,inhparent)) OR
              has_table_privilege(p_runtime,c.oid,'TRIGGER') OR has_table_privilege(executor,c.oid,'TRIGGER')))
       AND NOT EXISTS(SELECT FROM (VALUES
          ('kaname.service_account_oauth_clients'::regclass,'authority_sa_key_insert',23),
          ('kaname.federated_trusted_issuers'::regclass,'authority_sa_key_trust',23),
          ('kaname.service_account_oauth_clients'::regclass,'authority_sa_key_no_truncate',34),
          ('kaname.federated_trusted_issuers'::regclass,'authority_sa_key_no_truncate',34)) e(tab,name,kind)
          WHERE NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=e.tab AND t.tgname=e.name
            AND t.tgfoid='kaname._authority_sa_key_write_guard_v1()'::regprocedure
            AND t.tgenabled='A' AND t.tgtype=e.kind AND NOT t.tgisinternal AND t.tgconstraint=0 AND t.tgparentid=0
            AND t.tgattr=''::int2vector AND t.tgnargs=0 AND t.tgqual IS NULL))
       AND EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='kaname.service_account_oauth_clients'::regclass
          AND t.tgname='sa_oauth_clients_quota_count' AND t.tgfoid='kaname.quota_count()'::regprocedure
          AND t.tgenabled IN ('O','A') AND t.tgtype=13
          AND encode(t.tgargs,'hex')='69616d2e736572766963654163636f756e742e63726564656e7469616c007376615f696400')
       AND EXISTS(SELECT FROM pg_proc q JOIN pg_language l ON l.oid=q.prolang AND l.lanname='plpgsql'
          WHERE q.oid='kaname.quota_count()'::regprocedure AND q.proowner=root AND q.prokind='f'
            AND q.prorettype='trigger'::regtype AND q.provolatile='v' AND NOT q.prosecdef AND q.proconfig IS NULL
            AND encode(sha256(convert_to(q.prosrc,'UTF8')),'hex')='8a489518afe6d6a12f1d360b6d544f2ac7c6d466373451118af9d610f058d747')
       AND NOT EXISTS(SELECT FROM pg_trigger t WHERE (t.tgtype & 20)<>0 AND NOT t.tgisinternal
          AND ((t.tgrelid='kaname.service_account_oauth_clients'::regclass
                 AND t.tgname NOT IN ('authority_sa_key_insert','sa_oauth_clients_quota_count'))
            OR (t.tgrelid='kaname.federated_trusted_issuers'::regclass AND t.tgname<>'authority_sa_key_trust')))
       AND NOT EXISTS(SELECT FROM (VALUES
          ('_authority_sa_key_write_guard_v1()','a81fdf612ac557d20fcd814efe555b0924e8b3c42c40064119f04c00421c285d',false,'v',false,'trigger',NULL::text[],'owner'),
          ('_authority_sa_key_private_temp_v1(text)','859c18a6b1e51f2fc419d984ff5cfed1e3e259cd2392bc2fabdd07e6a0e7c676',false,'v',false,'void',ARRAY['p_table'],'owner'),
          ('_authority_sa_key_generation_v1(text,text,text,bigint,text)','f2423bc19c5b79ccd1cb3515349b21000ab096a6008929ae498ca1bbcf1f4517',false,'s',false,'boolean',
            ARRAY['p_model','p_catalog','p_projector','p_revision','p_digest'],'owner'),
          ('_authority_sa_key_proof_v1(text,text,text,bigint,text)','507ba7586aa948dfa787781c386c88a36e0eb4b73461f718dae9b60073dea046',false,'v',false,'jsonb',
            ARRAY['p_model','p_catalog','p_projector','p_revision','p_digest'],'owner'),
          ('authority_sa_key_issue_enter_v1(text,text,text,text,jsonb,oid,text)','17f731dc459ad1a0ddd57180c4e3e22bab62f330de5113b952f270134158d1ea',true,'v',false,'timestamptz',
            ARRAY['p_target','p_model','p_catalog','p_projector','p_population','p_runtime','p_runtime_name'],'executor'),
          ('authority_sa_key_issue_prewait_v1(jsonb,jsonb,text,text,text,oid,text,text,text,text,bigint,text)','451e938979631e3d43d84c1205af4917d474b613d50b717540eb209075066bad',true,'v',false,'void',
            ARRAY['p_image','p_trust','p_actor_type','p_actor_id','p_audit','p_runtime','p_runtime_name','p_model','p_catalog','p_projector','p_revision','p_digest'],'executor'),
          ('_authority_sa_key_insert_exact_v1(kaname.service_account_oauth_clients,jsonb,text,text,text)','3b152b4df15e61f6a8e1adc61c936ab9ba9bf84d92b6786f21975b6bdabac69b',false,'v',false,'kaname.service_account_oauth_clients',
            ARRAY['p_image','p_trust','p_audit','p_actor','p_event'],'owner'),
          ('authority_sa_key_issue_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','b94c4a57faf49d8c12db276052ba188e01e8f46e1841cc2318f43ba26e5e6702',true,'v',false,'jsonb',
            ARRAY['p_target','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads'],'executor'),
          ('_authority_access_label_source_check_v2(text,text,text,text,uuid,text,text,text,text,timestamptz,integer,text,text,text,text,text)','7dfb81c8f43cba03edb3de4d6d60280912063063e51b2d57cb24a5ae2629548c',false,'v',false,'jsonb',
            ARRAY['p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_binding_id','p_recipient_type','p_recipient_id','p_rule_fp','p_decision_at','p_rows','p_source_role_id','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid'],'owner'),
          ('authority_sa_key_issue_execute_v1(timestamptz)','7380045512e2c49f9fbacf7960d2dba6c8ee104e4d63c837197be0f46bf84a70',true,'v',true,'kaname.service_account_oauth_clients',
            ARRAY['p_decision'],'executor'),
          ('_authority_sa_key_bootstrap_pin_closed_v1()','a88cb9657459a39052ed71df3a28145f47556797f0b06a19a30a785cafddee7b',false,'s',false,'boolean',NULL::text[],'owner'),
          ('_authority_sa_key_bootstrap_mapping_matches_v1(text)','9d5ad446179f6f4f4ed5c0dab35df62c74815365e17014a1d610b8282466db38',false,'s',false,'boolean',
            ARRAY['p_pem_sha256'],'owner'),
          ('authority_sa_key_bootstrap_v1(text,text)','4067e9a4cb6f86192eba7fc8e3b1f0dcd5f37f412a3a4b86e0ac877a5ad6241b',true,'v',false,'void',
            ARRAY['p_public_pem','p_audit'],'runtime')
       ) e(signature,digest,definer,vol,retset,ret,args,recipient)
       WHERE NOT EXISTS(SELECT FROM pg_proc f JOIN pg_language l ON l.oid=f.prolang
          WHERE f.oid=to_regprocedure('kaname.'||e.signature) AND f.proowner=root AND f.prokind='f' AND l.lanname='plpgsql'
            AND f.prosecdef=e.definer AND f.provolatile::text=e.vol AND f.proparallel='u' AND f.proretset=e.retset
            AND f.prorettype=to_regtype(e.ret) AND NOT(f.proisstrict OR f.proleakproof)
            AND f.proargnames IS NOT DISTINCT FROM e.args AND f.proargmodes IS NULL AND f.proallargtypes IS NULL
            AND f.pronargdefaults=0 AND f.provariadic=0 AND f.prosupport=0 AND f.probin IS NULL AND f.prosqlbody IS NULL
            AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
            AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')=e.digest
            AND NOT EXISTS(SELECT FROM pg_proc sibling WHERE sibling.pronamespace=f.pronamespace
                 AND sibling.proname=f.proname AND sibling.oid<>f.oid)
            AND NOT EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
                 WHERE a.grantee<>root AND (a.grantee IS DISTINCT FROM CASE e.recipient WHEN 'executor' THEN executor WHEN 'runtime' THEN p_runtime END
                     OR a.grantor<>root OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
            AND CASE e.recipient
                WHEN 'executor' THEN has_function_privilege(executor,f.oid,'EXECUTE') AND NOT has_function_privilege(p_runtime,f.oid,'EXECUTE')
                WHEN 'runtime' THEN has_function_privilege(p_runtime,f.oid,'EXECUTE') AND NOT has_function_privilege(executor,f.oid,'EXECUTE')
                ELSE NOT(has_function_privilege(p_runtime,f.oid,'EXECUTE') OR has_function_privilege(executor,f.oid,'EXECUTE')) END));
END;
$ready$;
-- +goose StatementEnd

-- +goose Down

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.authority_sa_key_issue_prewait_v1(p_image jsonb,p_trust jsonb,p_actor_type text,p_actor_id text,
    p_audit text,p_runtime oid,p_runtime_name text,p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prewait$
DECLARE
    proof jsonb; image kaname.service_account_oauth_clients%ROWTYPE; target_account text; target_enabled boolean;
    target_owner text; trust_summary jsonb; quota_key text; trust_rows integer; held_rows integer;
    v_provider_id text; v_policy_ver_text text; v_policy_version bigint; v_policy_digest text;
    v_subject text; v_replaces text; v_not_after timestamptz;
    v_issuer_account text; v_issuer_state text; v_issuer_not_after timestamptz; v_actual_digest text; v_active_gen bigint; v_policy_not_after timestamptz;
BEGIN
    IF kaname.authority_sa_key_issue_ready_v1(p_runtime,p_runtime_name,p_model,p_catalog,p_projector,p_revision,p_digest) IS DISTINCT FROM true
       OR to_regclass('pg_temp.kaname_sa_key_prepared') IS NOT NULL
       OR to_regclass('pg_temp.kaname_sa_key_exact_effects') IS NOT NULL
       OR p_actor_type IS NULL OR p_actor_type NOT IN ('user','service_account')
       OR coalesce(p_actor_id,'') COLLATE "C" !~ '^[a-zA-Z0-9_-]{1,64}$'
       OR coalesce(p_audit,'') COLLATE "C" !~ '^evt_[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{20,30}$' THEN
        RAISE EXCEPTION 'invalid SA credential preparation' USING ERRCODE='42501';
    END IF;
    proof:=kaname._authority_sa_key_proof_v1(p_model,p_catalog,p_projector,p_revision,p_digest);
    IF jsonb_typeof(p_image) IS DISTINCT FROM 'object' OR jsonb_typeof(p_trust) NOT IN ('array','object')
       OR octet_length(p_image::text)>4194304 OR octet_length(p_trust::text)>4194304 THEN
        RAISE EXCEPTION 'SA credential input exceeds its bounds' USING ERRCODE='22023';
    END IF;
    image:=jsonb_populate_record(NULL::kaname.service_account_oauth_clients,
        p_image||jsonb_build_object('created_at',transaction_timestamp()));
    IF coalesce(image.id,'') COLLATE "C" !~ '^soc_?[0-9a-hjkmnp-tv-z]{17}$' OR image.id='soc_db27d17291ff453b6'
       OR coalesce(image.sva_id,'') COLLATE "C" !~ '^sva[a-zA-Z0-9_-]{1,61}$'
       OR image.last_used_at IS NOT NULL OR image.credential_kind IS NULL OR image.credential_kind NOT IN ('SECRET','KEYPAIR','FEDERATED')
       OR image.trust_format IS NULL OR image.trust_format NOT IN ('INLINE','PROVIDER_REF') THEN
        RAISE EXCEPTION 'invalid SA credential image' USING ERRCODE='22023';
    END IF;

    IF image.trust_format='INLINE' THEN
        IF jsonb_typeof(p_trust) IS DISTINCT FROM 'array' THEN
            RAISE EXCEPTION 'invalid SA credential image' USING ERRCODE='22023';
        END IF;
        SELECT count(*),coalesce(jsonb_agg(jsonb_build_object('issuer',x->>'issuer','subject_pattern',x->>'pattern') ORDER BY idx),'[]'::jsonb)
            INTO trust_rows,trust_summary FROM jsonb_array_elements(p_trust) WITH ORDINALITY e(x,idx);
        IF image.trusted_subjects IS DISTINCT FROM trust_summary
           OR (image.credential_kind='FEDERATED') IS DISTINCT FROM (trust_rows>0)
           OR EXISTS(SELECT FROM jsonb_array_elements(p_trust) x WHERE jsonb_typeof(x) IS DISTINCT FROM 'object'
                   OR coalesce(x->>'issuer','')='' OR coalesce(x->>'subject','')='' OR coalesce(x->>'public_key_pem','')=''
                   OR coalesce(x->>'key_algorithm','') NOT IN ('ES256','RS256','EdDSA')) THEN
            RAISE EXCEPTION 'invalid SA credential image' USING ERRCODE='22023';
        END IF;
    ELSE
        IF image.credential_kind IS DISTINCT FROM 'FEDERATED'
           OR image.trusted_subjects IS DISTINCT FROM '[]'::jsonb
           OR coalesce(image.key_algorithm,'')<>''
           OR coalesce(image.public_key_pem,'')<>''
           OR coalesce(cardinality(image.declared_audiences),0)<1
           OR jsonb_typeof(p_trust) IS DISTINCT FROM 'object' THEN
            RAISE EXCEPTION 'invalid SA credential provider_ref image' USING ERRCODE='22023';
        END IF;
        v_provider_id:=coalesce(p_trust->>'provider_id','');
        v_policy_ver_text:=coalesce(p_trust->>'policy_version','');
        v_policy_digest:=coalesce(p_trust->>'policy_digest','');
        v_subject:=coalesce(p_trust->>'subject','');
        v_replaces:=coalesce(p_trust->>'replaces_key_id','');
        v_not_after:=NULLIF(coalesce(p_trust->>'not_after',''),'')::timestamptz;
        IF v_provider_id COLLATE "C" !~ '^wip_[a-zA-Z0-9_-]{3,60}$'
           OR v_policy_ver_text COLLATE "C" !~ '^[1-9][0-9]*$'
           OR v_policy_digest COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
           OR length(v_subject) NOT BETWEEN 1 AND 512
           OR jsonb_typeof(coalesce(p_trust->'profile_constraints','{}'::jsonb)) IS DISTINCT FROM 'object'
           OR (v_replaces<>'' AND (v_replaces COLLATE "C" !~ '^soc_?[0-9a-hjkmnp-tv-z]{17}$' OR v_replaces=image.id))
           OR (v_not_after IS NOT NULL AND v_not_after<=image.created_at) THEN
            RAISE EXCEPTION 'invalid SA credential provider_ref spec' USING ERRCODE='22023';
        END IF;
        v_policy_version:=v_policy_ver_text::bigint;
    END IF;

    PERFORM 1 FROM ONLY kaname.service_accounts WHERE id IN (image.sva_id,CASE WHEN p_actor_type='service_account' THEN p_actor_id ELSE image.sva_id END)
        ORDER BY id COLLATE "C" FOR SHARE;
    SELECT s.account_id,s.enabled INTO target_account,target_enabled FROM ONLY kaname.service_accounts s WHERE s.id=image.sva_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SA credential target missing' USING ERRCODE='P0002';
    END IF;
    IF target_enabled IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'SA credential target disabled' USING ERRCODE='55000',CONSTRAINT='sa_key_issue_target_disabled';
    END IF;
    SELECT owner_user_id INTO STRICT target_owner FROM ONLY kaname.accounts WHERE id=target_account FOR SHARE;
    PERFORM 1 FROM ONLY kaname.users WHERE id=image.created_by_user_id FOR SHARE;
    GET DIAGNOSTICS held_rows=ROW_COUNT;
    IF held_rows<>1 OR image.created_by_user_id IS DISTINCT FROM (CASE WHEN p_actor_type='user' THEN p_actor_id ELSE target_owner END)
       OR (CASE WHEN p_actor_type='user' THEN NOT EXISTS(
            SELECT FROM ONLY kaname.users WHERE id=p_actor_id AND invite_status='ACTIVE' AND email_verified_at IS NOT NULL)
          ELSE NOT EXISTS(SELECT FROM ONLY kaname.service_accounts WHERE id=p_actor_id AND enabled) END) THEN
        RAISE EXCEPTION 'SA credential actor not eligible' USING ERRCODE='42501',CONSTRAINT='sa_key_issue_actor';
    END IF;

    -- The write locks precede the second policy clock. Serializing key and
    -- trust writers on these relations also covers absent unique tuples.
    LOCK TABLE ONLY kaname.service_account_oauth_clients, ONLY kaname.federated_trusted_issuers IN SHARE ROW EXCLUSIVE MODE;
    IF image.trust_format='PROVIDER_REF' THEN
        SELECT i.account_id,i.state,i.not_after INTO v_issuer_account,v_issuer_state,v_issuer_not_after
            FROM ONLY kaname.external_issuers i WHERE i.id=v_provider_id FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'SA credential external issuer missing' USING ERRCODE='P0002',CONSTRAINT='sa_key_provider_ref_unknown_provider';
        END IF;
        IF v_issuer_account IS DISTINCT FROM target_account THEN
            RAISE EXCEPTION 'SA credential external issuer account mismatch' USING ERRCODE='22023',CONSTRAINT='sa_key_provider_ref_account_mismatch';
        END IF;
        IF v_issuer_state IS DISTINCT FROM 'ACTIVE'
           OR (v_issuer_not_after IS NOT NULL AND v_issuer_not_after<=clock_timestamp()) THEN
            RAISE EXCEPTION 'SA credential external issuer inactive' USING ERRCODE='55000',CONSTRAINT='sa_key_provider_ref_chain_inactive';
        END IF;
        SELECT p.digest,p.active_generation,p.not_after INTO v_actual_digest,v_active_gen,v_policy_not_after
            FROM ONLY kaname.external_issuer_policies p
            WHERE p.provider_id=v_provider_id AND p.version=v_policy_version AND p.account_id=target_account FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'SA credential external issuer policy missing' USING ERRCODE='P0002',CONSTRAINT='sa_key_provider_ref_unknown_provider';
        END IF;
        IF v_actual_digest IS DISTINCT FROM v_policy_digest THEN
            RAISE EXCEPTION 'SA credential policy digest mismatch' USING ERRCODE='22023',CONSTRAINT='sa_key_provider_ref_digest_mismatch';
        END IF;
        IF v_active_gen<1
           OR (v_policy_not_after IS NOT NULL AND v_policy_not_after<=clock_timestamp())
           OR NOT EXISTS(
               SELECT 1 FROM ONLY kaname.external_issuer_keyset_snapshots s
                WHERE s.provider_id=v_provider_id
                  AND s.policy_version=v_policy_version
                  AND s.generation=v_active_gen
                  AND (s.stale_after IS NULL OR s.stale_after>clock_timestamp())) THEN
            RAISE EXCEPTION 'SA credential policy keyset not ready' USING ERRCODE='55000',CONSTRAINT='sa_key_provider_ref_policy_not_ready';
        END IF;
        LOCK TABLE ONLY kaname.federated_subject_bindings IN SHARE ROW EXCLUSIVE MODE;
        IF v_replaces<>'' THEN
            PERFORM 1 FROM ONLY kaname.federated_subject_bindings b
                WHERE b.credential_id=v_replaces AND b.sva_id=image.sva_id
                  AND b.provider_id=v_provider_id AND b.subject=v_subject FOR UPDATE;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'SA credential replacement target mismatch' USING ERRCODE='22023',CONSTRAINT='sa_key_provider_ref_replacement_mismatch';
            END IF;
        ELSIF EXISTS(SELECT FROM ONLY kaname.federated_subject_bindings b
            WHERE b.provider_id=v_provider_id AND b.subject=v_subject) THEN
            RAISE EXCEPTION 'SA credential binding already exists' USING ERRCODE='23505',CONSTRAINT='federated_subject_bindings_provider_subject_uq';
        END IF;
    END IF;
    PERFORM 1 FROM ONLY kaname.own_ceilings WHERE kind='iam.serviceAccount.credential' FOR SHARE;
    LOCK TABLE ONLY kaname.project_resource_quotas IN ROW EXCLUSIVE MODE;
    quota_key:=kaname._authority_crud_unique_key_v3('project_resource_quotas',
        jsonb_build_object('carrier_type','iam.serviceAccount','carrier_id',image.sva_id,'kind','iam.serviceAccount.credential'));
    PERFORM pg_advisory_xact_lock(1262569303,hashtext(quota_key));
    PERFORM 1 FROM ONLY kaname.project_resource_quotas
        WHERE carrier_type='iam.serviceAccount' AND carrier_id=image.sva_id AND kind='iam.serviceAccount.credential' FOR UPDATE;
    LOCK TABLE ONLY kaname.audit_outbox IN ROW EXCLUSIVE MODE;
    PERFORM pg_advisory_xact_lock(1262569298,hashtext(p_audit));
    IF EXISTS(SELECT FROM ONLY kaname.audit_outbox WHERE id=p_audit) THEN
        RAISE EXCEPTION 'SA credential audit ID already exists' USING ERRCODE='23505';
    END IF;

    CREATE TEMP TABLE kaname_sa_key_prepared(
        nonce uuid PRIMARY KEY, transaction_id xid8 NOT NULL, backend integer NOT NULL, login oid NOT NULL,
        stage_at timestamptz NOT NULL, model text NOT NULL, catalog text NOT NULL, projector text NOT NULL,
        revision bigint NOT NULL, digest text NOT NULL, actor_type text NOT NULL, actor_id text NOT NULL,
        image kaname.service_account_oauth_clients NOT NULL, trust jsonb NOT NULL, audit text NOT NULL
    ) ON COMMIT DROP;
    PERFORM kaname._authority_sa_key_private_temp_v1('kaname_sa_key_prepared');
    INSERT INTO pg_temp.kaname_sa_key_prepared VALUES((proof->>'nonce')::uuid,pg_current_xact_id(),pg_backend_pid(),
        session_user::regrole,(proof->>'decision_at')::timestamptz,p_model,p_catalog,p_projector,
        p_revision,p_digest,p_actor_type,p_actor_id,image,p_trust,p_audit);
END;
$prewait$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.authority_sa_key_issue_ready_v1(p_runtime oid,p_runtime_name text,p_model text,p_catalog text,
    p_projector text,p_revision bigint,p_digest text)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE root oid:=current_user::regrole; executor oid:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
BEGIN
    RETURN executor IS NOT NULL AND kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS TRUE
       AND kaname._authority_sa_key_generation_v1(p_model,p_catalog,p_projector,p_revision,p_digest) IS TRUE
       AND kaname._authority_sa_key_bootstrap_pin_closed_v1() IS TRUE
       AND EXISTS(SELECT FROM ONLY kaname.authority_sa_key_bootstrap_pin WHERE singleton AND runtime_oid=p_runtime
           AND kaname._authority_sa_key_bootstrap_mapping_matches_v1(pem_sha256) IS TRUE)
       AND NOT EXISTS(SELECT FROM pg_class c WHERE c.oid IN (
           'kaname.service_account_oauth_clients'::regclass,'kaname.federated_trusted_issuers'::regclass)
         AND (c.relowner<>root OR c.relkind<>'r' OR c.relpersistence<>'p' OR c.relrowsecurity OR c.relforcerowsecurity OR
              c.relispartition OR c.relhasrules OR EXISTS(SELECT FROM pg_inherits WHERE c.oid IN(inhrelid,inhparent)) OR
              has_table_privilege(p_runtime,c.oid,'TRIGGER') OR has_table_privilege(executor,c.oid,'TRIGGER')))
       AND NOT EXISTS(SELECT FROM (VALUES
          ('kaname.service_account_oauth_clients'::regclass,'authority_sa_key_insert',23),
          ('kaname.federated_trusted_issuers'::regclass,'authority_sa_key_trust',23),
          ('kaname.service_account_oauth_clients'::regclass,'authority_sa_key_no_truncate',34),
          ('kaname.federated_trusted_issuers'::regclass,'authority_sa_key_no_truncate',34)) e(tab,name,kind)
          WHERE NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=e.tab AND t.tgname=e.name
            AND t.tgfoid='kaname._authority_sa_key_write_guard_v1()'::regprocedure
            AND t.tgenabled='A' AND t.tgtype=e.kind AND NOT t.tgisinternal AND t.tgconstraint=0 AND t.tgparentid=0
            AND t.tgattr=''::int2vector AND t.tgnargs=0 AND t.tgqual IS NULL))
       AND EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='kaname.service_account_oauth_clients'::regclass
          AND t.tgname='sa_oauth_clients_quota_count' AND t.tgfoid='kaname.quota_count()'::regprocedure
          AND t.tgenabled IN ('O','A') AND t.tgtype=13
          AND encode(t.tgargs,'hex')='69616d2e736572766963654163636f756e742e63726564656e7469616c007376615f696400')
       AND EXISTS(SELECT FROM pg_proc q JOIN pg_language l ON l.oid=q.prolang AND l.lanname='plpgsql'
          WHERE q.oid='kaname.quota_count()'::regprocedure AND q.proowner=root AND q.prokind='f'
            AND q.prorettype='trigger'::regtype AND q.provolatile='v' AND NOT q.prosecdef AND q.proconfig IS NULL
            AND encode(sha256(convert_to(q.prosrc,'UTF8')),'hex')='8a489518afe6d6a12f1d360b6d544f2ac7c6d466373451118af9d610f058d747')
       AND NOT EXISTS(SELECT FROM pg_trigger t WHERE (t.tgtype & 20)<>0 AND NOT t.tgisinternal
          AND ((t.tgrelid='kaname.service_account_oauth_clients'::regclass
                 AND t.tgname NOT IN ('authority_sa_key_insert','sa_oauth_clients_quota_count'))
            OR (t.tgrelid='kaname.federated_trusted_issuers'::regclass AND t.tgname<>'authority_sa_key_trust')))
       AND NOT EXISTS(SELECT FROM (VALUES
          ('_authority_sa_key_write_guard_v1()','a81fdf612ac557d20fcd814efe555b0924e8b3c42c40064119f04c00421c285d',false,'v',false,'trigger',NULL::text[],'owner'),
          ('_authority_sa_key_private_temp_v1(text)','859c18a6b1e51f2fc419d984ff5cfed1e3e259cd2392bc2fabdd07e6a0e7c676',false,'v',false,'void',ARRAY['p_table'],'owner'),
          ('_authority_sa_key_generation_v1(text,text,text,bigint,text)','f2423bc19c5b79ccd1cb3515349b21000ab096a6008929ae498ca1bbcf1f4517',false,'s',false,'boolean',
            ARRAY['p_model','p_catalog','p_projector','p_revision','p_digest'],'owner'),
          ('_authority_sa_key_proof_v1(text,text,text,bigint,text)','507ba7586aa948dfa787781c386c88a36e0eb4b73461f718dae9b60073dea046',false,'v',false,'jsonb',
            ARRAY['p_model','p_catalog','p_projector','p_revision','p_digest'],'owner'),
          ('authority_sa_key_issue_enter_v1(text,text,text,text,jsonb,oid,text)','17f731dc459ad1a0ddd57180c4e3e22bab62f330de5113b952f270134158d1ea',true,'v',false,'timestamptz',
            ARRAY['p_target','p_model','p_catalog','p_projector','p_population','p_runtime','p_runtime_name'],'executor'),
          ('authority_sa_key_issue_prewait_v1(jsonb,jsonb,text,text,text,oid,text,text,text,text,bigint,text)','2de6ed2d2507639842f7d196ba2dcb94d29ed26282427b786cb7b7c1561cc387',true,'v',false,'void',
            ARRAY['p_image','p_trust','p_actor_type','p_actor_id','p_audit','p_runtime','p_runtime_name','p_model','p_catalog','p_projector','p_revision','p_digest'],'executor'),
          ('_authority_sa_key_insert_exact_v1(kaname.service_account_oauth_clients,jsonb,text,text,text)','3b152b4df15e61f6a8e1adc61c936ab9ba9bf84d92b6786f21975b6bdabac69b',false,'v',false,'kaname.service_account_oauth_clients',
            ARRAY['p_image','p_trust','p_audit','p_actor','p_event'],'owner'),
          ('authority_sa_key_issue_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','b94c4a57faf49d8c12db276052ba188e01e8f46e1841cc2318f43ba26e5e6702',true,'v',false,'jsonb',
            ARRAY['p_target','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads'],'executor'),
          ('_authority_access_label_source_check_v2(text,text,text,text,uuid,text,text,text,text,timestamptz,integer,text,text,text,text,text)','7dfb81c8f43cba03edb3de4d6d60280912063063e51b2d57cb24a5ae2629548c',false,'v',false,'jsonb',
            ARRAY['p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_binding_id','p_recipient_type','p_recipient_id','p_rule_fp','p_decision_at','p_rows','p_source_role_id','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid'],'owner'),
          ('authority_sa_key_issue_execute_v1(timestamptz)','7380045512e2c49f9fbacf7960d2dba6c8ee104e4d63c837197be0f46bf84a70',true,'v',true,'kaname.service_account_oauth_clients',
            ARRAY['p_decision'],'executor'),
          ('_authority_sa_key_bootstrap_pin_closed_v1()','a88cb9657459a39052ed71df3a28145f47556797f0b06a19a30a785cafddee7b',false,'s',false,'boolean',NULL::text[],'owner'),
          ('_authority_sa_key_bootstrap_mapping_matches_v1(text)','9d5ad446179f6f4f4ed5c0dab35df62c74815365e17014a1d610b8282466db38',false,'s',false,'boolean',
            ARRAY['p_pem_sha256'],'owner'),
          ('authority_sa_key_bootstrap_v1(text,text)','4067e9a4cb6f86192eba7fc8e3b1f0dcd5f37f412a3a4b86e0ac877a5ad6241b',true,'v',false,'void',
            ARRAY['p_public_pem','p_audit'],'runtime')
       ) e(signature,digest,definer,vol,retset,ret,args,recipient)
       WHERE NOT EXISTS(SELECT FROM pg_proc f JOIN pg_language l ON l.oid=f.prolang
          WHERE f.oid=to_regprocedure('kaname.'||e.signature) AND f.proowner=root AND f.prokind='f' AND l.lanname='plpgsql'
            AND f.prosecdef=e.definer AND f.provolatile::text=e.vol AND f.proparallel='u' AND f.proretset=e.retset
            AND f.prorettype=to_regtype(e.ret) AND NOT(f.proisstrict OR f.proleakproof)
            AND f.proargnames IS NOT DISTINCT FROM e.args AND f.proargmodes IS NULL AND f.proallargtypes IS NULL
            AND f.pronargdefaults=0 AND f.provariadic=0 AND f.prosupport=0 AND f.probin IS NULL AND f.prosqlbody IS NULL
            AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
            AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')=e.digest
            AND NOT EXISTS(SELECT FROM pg_proc sibling WHERE sibling.pronamespace=f.pronamespace
                 AND sibling.proname=f.proname AND sibling.oid<>f.oid)
            AND NOT EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
                 WHERE a.grantee<>root AND (a.grantee IS DISTINCT FROM CASE e.recipient WHEN 'executor' THEN executor WHEN 'runtime' THEN p_runtime END
                     OR a.grantor<>root OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
            AND CASE e.recipient
                WHEN 'executor' THEN has_function_privilege(executor,f.oid,'EXECUTE') AND NOT has_function_privilege(p_runtime,f.oid,'EXECUTE')
                WHEN 'runtime' THEN has_function_privilege(p_runtime,f.oid,'EXECUTE') AND NOT has_function_privilege(executor,f.oid,'EXECUTE')
                ELSE NOT(has_function_privilege(p_runtime,f.oid,'EXECUTE') OR has_function_privilege(executor,f.oid,'EXECUTE')) END));
END;
$ready$;
-- +goose StatementEnd

ALTER TABLE kaname.external_issuer_command_idempotency
    DROP CONSTRAINT external_issuer_command_idempotency_kind_ck,
    ADD CONSTRAINT external_issuer_command_idempotency_kind_ck CHECK (
        command_kind = ANY (ARRAY['create'::text, 'prepare_policy'::text, 'revoke_key'::text, 'disable'::text, 'retire'::text])
    );

ALTER TABLE kaname.external_issuer_policies
    DROP CONSTRAINT external_issuer_policies_workload_fk,
    DROP CONSTRAINT external_issuer_policies_transport_trust_ck,
    DROP CONSTRAINT external_issuer_policies_purpose_ck,
    DROP COLUMN verification_profile_id,
    DROP COLUMN transport_trust,
    DROP COLUMN provider_purpose;

DROP TRIGGER IF EXISTS external_issuers_immutable_identity ON kaname.external_issuers;
DROP FUNCTION IF EXISTS kaname.external_issuers_immutable_identity_guard();

DELETE FROM kaname.external_issuers WHERE purpose <> 'WORKLOAD'::text;

ALTER TABLE kaname.external_issuers
    DROP CONSTRAINT external_issuers_id_account_purpose_uq,
    DROP CONSTRAINT external_issuers_last_test_result_ck,
    DROP CONSTRAINT external_issuers_trust_epoch_ck,
    DROP CONSTRAINT external_issuers_config_revision_ck,
    DROP CONSTRAINT external_issuers_transport_trust_ck,
    DROP CONSTRAINT external_issuers_human_protocol_check,
    DROP CONSTRAINT external_issuers_state_check,
    DROP CONSTRAINT external_issuers_assertion_audience_check,
    DROP CONSTRAINT external_issuers_profile_check,
    DROP CONSTRAINT external_issuers_issuer_check,
    DROP CONSTRAINT external_issuers_id_check,
    DROP CONSTRAINT external_issuers_purpose_check,
    ALTER COLUMN assertion_audience SET NOT NULL,
    ALTER COLUMN profile SET NOT NULL,
    DROP COLUMN verification_profile_id,
    DROP COLUMN last_test_result,
    DROP COLUMN trust_epoch,
    DROP COLUMN config_revision,
    DROP COLUMN transport_trust,
    DROP COLUMN saml_config,
    DROP COLUMN oidc_config,
    DROP COLUMN human_protocol,
    DROP COLUMN purpose,
    ADD CONSTRAINT external_issuers_id_check CHECK (id ~ '^wip_[a-zA-Z0-9_-]{3,60}$'::text),
    ADD CONSTRAINT external_issuers_issuer_check CHECK (length(issuer) BETWEEN 1 AND 512 AND issuer ~ '^https://'::text),
    ADD CONSTRAINT external_issuers_profile_check CHECK (
        profile = ANY (ARRAY['KUBERNETES'::text, 'IORI'::text, 'GITHUB_ACTIONS'::text, 'GITLAB_CI'::text])
    ),
    ADD CONSTRAINT external_issuers_assertion_audience_check CHECK (length(assertion_audience) BETWEEN 1 AND 512),
    ADD CONSTRAINT external_issuers_state_check CHECK (
        state = ANY (ARRAY['PENDING_KEYS'::text, 'ACTIVE'::text, 'DISABLED'::text, 'RETIRED'::text])
    );
