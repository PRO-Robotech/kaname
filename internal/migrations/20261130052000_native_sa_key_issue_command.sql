-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

CREATE TABLE kaname.authority_sa_key_bootstrap_pin (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    runtime_oid oid NOT NULL,
    pem_sha256 text CHECK (pem_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$')
);

-- The runtime and executor cannot insert a credential directly. Only the
-- owner code can create the temporary, per-transaction exact insert images.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_sa_key_write_guard_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE rel oid; previous jsonb; root oid;
BEGIN
    IF TG_WHEN<>'BEFORE' OR TG_LEVEL<>'ROW' OR TG_NARGS<>0 OR pg_trigger_depth()<>1
       OR TG_RELID NOT IN ('kaname.service_account_oauth_clients'::regclass,'kaname.federated_trusted_issuers'::regclass)
       OR TG_OP NOT IN ('INSERT','UPDATE') OR current_setting('session_replication_role')<>'origin' THEN
        RAISE EXCEPTION 'invalid SA credential write origin' USING ERRCODE='42501';
    END IF;
    IF TG_OP='UPDATE' THEN
        IF TG_RELID='kaname.service_account_oauth_clients'::regclass THEN
            previous:=to_jsonb(OLD)-'last_used_at';
            IF previous IS NOT DISTINCT FROM (to_jsonb(NEW)-'last_used_at') THEN RETURN NEW; END IF;
        END IF;
        RAISE EXCEPTION 'SA credential and federation trust are immutable' USING ERRCODE='42501';
    END IF;
    SELECT nspowner INTO STRICT root FROM pg_namespace WHERE oid='kaname'::regnamespace;
    rel:=to_regclass('pg_temp.kaname_sa_key_exact_effects');
    IF current_user::regrole<>root OR rel IS NULL OR NOT EXISTS(
        SELECT FROM pg_class c WHERE c.oid=rel AND c.relnamespace=pg_my_temp_schema() AND c.relowner=root
          AND c.relkind='r' AND c.relpersistence='t'
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>root)
    ) THEN
        RAISE EXCEPTION 'SA credential requires its protected writer' USING ERRCODE='42501';
    END IF;
    DELETE FROM ONLY pg_temp.kaname_sa_key_exact_effects
        WHERE tab=TG_RELID AND transaction_id=pg_current_xact_id_if_assigned()
          AND backend=pg_backend_pid() AND login=session_user::regrole
          AND image_digest=sha256(record_send(NEW));
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SA credential differs from its protected image' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END;
$guard$;
-- +goose StatementEnd

CREATE TRIGGER authority_sa_key_insert BEFORE INSERT OR UPDATE ON kaname.service_account_oauth_clients
FOR EACH ROW EXECUTE FUNCTION kaname._authority_sa_key_write_guard_v1();
CREATE TRIGGER authority_sa_key_trust BEFORE INSERT OR UPDATE ON kaname.federated_trusted_issuers
FOR EACH ROW EXECUTE FUNCTION kaname._authority_sa_key_write_guard_v1();
-- Runtime provisioning may grant TRUNCATE again. Its physical guard stays
-- enabled for the whole enrollment, including when the table has no rows.
CREATE TRIGGER authority_sa_key_no_truncate BEFORE TRUNCATE ON kaname.service_account_oauth_clients
FOR EACH STATEMENT EXECUTE FUNCTION kaname._authority_sa_key_write_guard_v1();
CREATE TRIGGER authority_sa_key_no_truncate BEFORE TRUNCATE ON kaname.federated_trusted_issuers
FOR EACH STATEMENT EXECUTE FUNCTION kaname._authority_sa_key_write_guard_v1();
ALTER TABLE kaname.service_account_oauth_clients DISABLE TRIGGER authority_sa_key_insert;
ALTER TABLE kaname.federated_trusted_issuers DISABLE TRIGGER authority_sa_key_trust;
ALTER TABLE kaname.service_account_oauth_clients DISABLE TRIGGER authority_sa_key_no_truncate;
ALTER TABLE kaname.federated_trusted_issuers DISABLE TRIGGER authority_sa_key_no_truncate;

-- Restrict private temporary storage even when the owner has default ACLs.
-- Only the two known table names are accepted.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_sa_key_private_temp_v1(p_table text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $temp$
DECLARE grant_row record; rel regclass;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_table NOT IN ('kaname_sa_key_prepared','kaname_sa_key_exact_effects') THEN
        RAISE EXCEPTION 'unexpected SA credential program' USING ERRCODE='42501';
    END IF;
    rel:=to_regclass('pg_temp.'||p_table);
    IF NOT EXISTS(SELECT FROM pg_class WHERE oid=rel AND relnamespace=pg_my_temp_schema()
        AND relowner=current_user::regrole AND relkind='r' AND relpersistence='t') THEN
        RAISE EXCEPTION 'SA credential program owner differs' USING ERRCODE='42501';
    END IF;
    FOR grant_row IN SELECT a.grantee,r.rolname FROM pg_class c CROSS JOIN LATERAL
        aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
        LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE c.oid=rel AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON pg_temp.%I FROM %s CASCADE',p_table,
            CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END);
    END LOOP;
END;
$temp$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_sa_key_generation_v1(p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $generation$
BEGIN
    RETURN p_revision>=0 AND p_digest IS NOT DISTINCT FROM CASE WHEN p_revision=0 THEN '' ELSE 'sha256:'||p_model END
      AND EXISTS(SELECT FROM ONLY kaname.authority_semantic_identity g
        CROSS JOIN ONLY kaname.authority_writer_contract c CROSS JOIN ONLY kaname.authority_writer_protocol w
        WHERE g.singleton AND c.singleton AND w.singleton
          AND (g.model_id,g.catalog_id,g.projector_version)=(p_model,p_catalog,p_projector)
          AND g.protocol_version=w.protocol_version AND w.protocol_version=1
          AND ((c.staged_contract=1 AND c.required_contract=1 AND p_revision=0 AND
                 ((g.phase='prepared' AND w.enforcement='compatibility') OR (g.phase='active' AND w.enforcement='strict')))
            OR (g.phase='active' AND w.enforcement='strict' AND c.required_contract=2 AND c.staged_contract=2)))
      AND coalesce((SELECT (p.revision,p.digest,p.catalog_id)=(p_revision,p_digest,p_catalog)
                    FROM ONLY kaname.publication_model_revision p ORDER BY p.revision DESC LIMIT 1),p_revision=0)
      AND (p_revision=0 OR EXISTS(SELECT FROM ONLY kaname.authority_publication_activation
                     WHERE singleton AND revision=p_revision AND NOT manual_hold));
END;
$generation$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_sa_key_proof_v1(p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $proof$
DECLARE proof jsonb; seat jsonb;
BEGIN
    seat:=kaname._authority_role_actor_login_current_v1();
    proof:=kaname.authority_protocol_attestation();
    IF seat IS NULL OR proof IS NULL OR pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
       OR proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'full' OR proof->>'consumer_abi' IS DISTINCT FROM '2'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR proof->>'invoker_oid' IS DISTINCT FROM seat->>'invoker_oid'
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c WHERE c.singleton
           AND proof->>'writer_contract'=c.required_contract::text
           AND ((c.required_contract=1 AND proof->>'purpose'='participant')
             OR (c.required_contract=2 AND proof->>'purpose'='decision')))
       OR (proof->>'model_id',proof->>'catalog_id',proof->>'projector_version') IS DISTINCT FROM (p_model,p_catalog,p_projector)
       OR kaname._authority_sa_key_generation_v1(p_model,p_catalog,p_projector,p_revision,p_digest) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'SA credential signed decision unavailable' USING ERRCODE='42501';
    END IF;
    RETURN proof;
END;
$proof$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_sa_key_issue_enter_v1(p_target text,p_model text,p_catalog text,p_projector text,
    p_population jsonb,p_runtime oid,p_runtime_name text) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $entry$
BEGIN
    IF kaname.authority_sa_key_issue_ready_v1(p_runtime,p_runtime_name,p_model,p_catalog,p_projector,0,'') IS DISTINCT FROM true
       OR current_setting('transaction_isolation')<>'read committed' OR pg_trigger_depth()<>0
       OR coalesce(p_target,'') COLLATE "C" !~ '^sva[a-zA-Z0-9_-]{1,61}$' OR NOT EXISTS(
            SELECT FROM ONLY kaname.authority_semantic_identity a CROSS JOIN ONLY kaname.authority_writer_contract c
                WHERE a.singleton AND c.singleton AND a.phase IN ('prepared','active')
                  AND c.required_contract=1 AND c.staged_contract=1) THEN
        RAISE EXCEPTION 'SA credential entry requires its enrolled Gen1 executor' USING ERRCODE='42501';
    END IF;
    RETURN kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],
        jsonb_build_array(jsonb_build_object('kind','service_account','id',p_target)),
        'resource',p_model,p_catalog,p_projector,'participant',p_population);
END;
$entry$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_sa_key_issue_prewait_v1(p_image jsonb,p_trust jsonb,p_actor_type text,p_actor_id text,
    p_audit text,p_runtime oid,p_runtime_name text,p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prewait$
DECLARE
    proof jsonb; image kaname.service_account_oauth_clients%ROWTYPE; target_account text; target_enabled boolean;
    target_owner text; trust_summary jsonb; quota_key text; trust_rows integer; held_rows integer;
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
    IF jsonb_typeof(p_image) IS DISTINCT FROM 'object' OR jsonb_typeof(p_trust) IS DISTINCT FROM 'array'
       OR octet_length(p_image::text)>4194304 OR octet_length(p_trust::text)>4194304 THEN
        RAISE EXCEPTION 'SA credential input exceeds its bounds' USING ERRCODE='22023';
    END IF;
    image:=jsonb_populate_record(NULL::kaname.service_account_oauth_clients,
        p_image||jsonb_build_object('created_at',transaction_timestamp()));
    SELECT count(*),coalesce(jsonb_agg(jsonb_build_object('issuer',x->>'issuer','subject_pattern',x->>'pattern') ORDER BY idx),'[]'::jsonb)
        INTO trust_rows,trust_summary FROM jsonb_array_elements(p_trust) WITH ORDINALITY e(x,idx);
    IF coalesce(image.id,'') COLLATE "C" !~ '^soc_?[0-9a-hjkmnp-tv-z]{17}$' OR image.id='soc_db27d17291ff453b6'
       OR coalesce(image.sva_id,'') COLLATE "C" !~ '^sva[a-zA-Z0-9_-]{1,61}$'
       OR image.last_used_at IS NOT NULL OR image.credential_kind IS NULL OR image.credential_kind NOT IN ('SECRET','KEYPAIR','FEDERATED')
       OR image.trusted_subjects IS DISTINCT FROM trust_summary
       OR (image.credential_kind='FEDERATED') IS DISTINCT FROM (trust_rows>0)
       OR EXISTS(SELECT FROM jsonb_array_elements(p_trust) x WHERE jsonb_typeof(x) IS DISTINCT FROM 'object'
               OR coalesce(x->>'issuer','')='' OR coalesce(x->>'subject','')='' OR coalesce(x->>'public_key_pem','')=''
               OR coalesce(x->>'key_algorithm','') NOT IN ('ES256','RS256','EdDSA')) THEN
        RAISE EXCEPTION 'invalid SA credential image' USING ERRCODE='22023';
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
CREATE FUNCTION kaname._authority_sa_key_insert_exact_v1(p_image kaname.service_account_oauth_clients,p_trust jsonb,
    p_audit text,p_actor text,p_event text) RETURNS kaname.service_account_oauth_clients
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $write$
DECLARE actual kaname.service_account_oauth_clients%ROWTYPE; trusted kaname.federated_trusted_issuers%ROWTYPE;
    saved kaname.federated_trusted_issuers%ROWTYPE; item jsonb; audit jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF to_regclass('pg_temp.kaname_sa_key_exact_effects') IS NOT NULL THEN
        RAISE EXCEPTION 'SA credential exact effects already used' USING ERRCODE='42501';
    END IF;
    CREATE TEMP TABLE kaname_sa_key_exact_effects(
        tab oid NOT NULL, transaction_id xid8 NOT NULL, backend integer NOT NULL, login oid NOT NULL,
        image_digest bytea NOT NULL, PRIMARY KEY(tab,image_digest)
    ) ON COMMIT DROP;
    PERFORM kaname._authority_sa_key_private_temp_v1('kaname_sa_key_exact_effects');
    INSERT INTO pg_temp.kaname_sa_key_exact_effects VALUES('kaname.service_account_oauth_clients'::regclass,
        pg_current_xact_id(),pg_backend_pid(),session_user::regrole,sha256(record_send(p_image)));
    INSERT INTO kaname.service_account_oauth_clients SELECT (p_image).* RETURNING * INTO STRICT actual;
    IF record_send(actual) IS DISTINCT FROM record_send(p_image) THEN
        RAISE EXCEPTION 'SA credential result differs from exact image' USING ERRCODE='42501';
    END IF;
    FOR item IN SELECT value FROM jsonb_array_elements(p_trust) LOOP
        trusted:=jsonb_populate_record(NULL::kaname.federated_trusted_issuers,item||jsonb_build_object(
            'sa_oauth_client_id',actual.id,'expires_at',actual.expires_at,'created_at',actual.created_at));
        INSERT INTO pg_temp.kaname_sa_key_exact_effects VALUES('kaname.federated_trusted_issuers'::regclass,
            pg_current_xact_id(),pg_backend_pid(),session_user::regrole,sha256(record_send(trusted)));
        INSERT INTO kaname.federated_trusted_issuers SELECT (trusted).* RETURNING * INTO STRICT saved;
        IF record_send(saved) IS DISTINCT FROM record_send(trusted) THEN
            RAISE EXCEPTION 'SA federation result differs from exact image' USING ERRCODE='42501';
        END IF;
    END LOOP;
    IF EXISTS(SELECT FROM ONLY pg_temp.kaname_sa_key_exact_effects) THEN
        RAISE EXCEPTION 'SA credential exact effects incomplete' USING ERRCODE='42501';
    END IF;
    audit:=jsonb_build_object('actor',p_actor,'resource_type','sa_key','resource_id',actual.id,
        'service_account_id',actual.sva_id,'key_id',actual.id,'key_algorithm',actual.key_algorithm);
    INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload) VALUES(p_audit,p_event,NULL,audit);
    IF NOT EXISTS(SELECT FROM ONLY kaname.audit_outbox WHERE id=p_audit AND event_type=p_event AND event_payload=audit) THEN
        RAISE EXCEPTION 'SA credential audit was not durably written' USING ERRCODE='42501';
    END IF;
    RETURN actual;
END;
$write$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_sa_key_issue_apply_source_v1(
    p_target text,p_actor_type text,p_actor_id text,p_scope_kind text,p_scope_id text,p_definition uuid,
    p_at timestamptz,p_binding text,p_recipient_type text,p_recipient_id text,p_rule_fp text,p_role text,
    p_binding_xmin text,p_binding_ctid text,p_role_xmin text,p_role_ctid text,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $source$
DECLARE
    rel oid; root oid:=current_user::regrole; proof jsonb; verdict jsonb; used_rows integer;
    fixed_rows constant integer:=9; fixed_reads constant integer:=8;
BEGIN
    IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
       OR p_at IS NULL OR NOT isfinite(p_at) OR coalesce(p_target,'')=''
       OR (p_actor_type='service_account' AND p_actor_id=p_target)
       OR num_nonnulls(p_role,p_binding_xmin,p_binding_ctid,p_role_xmin,p_role_ctid)<>5 THEN
        RAISE EXCEPTION 'SA credential apply requires an exact held source' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN 17 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 10 AND 4096 THEN
        RAISE EXCEPTION 'SA credential apply source budget exhausted' USING ERRCODE='54000';
    END IF;
    rel:=to_regclass('pg_temp.kaname_sa_key_prepared');
    IF rel IS NULL OR NOT EXISTS(
        SELECT FROM pg_class c WHERE c.oid=rel AND c.relnamespace=pg_my_temp_schema() AND c.relowner=root
          AND c.relkind='r' AND c.relpersistence='t'
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>root)
    ) THEN
        RAISE EXCEPTION 'SA credential apply requires its prepared issue' USING ERRCODE='42501';
    END IF;
    -- Prewait authenticated the executor and held the actor and enabled target.
    -- Its private row lives until execute consumes it in this same transaction.
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'full' OR proof->>'consumer_abi' IS DISTINCT FROM '2'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR proof->>'invoker_oid' IS DISTINCT FROM session_user::regrole::oid::text
       OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM p_at OR NOT EXISTS(
           SELECT FROM ONLY pg_temp.kaname_sa_key_prepared h WHERE h.transaction_id=pg_current_xact_id_if_assigned()
             AND h.backend=pg_backend_pid() AND h.login=session_user::regrole AND h.nonce=(proof->>'nonce')::uuid
             AND (h.model,h.catalog,h.projector)=(proof->>'model_id',proof->>'catalog_id',proof->>'projector_version')
             AND h.stage_at<p_at AND (h.actor_type,h.actor_id)=(p_actor_type,p_actor_id) AND (h.image).sva_id=p_target
       ) THEN
        RAISE EXCEPTION 'SA credential apply decision differs from its held issue' USING ERRCODE='42501';
    END IF;
    verdict:=kaname._authority_access_label_source_check_v2(
        p_actor_type,p_actor_id,p_scope_kind,p_scope_id,p_definition,p_binding,p_recipient_type,p_recipient_id,p_rule_fp,
        p_at,p_rows-fixed_rows,p_role,p_binding_xmin,p_binding_ctid,p_role_xmin,p_role_ctid);
    used_rows:=fixed_rows+(verdict->>'rows')::integer;
    IF jsonb_typeof(verdict->'allowed') IS DISTINCT FROM 'boolean' OR used_rows IS NULL
       OR used_rows NOT BETWEEN 17 AND p_rows OR (verdict->>'reads')::integer IS DISTINCT FROM 2 THEN
        RAISE EXCEPTION 'SA credential apply source budget differs' USING ERRCODE='54000';
    END IF;
    RETURN jsonb_build_object('allowed',verdict->'allowed','rows',used_rows,'reads',fixed_reads+2);
END;
$source$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_sa_key_issue_execute_v1(p_decision timestamptz) RETURNS SETOF kaname.service_account_oauth_clients
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $execute$
DECLARE held record; proof jsonb; rel oid; root oid:=current_user::regrole;
BEGIN
    rel:=to_regclass('pg_temp.kaname_sa_key_prepared');
    IF rel IS NULL OR NOT EXISTS(
        SELECT FROM pg_class c WHERE c.oid=rel AND c.relnamespace=pg_my_temp_schema() AND c.relowner=root
          AND c.relkind='r' AND c.relpersistence='t'
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>root)
    ) THEN
        RAISE EXCEPTION 'SA credential command not prepared' USING ERRCODE='42501';
    END IF;
    DELETE FROM ONLY pg_temp.kaname_sa_key_prepared
        WHERE transaction_id=pg_current_xact_id_if_assigned() AND backend=pg_backend_pid() AND login=session_user::regrole
        RETURNING * INTO STRICT held;
    proof:=kaname._authority_sa_key_proof_v1(held.model,held.catalog,held.projector,held.revision,held.digest);
    IF p_decision IS NULL OR NOT isfinite(p_decision) OR p_decision<=held.stage_at
       OR p_decision IS DISTINCT FROM (proof->>'decision_at')::timestamptz OR (proof->>'nonce')::uuid IS DISTINCT FROM held.nonce THEN
        RAISE EXCEPTION 'SA credential final decision unavailable' USING ERRCODE='42501';
    END IF;
    IF (held.image).expires_at IS NOT NULL AND (held.image).expires_at<=p_decision THEN
        RAISE EXCEPTION 'SA credential lifetime ended before issuance' USING ERRCODE='22023';
    END IF;
    RETURN NEXT kaname._authority_sa_key_insert_exact_v1(held.image,held.trust,held.audit,held.actor_id,'iam.sa_key.issued');
END;
$execute$;
-- +goose StatementEnd

-- The verifier pin is owner-only, including direct column privileges.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_sa_key_bootstrap_pin_closed_v1() RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $pin_closed$
BEGIN
    RETURN EXISTS(
        SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE c.oid='kaname.authority_sa_key_bootstrap_pin'::regclass
          AND c.relowner=n.nspowner AND c.relowner=current_user::regrole
          AND c.relkind='r' AND c.relpersistence='p' AND NOT(c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules)
          AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN(i.inhrelid,i.inhparent))
          AND NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
          AND NOT EXISTS(SELECT FROM pg_attribute a CROSS JOIN LATERAL aclexplode(a.attacl) x
              WHERE a.attrelid=c.oid AND x.grantee<>c.relowner));
END;
$pin_closed$;
-- +goose StatementEnd

-- A missing fixed ID may be provisioned. A present row must describe exactly
-- the permanent bootstrap verifier enrolled by the owner.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_sa_key_bootstrap_mapping_matches_v1(p_pem_sha256 text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $mapping_matches$
BEGIN
    RETURN NOT EXISTS(
        SELECT FROM ONLY kaname.service_account_oauth_clients c WHERE c.id='soc_db27d17291ff453b6'
          AND (c.sva_id='svab91854890de887e6d' AND c.created_by_user_id='usr1a18042d81fb438d6'
               AND c.credential_kind='KEYPAIR' AND c.key_algorithm='ES256' AND c.expires_at IS NULL
               AND c.trusted_subjects='[]'::jsonb AND c.declared_audiences=ARRAY[]::text[] AND c.secret_hash=''::bytea
               AND p_pem_sha256 IS NOT NULL
               AND p_pem_sha256=encode(sha256(convert_to(c.public_key_pem,'UTF8')),'hex')) IS DISTINCT FROM true);
END;
$mapping_matches$;
-- +goose StatementEnd

-- The fixed internal bootstrap client accepts only the verifier fingerprint
-- enrolled by the owner. A request carries no identity, verifier, or audit data.
-- +goose StatementBegin
CREATE FUNCTION kaname.authority_sa_key_bootstrap_v1(p_public_pem text,p_audit text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $bootstrap$
DECLARE image kaname.service_account_oauth_clients%ROWTYPE; configured_digest text; existing boolean;
BEGIN
    LOCK TABLE ONLY kaname.service_account_oauth_clients IN ROW EXCLUSIVE MODE;
    IF current_setting('role')<>'none' OR current_setting('transaction_isolation')<>'read committed' OR pg_trigger_depth()<>0
       OR coalesce(p_audit,'') COLLATE "C" !~ '^evt_[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{20,30}$'
       OR coalesce(octet_length(p_public_pem),0) NOT BETWEEN 1 AND 8192
       OR kaname._authority_sa_key_bootstrap_pin_closed_v1() IS DISTINCT FROM true
       OR NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='kaname.service_account_oauth_clients'::regclass
           AND t.tgname='authority_sa_key_insert' AND t.tgenabled='A'
           AND t.tgfoid='kaname._authority_sa_key_write_guard_v1()'::regprocedure) THEN
        RAISE EXCEPTION 'SA bootstrap verifier storage is unavailable' USING ERRCODE='42501';
    END IF;

    configured_digest:=encode(sha256(convert_to(p_public_pem,'UTF8')),'hex');
    PERFORM 1 FROM ONLY kaname.authority_sa_key_bootstrap_pin c JOIN ONLY kaname.authority_role_actor_login e
        ON e.singleton AND e.runtime_oid=c.runtime_oid AND e.runtime_name=session_user
        WHERE c.singleton AND c.runtime_oid=session_user::regrole AND c.pem_sha256=configured_digest
          AND kaname._authority_role_actor_ordinary_login_v1(c.runtime_oid) FOR SHARE OF c;
    IF NOT FOUND THEN RAISE EXCEPTION 'SA bootstrap verifier is not enrolled' USING ERRCODE='42501'; END IF;

    PERFORM pg_advisory_xact_lock(hashtext('kaname_bootstrap_sa_provision'));
    PERFORM 1 FROM ONLY kaname.service_accounts WHERE id='svab91854890de887e6d' AND enabled FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'SA bootstrap target unavailable' USING ERRCODE='42501'; END IF;

    PERFORM 1 FROM ONLY kaname.service_account_oauth_clients WHERE id='soc_db27d17291ff453b6' FOR SHARE;
    existing:=FOUND;
    IF kaname._authority_sa_key_bootstrap_pin_closed_v1() IS DISTINCT FROM true
       OR kaname._authority_sa_key_bootstrap_mapping_matches_v1(configured_digest) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'SA bootstrap mapping does not match the enrolled verifier' USING ERRCODE='42501';
    END IF;
    IF existing THEN RETURN; END IF;
    image:=jsonb_populate_record(NULL::kaname.service_account_oauth_clients,jsonb_build_object(
        'id','soc_db27d17291ff453b6','sva_id','svab91854890de887e6d','description','bootstrap-admin token-mint client (#58)',
        'created_by_user_id','usr1a18042d81fb438d6','created_at',transaction_timestamp(),
        'public_key_pem',p_public_pem,'key_algorithm','ES256','trusted_subjects','[]'::jsonb,'name','','labels','{}'::jsonb,
        'declared_audiences','[]'::jsonb,'credential_kind','KEYPAIR','secret_hash',encode(''::bytea,'escape')));
    PERFORM kaname._authority_sa_key_insert_exact_v1(image,'[]'::jsonb,p_audit,'svab91854890de887e6d','iam.sa_key.bootstrap_provisioned');
END;
$bootstrap$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_sa_key_issue_ready_v1(p_runtime oid,p_runtime_name text,p_model text,p_catalog text,
    p_projector text,p_revision bigint,p_digest text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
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
          ('authority_sa_key_issue_prewait_v1(jsonb,jsonb,text,text,text,oid,text,text,text,text,bigint,text)','065f569969bc4f71bbf5ff026085ab5c9b9c05d8a11e2cb664a27368926f7725',true,'v',false,'void',
            ARRAY['p_image','p_trust','p_actor_type','p_actor_id','p_audit','p_runtime','p_runtime_name','p_model','p_catalog','p_projector','p_revision','p_digest'],'executor'),
          ('_authority_sa_key_insert_exact_v1(kaname.service_account_oauth_clients,jsonb,text,text,text)','e2febe136e328eb39440f718b006e912a896a8281f5f6f29604fff225c125aa0',false,'v',false,'kaname.service_account_oauth_clients',
            ARRAY['p_image','p_trust','p_audit','p_actor','p_event'],'owner'),
          ('authority_sa_key_issue_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','b94c4a57faf49d8c12db276052ba188e01e8f46e1841cc2318f43ba26e5e6702',true,'v',false,'jsonb',
            ARRAY['p_target','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads'],'executor'),
          ('_authority_access_label_source_check_v2(text,text,text,text,uuid,text,text,text,text,timestamptz,integer,text,text,text,text,text)','7dfb81c8f43cba03edb3de4d6d60280912063063e51b2d57cb24a5ae2629548c',false,'v',false,'jsonb',
            ARRAY['p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_binding_id','p_recipient_type','p_recipient_id','p_rule_fp','p_decision_at','p_rows','p_source_role_id','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid'],'owner'),
          ('authority_sa_key_issue_execute_v1(timestamptz)','7380045512e2c49f9fbacf7960d2dba6c8ee104e4d63c837197be0f46bf84a70',true,'v',true,'kaname.service_account_oauth_clients',
            ARRAY['p_decision'],'executor'),
          ('_authority_sa_key_bootstrap_pin_closed_v1()','a88cb9657459a39052ed71df3a28145f47556797f0b06a19a30a785cafddee7b',false,'s',false,'boolean',NULL::text[],'owner'),
          ('_authority_sa_key_bootstrap_mapping_matches_v1(text)','18bbf8fba7cc4b169cebcb75d14d5b67cc7aab00c9c73a7147787a98678be0aa',false,'s',false,'boolean',
            ARRAY['p_pem_sha256'],'owner'),
          ('authority_sa_key_bootstrap_v1(text,text)','c925e37e0d12a2906dc47f8482f0790ea2165b7e58843365564e9e6a6d661b9e',true,'v',false,'void',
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

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_sa_key_issue_install_v1(p_runtime regrole,p_executor regrole,p_bootstrap_pem_sha256 text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE grant_row record; fn regprocedure; grantee name;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_drain();
    IF p_runtime IS NULL OR p_executor IS NULL OR p_runtime=p_executor OR NOT EXISTS(
        SELECT FROM ONLY kaname.authority_role_actor_login e JOIN pg_roles r ON (r.oid,r.rolname)=(e.runtime_oid,e.runtime_name)
            JOIN pg_roles s ON (s.oid,s.rolname)=(e.role_oid,e.role_name)
        WHERE e.singleton AND e.runtime_oid=p_runtime::oid AND e.role_oid=p_executor::oid
          AND kaname._authority_role_actor_ordinary_login_v1(r.oid) AND kaname._authority_role_actor_ordinary_login_v1(s.oid)
          AND NOT EXISTS(SELECT FROM pg_auth_members WHERE roleid=s.oid)
    ) OR NOT EXISTS(SELECT FROM ONLY kaname.authority_semantic_identity WHERE singleton AND phase IN ('prepared','active'))
       OR (p_bootstrap_pem_sha256 IS NOT NULL AND p_bootstrap_pem_sha256 COLLATE "C" !~ '^[0-9a-f]{64}$') THEN
       RAISE EXCEPTION 'SA key issuance requires the signed identity and enrolled LOGIN pair' USING ERRCODE='42501';
    END IF;
    LOCK TABLE ONLY kaname.service_account_oauth_clients, ONLY kaname.federated_trusted_issuers IN ACCESS EXCLUSIVE MODE;
    LOCK TABLE ONLY kaname.authority_sa_key_bootstrap_pin IN SHARE ROW EXCLUSIVE MODE;
    IF kaname._authority_sa_key_bootstrap_pin_closed_v1() IS DISTINCT FROM true
       OR kaname._authority_sa_key_bootstrap_mapping_matches_v1(p_bootstrap_pem_sha256) IS DISTINCT FROM true THEN
       RAISE EXCEPTION 'SA key enrollment requires closed bootstrap storage and a matching existing mapping' USING ERRCODE='42501';
    END IF;
    INSERT INTO kaname.authority_sa_key_bootstrap_pin VALUES(true,p_runtime::oid,p_bootstrap_pem_sha256)
        ON CONFLICT(singleton) DO UPDATE SET runtime_oid=EXCLUDED.runtime_oid,pem_sha256=EXCLUDED.pem_sha256;
    FOREACH fn IN ARRAY ARRAY[
        'kaname.authority_sa_key_issue_ready_v1(oid,text,text,text,text,bigint,text)'::regprocedure,
        'kaname.authority_sa_key_issue_enter_v1(text,text,text,text,jsonb,oid,text)'::regprocedure,
        'kaname.authority_sa_key_issue_prewait_v1(jsonb,jsonb,text,text,text,oid,text,text,text,text,bigint,text)'::regprocedure,
        'kaname.authority_sa_key_issue_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)'::regprocedure,
        'kaname.authority_sa_key_issue_execute_v1(timestamptz)'::regprocedure,
        'kaname.authority_sa_key_bootstrap_v1(text,text)'::regprocedure
    ] LOOP
        FOR grant_row IN SELECT a.grantee,r.rolname FROM pg_proc p CROSS JOIN LATERAL
            aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
                CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END);
        END LOOP;
        SELECT rolname INTO STRICT grantee FROM pg_roles WHERE oid=CASE
            WHEN fn='kaname.authority_sa_key_bootstrap_v1(text,text)'::regprocedure THEN p_runtime::oid ELSE p_executor::oid END;
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,grantee);
    END LOOP;
    ALTER TABLE kaname.service_account_oauth_clients ENABLE ALWAYS TRIGGER authority_sa_key_insert;
    ALTER TABLE kaname.federated_trusted_issuers ENABLE ALWAYS TRIGGER authority_sa_key_trust;
    ALTER TABLE kaname.service_account_oauth_clients ENABLE ALWAYS TRIGGER authority_sa_key_no_truncate;
    ALTER TABLE kaname.federated_trusted_issuers ENABLE ALWAYS TRIGGER authority_sa_key_no_truncate;
END;
$install$;
-- +goose StatementEnd

-- Do not inherit PUBLIC or other grants from installation default privileges.
-- +goose StatementBegin
DO $acl$
DECLARE item record;
BEGIN
    FOR item IN SELECT p.oid::regprocedure AS fn,a.grantee,r.rolname
        FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.pronamespace='kaname'::regnamespace AND p.proname IN (
            '_authority_sa_key_write_guard_v1','_authority_sa_key_private_temp_v1','_authority_sa_key_generation_v1',
            '_authority_sa_key_proof_v1','authority_sa_key_issue_enter_v1','authority_sa_key_issue_prewait_v1',
            'authority_sa_key_issue_apply_source_v1',
            '_authority_sa_key_insert_exact_v1','authority_sa_key_issue_execute_v1','authority_sa_key_bootstrap_v1',
            '_authority_sa_key_bootstrap_pin_closed_v1','_authority_sa_key_bootstrap_mapping_matches_v1',
            'authority_sa_key_issue_ready_v1','authority_sa_key_issue_install_v1') AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',item.fn,
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;
    FOR item IN SELECT a.grantee,r.rolname FROM pg_class c CROSS JOIN LATERAL
        aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a LEFT JOIN pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname.authority_sa_key_bootstrap_pin'::regclass AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON kaname.authority_sa_key_bootstrap_pin FROM %s CASCADE',
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
-- +goose StatementBegin
DO $down$
BEGIN
    IF EXISTS(SELECT FROM pg_trigger WHERE tgname IN ('authority_sa_key_insert','authority_sa_key_trust','authority_sa_key_no_truncate')
        AND tgrelid IN ('kaname.service_account_oauth_clients'::regclass,'kaname.federated_trusted_issuers'::regclass)
        AND tgenabled<>'D') THEN
        RAISE EXCEPTION 'disable protected SA credential admission before downgrade' USING ERRCODE='55000';
    END IF;
END;
$down$;
-- +goose StatementEnd
DROP TRIGGER authority_sa_key_insert ON kaname.service_account_oauth_clients;
DROP TRIGGER authority_sa_key_trust ON kaname.federated_trusted_issuers;
DROP TRIGGER authority_sa_key_no_truncate ON kaname.service_account_oauth_clients;
DROP TRIGGER authority_sa_key_no_truncate ON kaname.federated_trusted_issuers;
DROP FUNCTION kaname.authority_sa_key_issue_install_v1(regrole,regrole,text);
DROP FUNCTION kaname.authority_sa_key_issue_ready_v1(oid,text,text,text,text,bigint,text);
DROP FUNCTION kaname.authority_sa_key_bootstrap_v1(text,text);
DROP FUNCTION kaname._authority_sa_key_bootstrap_mapping_matches_v1(text);
DROP FUNCTION kaname._authority_sa_key_bootstrap_pin_closed_v1();
DROP FUNCTION kaname.authority_sa_key_issue_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer);
DROP FUNCTION kaname.authority_sa_key_issue_execute_v1(timestamptz);
DROP FUNCTION kaname._authority_sa_key_insert_exact_v1(kaname.service_account_oauth_clients,jsonb,text,text,text);
DROP FUNCTION kaname.authority_sa_key_issue_prewait_v1(jsonb,jsonb,text,text,text,oid,text,text,text,text,bigint,text);
DROP FUNCTION kaname.authority_sa_key_issue_enter_v1(text,text,text,text,jsonb,oid,text);
DROP FUNCTION kaname._authority_sa_key_proof_v1(text,text,text,bigint,text);
DROP FUNCTION kaname._authority_sa_key_generation_v1(text,text,text,bigint,text);
DROP FUNCTION kaname._authority_sa_key_private_temp_v1(text);
DROP FUNCTION kaname._authority_sa_key_write_guard_v1();
DROP TABLE kaname.authority_sa_key_bootstrap_pin;
