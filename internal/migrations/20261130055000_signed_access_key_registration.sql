-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_access_key_registration_profile_v1(p_contract integer,p_model text,p_catalog text,
    p_projector text,p_revision bigint,p_digest text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $profile$
BEGIN
    RETURN p_revision>=0 AND p_digest IS NOT DISTINCT FROM (CASE WHEN p_revision=0 THEN '' ELSE 'sha256:'||p_model END)
      AND (p_contract<>1 OR p_revision=0)
      AND EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
        CROSS JOIN ONLY kaname.authority_semantic_identity a CROSS JOIN ONLY kaname.authority_writer_protocol w
        CROSS JOIN ONLY kaname.authority_bundle_handoff b
        WHERE c.singleton AND a.singleton AND w.singleton AND b.singleton
          AND c.required_contract=p_contract AND c.staged_contract=p_contract
          AND w.protocol_version=1 AND a.protocol_version=1
          AND (a.model_id,a.catalog_id,a.projector_version)=(p_model,p_catalog,p_projector)
          AND (b.model_id,b.catalog_id,b.projector_version)=(p_model,p_catalog,p_projector)
          AND ((p_contract=1 AND a.phase='prepared' AND w.enforcement='compatibility')
            OR (p_contract IN (1,2) AND a.phase='active' AND w.enforcement='strict')))
      AND coalesce((SELECT (p.revision,p.digest,p.catalog_id)=(p_revision,p_digest,p_catalog)
                    FROM ONLY kaname.publication_model_revision p ORDER BY p.revision DESC LIMIT 1),p_revision=0)
      AND (p_revision=0 OR EXISTS(SELECT FROM ONLY kaname.authority_publication_activation
                     WHERE singleton AND revision=p_revision AND NOT manual_hold));
END;
$profile$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_access_key_registration_frame_v1(p_final boolean,p_revision bigint,p_digest text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $frame$
DECLARE proof jsonb; seat jsonb; contract integer;
BEGIN
    seat:=kaname._authority_role_actor_login_current_v1();
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'writer_contract'='1' AND proof->>'purpose'='participant' THEN
        contract:=1;
    ELSIF proof->>'writer_contract'='2' AND proof->>'purpose'='decision' THEN
        contract:=2;
    END IF;
    IF seat IS NULL OR proof IS NULL OR contract IS NULL OR current_setting('transaction_isolation')<>'read committed'
       OR proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'protocol' IS DISTINCT FROM '1' OR proof->>'consumer_abi' IS DISTINCT FROM '2'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR (proof->>'consumer_finalized')::boolean IS DISTINCT FROM p_final
       OR proof->>'invoker_oid' IS DISTINCT FROM seat->>'invoker_oid'
       OR kaname._authority_access_key_registration_profile_v1(contract,proof->>'model_id',proof->>'catalog_id',
            proof->>'projector_version',p_revision,p_digest) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'WebAuthn registration requires its signed identity decision' USING ERRCODE='42501';
    END IF;
    RETURN proof;
END;
$frame$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_access_key_registration_storage_v1() RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $storage$
BEGIN
    RETURN EXISTS(SELECT FROM pg_class c WHERE c.oid=to_regclass('pg_temp.kaname_access_key_registration')
        AND c.relnamespace=pg_my_temp_schema() AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
        AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
        AND NOT EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attacl IS NOT NULL));
END;
$storage$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_access_key_registration_guard_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE old_image kaname.user_access_keys%ROWTYPE;
BEGIN
    IF TG_RELID<>'kaname.user_access_keys'::regclass OR TG_WHEN<>'BEFORE' OR TG_NARGS<>0 OR pg_trigger_depth()<>1
        OR current_setting('session_replication_role')<>'origin' THEN
        RAISE EXCEPTION 'unexpected access key storage operation' USING ERRCODE='42501';
    END IF;
    IF TG_OP='TRUNCATE' THEN
        RAISE EXCEPTION 'guarded access key storage cannot be truncated' USING ERRCODE='42501';
    END IF;
    IF TG_LEVEL<>'ROW' OR TG_OP NOT IN ('INSERT','UPDATE') THEN
        RAISE EXCEPTION 'unexpected access key row operation' USING ERRCODE='42501';
    END IF;
    IF TG_OP='UPDATE' THEN
        old_image:=OLD;
        old_image.sign_count:=NEW.sign_count;
        old_image.last_used_at:=NEW.last_used_at;
        IF record_send(old_image) IS DISTINCT FROM record_send(NEW) OR NEW.last_used_at IS NULL
           OR NOT ((OLD.sign_count=0 AND NEW.sign_count=0) OR NEW.sign_count>OLD.sign_count) THEN
            RAISE EXCEPTION 'registered access key identity is immutable' USING ERRCODE='42501';
        END IF;
        RETURN NEW;
    END IF;
    IF current_user::regrole IS DISTINCT FROM (SELECT nspowner FROM pg_namespace WHERE oid='kaname'::regnamespace)
       OR kaname._authority_access_key_registration_storage_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'access key registration requires its protected writer' USING ERRCODE='42501';
    END IF;
    DELETE FROM ONLY pg_temp.kaname_access_key_registration c
        WHERE c.writing AND c.backend=pg_backend_pid() AND c.transaction_id=pg_current_xact_id_if_assigned()
          AND c.invoker=session_user::regrole AND c.image_digest=sha256(record_send(NEW));
    IF NOT FOUND THEN
        RAISE EXCEPTION 'access key registration differs from its protected image' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END;
$guard$;
-- +goose StatementEnd

CREATE TRIGGER authority_access_key_registration_row BEFORE INSERT OR UPDATE ON kaname.user_access_keys
FOR EACH ROW EXECUTE FUNCTION kaname._authority_access_key_registration_guard_v1();
CREATE TRIGGER authority_access_key_registration_no_truncate BEFORE TRUNCATE ON kaname.user_access_keys
FOR EACH STATEMENT EXECUTE FUNCTION kaname._authority_access_key_registration_guard_v1();
ALTER TABLE kaname.user_access_keys DISABLE TRIGGER authority_access_key_registration_row;
ALTER TABLE kaname.user_access_keys DISABLE TRIGGER authority_access_key_registration_no_truncate;

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_access_key_registration_enter_gen1_v1(p_model text,p_catalog text,p_projector text,
    p_population jsonb,p_runtime oid,p_runtime_name text) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $entry$
BEGIN
    IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
       OR kaname.authority_access_key_registration_ready_v1(p_runtime,p_runtime_name,p_model,p_catalog,p_projector,0,'') IS DISTINCT FROM true
       OR kaname._authority_access_key_registration_profile_v1(1,p_model,p_catalog,p_projector,0,'') IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'access key registration requires the enrolled Gen1 identity' USING ERRCODE='42501';
    END IF;
    RETURN kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],'[]'::jsonb,
        'identity',p_model,p_catalog,p_projector,'participant',p_population);
END;
$entry$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_access_key_registration_prewait_v1(p_actor text,p_image jsonb,p_account text,
    p_challenge bytea,p_issued timestamptz,p_expires timestamptz,p_freshness_us bigint,p_audit text,p_runtime oid,
    p_runtime_name text,p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prewait$
DECLARE proof jsonb; image kaname.user_access_keys%ROWTYPE; person kaname.users%ROWTYPE;
    challenge kaname.access_key_challenges%ROWTYPE; held_session text; handle bytea; quota_key text;
BEGIN
    IF pg_trigger_depth()<>0 OR to_regclass('pg_temp.kaname_access_key_registration') IS NOT NULL
       OR coalesce(p_actor,'') COLLATE "C" !~ '^usr[a-zA-Z0-9_-]{1,61}$'
       OR coalesce(p_audit,'') COLLATE "C" !~ '^evt_[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{20,30}$'
       OR p_freshness_us IS NULL OR p_freshness_us NOT BETWEEN 1 AND 9223372036854775
       OR p_issued IS NULL OR p_expires IS NULL OR NOT isfinite(p_issued) OR NOT isfinite(p_expires) OR p_issued>=p_expires
       OR octet_length(p_challenge) IS DISTINCT FROM 32
       OR jsonb_typeof(p_image) IS DISTINCT FROM 'object' OR octet_length(p_image::text)>8388608 THEN
        RAISE EXCEPTION 'invalid access key registration preparation' USING ERRCODE='22023';
    END IF;
    proof:=kaname._authority_access_key_registration_frame_v1(false,p_revision,p_digest);
    IF (proof->>'model_id',proof->>'catalog_id',proof->>'projector_version') IS DISTINCT FROM (p_model,p_catalog,p_projector)
       OR kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'access key registration identity differs' USING ERRCODE='42501';
    END IF;
    image:=jsonb_populate_record(NULL::kaname.user_access_keys,p_image);
    IF image.user_id IS DISTINCT FROM p_actor OR image.user_handle IS NOT NULL OR image.last_used_at IS NOT NULL
       OR image.id IS NULL OR image.created_at IS NULL OR NOT isfinite(image.created_at)
       OR image.discoverability IS NULL OR image.discoverability NOT IN ('discoverable','unreported') THEN
        RAISE EXCEPTION 'invalid access key registration image' USING ERRCODE='22023';
    END IF;

    SELECT u.* INTO person FROM ONLY kaname.users u WHERE u.id=p_actor FOR SHARE;
    IF NOT FOUND OR person.invite_status<>'ACTIVE' OR person.email_verified_at IS NULL
       OR coalesce(person.account_id,'') IS DISTINCT FROM p_account THEN
        RAISE EXCEPTION 'access key registration principal is not eligible' USING ERRCODE='42501',CONSTRAINT='access_key_registration_actor';
    END IF;
    SELECT h.handle INTO handle FROM ONLY kaname.user_ceremony_handles h WHERE h.user_id=p_actor FOR SHARE;
    IF octet_length(handle) IS DISTINCT FROM 64 THEN
        RAISE EXCEPTION 'access key registration handle is unavailable' USING ERRCODE='42501';
    END IF;
    image.user_handle:=handle;
    SELECT c.* INTO challenge FROM ONLY kaname.access_key_challenges c
        WHERE c.challenge=p_challenge AND c.user_id=p_actor AND c.purpose='registration' FOR UPDATE;
    IF NOT FOUND OR challenge.consumed_at IS NOT NULL THEN
        RAISE EXCEPTION 'access key registration challenge already used' USING ERRCODE='42501',CONSTRAINT='access_key_registration_consumed';
    END IF;
    IF (challenge.issued_at,challenge.expires_at) IS DISTINCT FROM (p_issued,p_expires) THEN
        RAISE EXCEPTION 'access key registration challenge changed' USING ERRCODE='42501';
    END IF;
    SELECT s.id INTO held_session FROM ONLY kaname.human_sessions s
        WHERE s.user_id=p_actor AND s.ended_at IS NULL AND s.expires_at>transaction_timestamp()
        ORDER BY s.last_presented_at DESC,s.id COLLATE "C" LIMIT 1 FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'access key registration needs a fresh session' USING ERRCODE='42501',CONSTRAINT='access_key_registration_stale';
    END IF;

    PERFORM 1 FROM ONLY kaname.relation_fact f WHERE f.object_type='iam_user' AND f.object_id=p_actor
        AND f.relation='subject' AND f.subject='user:'||p_actor
        AND f.condition_name='' AND f.condition_params='{}'::jsonb FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'access key registration Grant denied' USING ERRCODE='42501',CONSTRAINT='access_key_registration_actor';
    END IF;

    -- Wait for existing unique-key writers before selecting the final clock.
    LOCK TABLE ONLY kaname.user_access_keys IN SHARE ROW EXCLUSIVE MODE;
    IF kaname.authority_access_key_registration_ready_v1(p_runtime,p_runtime_name,p_model,p_catalog,p_projector,p_revision,p_digest) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'access key registration enrollment changed' USING ERRCODE='55000';
    END IF;
    PERFORM 1 FROM ONLY kaname.own_ceilings WHERE kind='iam.user.accessKey' FOR SHARE;
    LOCK TABLE ONLY kaname.project_resource_quotas IN ROW EXCLUSIVE MODE;
    quota_key:=kaname._authority_crud_unique_key_v3('project_resource_quotas',
        jsonb_build_object('carrier_type','iam.user','carrier_id',p_actor,'kind','iam.user.accessKey'));
    PERFORM pg_advisory_xact_lock(1262569303,hashtext(quota_key));
    PERFORM 1 FROM ONLY kaname.project_resource_quotas
        WHERE carrier_type='iam.user' AND carrier_id=p_actor AND kind='iam.user.accessKey' FOR UPDATE;
    LOCK TABLE ONLY kaname.audit_outbox IN ROW EXCLUSIVE MODE;
    PERFORM pg_advisory_xact_lock(1262569298,hashtext(p_audit));
    IF EXISTS(SELECT FROM ONLY kaname.audit_outbox WHERE id=p_audit) THEN
        RAISE EXCEPTION 'access key registration audit ID is already present' USING ERRCODE='23505';
    END IF;

    CREATE TEMP TABLE pg_temp.kaname_access_key_registration(
        nonce uuid PRIMARY KEY,backend integer NOT NULL,transaction_id xid8 NOT NULL,invoker oid NOT NULL,
        entered_at timestamptz NOT NULL,actor text NOT NULL,account text NOT NULL,challenge bytea NOT NULL,
        issued timestamptz NOT NULL,expires timestamptz NOT NULL,held_session text NOT NULL,freshness_us bigint NOT NULL,
        revision bigint NOT NULL,digest text NOT NULL,image kaname.user_access_keys NOT NULL,image_digest bytea NOT NULL,
        audit text NOT NULL,writing boolean NOT NULL DEFAULT false
    ) ON COMMIT DROP;
    IF kaname._authority_access_key_registration_storage_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'access key registration preparation is not private' USING ERRCODE='42501';
    END IF;
    INSERT INTO pg_temp.kaname_access_key_registration(nonce,backend,transaction_id,invoker,entered_at,actor,account,
        challenge,issued,expires,held_session,freshness_us,revision,digest,image,image_digest,audit)
    VALUES((proof->>'nonce')::uuid,pg_backend_pid(),pg_current_xact_id(),session_user::regrole,(proof->>'decision_at')::timestamptz,
        p_actor,p_account,p_challenge,p_issued,p_expires,held_session,p_freshness_us,p_revision,p_digest,image,sha256(record_send(image)),p_audit);
    RETURN jsonb_build_object('handle',encode(handle,'hex'),'email',person.email);
END;
$prewait$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_access_key_registration_execute_v1(p_decision timestamptz)
RETURNS SETOF kaname.user_access_keys LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $execute$
DECLARE held record; proof jsonb; image kaname.user_access_keys%ROWTYPE; actual kaname.user_access_keys%ROWTYPE;
    audit jsonb; consumed timestamptz; failed_constraint text;
BEGIN
    IF pg_trigger_depth()<>0 OR kaname._authority_role_actor_login_current_v1() IS NULL
       OR kaname._authority_access_key_registration_storage_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'access key registration command was not prepared' USING ERRCODE='42501';
    END IF;
    SELECT * INTO STRICT held FROM ONLY pg_temp.kaname_access_key_registration c
        WHERE NOT c.writing AND c.backend=pg_backend_pid() AND c.transaction_id=pg_current_xact_id_if_assigned()
          AND c.invoker=session_user::regrole;
    proof:=kaname._authority_access_key_registration_frame_v1(true,held.revision,held.digest);
    IF p_decision IS NULL OR NOT isfinite(p_decision) OR p_decision<=held.entered_at
       OR p_decision IS DISTINCT FROM (proof->>'decision_at')::timestamptz OR held.nonce IS DISTINCT FROM (proof->>'nonce')::uuid THEN
        RAISE EXCEPTION 'access key registration final clock is unavailable' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS(SELECT FROM ONLY kaname.users u WHERE u.id=held.actor AND u.invite_status='ACTIVE'
                  AND u.email_verified_at IS NOT NULL AND coalesce(u.account_id,'')=held.account)
       OR NOT EXISTS(SELECT FROM ONLY kaname.relation_fact f WHERE f.object_type='iam_user' AND f.object_id=held.actor
                     AND f.relation='subject' AND f.subject='user:'||held.actor
                     AND f.condition_name='' AND f.condition_params='{}'::jsonb) THEN
        RAISE EXCEPTION 'access key registration Grant denied' USING ERRCODE='42501',CONSTRAINT='access_key_registration_actor';
    END IF;
    IF NOT EXISTS(SELECT FROM ONLY kaname.human_sessions s WHERE s.id=held.held_session AND s.user_id=held.actor
                  AND s.ended_at IS NULL AND s.expires_at>p_decision AND s.last_presented_at<=p_decision
                  AND s.last_presented_at>=p_decision-(held.freshness_us * interval '1 microsecond')) THEN
        RAISE EXCEPTION 'access key registration needs a fresh session' USING ERRCODE='42501',CONSTRAINT='access_key_registration_stale';
    END IF;
    IF held.issued>p_decision THEN
        RAISE EXCEPTION 'access key registration challenge starts after the final decision' USING ERRCODE='42501';
    END IF;
    IF held.expires<=p_decision THEN
        RAISE EXCEPTION 'access key registration challenge expired' USING ERRCODE='42501',CONSTRAINT='access_key_registration_expired';
    END IF;
    UPDATE ONLY kaname.access_key_challenges SET consumed_at=p_decision
        WHERE challenge=held.challenge AND user_id=held.actor AND purpose='registration' AND consumed_at IS NULL
          AND issued_at=held.issued AND expires_at=held.expires RETURNING consumed_at INTO consumed;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'access key registration challenge already used' USING ERRCODE='42501',CONSTRAINT='access_key_registration_consumed';
    END IF;
    IF consumed IS DISTINCT FROM p_decision THEN
        RAISE EXCEPTION 'access key registration challenge consumption changed' USING ERRCODE='42501';
    END IF;
    image:=held.image;
    UPDATE ONLY pg_temp.kaname_access_key_registration SET writing=true WHERE nonce=held.nonce;
    INSERT INTO kaname.user_access_keys SELECT (image).* RETURNING * INTO STRICT actual;
    IF record_send(actual) IS DISTINCT FROM record_send(image) OR EXISTS(SELECT FROM ONLY pg_temp.kaname_access_key_registration) THEN
        RAISE EXCEPTION 'access key registration differs from its exact image' USING ERRCODE='42501';
    END IF;
    audit:=jsonb_build_object('user_id',actual.user_id,'access_key_id',actual.id,'actor',held.actor,'algorithm',actual.algorithm);
    INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload)
    VALUES(held.audit,'iam.access_key.registered',nullif(held.account,''),audit);
    IF NOT EXISTS(SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=held.audit AND a.event_type='iam.access_key.registered'
            AND a.event_payload=audit AND a.tenant_account_id IS NOT DISTINCT FROM nullif(held.account,'')) THEN
        RAISE EXCEPTION 'access key registration audit was not written' USING ERRCODE='42501';
    END IF;
    RETURN NEXT actual;
EXCEPTION WHEN integrity_constraint_violation THEN
    GET STACKED DIAGNOSTICS failed_constraint=CONSTRAINT_NAME;
    RAISE EXCEPTION 'access key registration failed a storage constraint' USING ERRCODE=SQLSTATE,CONSTRAINT=failed_constraint;
END;
$execute$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_access_key_registration_ready_v1(p_runtime oid,p_runtime_name text,
    p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE owner_oid oid:=current_user::regrole; executor oid:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
    tab oid:='kaname.user_access_keys'::regclass;
BEGIN
    RETURN executor IS NOT NULL AND kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS TRUE
      AND (kaname._authority_access_key_registration_profile_v1(1,p_model,p_catalog,p_projector,p_revision,p_digest) IS TRUE
        OR kaname._authority_access_key_registration_profile_v1(2,p_model,p_catalog,p_projector,p_revision,p_digest) IS TRUE)
      AND EXISTS(SELECT FROM ONLY kaname.authority_bundle_handoff b WHERE b.singleton AND b.model_id=p_model
          AND encode(sha256(convert_to(b.model_source,'UTF8')),'hex')=p_model
          AND kaname._authority_user_token_issue_model_v1(b.model_source))
      AND EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace AND n.nspowner=c.relowner
          WHERE c.oid=tab AND c.relowner=owner_oid AND c.relkind='r' AND c.relpersistence='p'
            AND NOT(c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules)
            AND NOT EXISTS(SELECT FROM pg_inherits WHERE tab IN(inhrelid,inhparent))
            AND NOT(has_table_privilege(p_runtime,tab,'TRIGGER') OR has_table_privilege(executor,tab,'TRIGGER')))
      AND NOT EXISTS(SELECT FROM (VALUES ('authority_access_key_registration_row',23),
          ('authority_access_key_registration_no_truncate',34)) e(name,kind)
          WHERE NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=tab AND t.tgname=e.name AND t.tgtype=e.kind
             AND t.tgenabled='A' AND t.tgfoid='kaname._authority_access_key_registration_guard_v1()'::regprocedure
             AND NOT t.tgisinternal AND t.tgconstraint=0 AND t.tgparentid=0 AND NOT(t.tgdeferrable OR t.tginitdeferred)
             AND t.tgattr=''::int2vector AND t.tgnargs=0 AND t.tgargs=''::bytea AND t.tgqual IS NULL
             AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL))
      AND EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=tab AND t.tgname='user_access_keys_quota_count'
          AND t.tgfoid='kaname.quota_count()'::regprocedure AND t.tgenabled IN ('O','A') AND t.tgtype=13
          AND NOT t.tgisinternal AND t.tgconstraint=0 AND t.tgparentid=0
          AND encode(t.tgargs,'hex')='69616d2e757365722e6163636573734b657900757365725f696400' AND t.tgqual IS NULL)
      AND EXISTS(SELECT FROM pg_proc p WHERE p.oid='kaname.quota_count()'::regprocedure AND p.proowner=owner_oid
          AND NOT p.prosecdef AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='8a489518afe6d6a12f1d360b6d544f2ac7c6d466373451118af9d610f058d747')
      AND NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=tab AND (t.tgtype & 52)<>0 AND NOT t.tgisinternal
          AND t.tgname NOT IN ('authority_access_key_registration_row','authority_access_key_registration_no_truncate','user_access_keys_quota_count'))
      AND NOT EXISTS(SELECT FROM (VALUES
          ('_authority_user_token_issue_model_v1(text)','c2dd101faf7fee5222bd6b8c217afa069820e36c433dbff79da741d5c5c82c47',false,'i',false,'boolean',ARRAY['p_source']),
          ('_authority_access_key_registration_profile_v1(integer,text,text,text,bigint,text)','2880664d24bbf74ff25f8cfbc8454632273879602731226bf9bdd476d4159ff3',false,'s',false,'boolean',
            ARRAY['p_contract','p_model','p_catalog','p_projector','p_revision','p_digest']),
          ('_authority_access_key_registration_frame_v1(boolean,bigint,text)','a3c56491cc14c4a6ba88654b6bdb8066362af3aa5d1f477234e61eb7c7554320',false,'v',false,'jsonb',
            ARRAY['p_final','p_revision','p_digest']),
          ('_authority_access_key_registration_storage_v1()','94b8bdfd753c3eaae78804e4e542d63fe026ab6e24bd43377749a2391f77f9c3',false,'s',false,'boolean',NULL::text[]),
          ('_authority_access_key_registration_guard_v1()','f4784e38148ccffbe067e922460b1253e4ff4c6dfcc56ad5b4d198c9662d44aa',false,'v',false,'trigger',NULL::text[]),
          ('authority_access_key_registration_enter_gen1_v1(text,text,text,jsonb,oid,text)','0c8e0d0bd31f49d2d59be37fbad7181947400986579f079c011490c28c3a2211',true,'v',false,'timestamptz',
            ARRAY['p_model','p_catalog','p_projector','p_population','p_runtime','p_runtime_name']),
          ('authority_access_key_registration_prewait_v1(text,jsonb,text,bytea,timestamptz,timestamptz,bigint,text,oid,text,text,text,text,bigint,text)',
            'b92b1d5baafdf42340016de773e64e7e11943b90d1afe2996f784f7fa48bcc6b',true,'v',false,'jsonb',ARRAY['p_actor','p_image','p_account','p_challenge','p_issued','p_expires','p_freshness_us',
                'p_audit','p_runtime','p_runtime_name','p_model','p_catalog','p_projector','p_revision','p_digest']),
          ('authority_access_key_registration_execute_v1(timestamptz)','f48936f3a6285c1b37ababa8c57ddcc924e3b7ab4d1852bb490d9a3847767b5a',true,'v',true,'kaname.user_access_keys',ARRAY['p_decision'])
       ) e(signature,digest,service,vol,retset,ret,args)
       WHERE NOT EXISTS(SELECT FROM pg_proc f JOIN pg_language l ON l.oid=f.prolang
          WHERE f.oid=to_regprocedure('kaname.'||e.signature) AND f.proowner=owner_oid AND f.prokind='f' AND l.lanname='plpgsql'
            AND f.prosecdef=e.service AND f.provolatile::text=e.vol AND f.proparallel='u' AND f.proretset=e.retset
            AND f.prorettype=to_regtype(e.ret) AND NOT(f.proisstrict OR f.proleakproof)
            AND f.proargnames IS NOT DISTINCT FROM e.args AND f.proargmodes IS NULL AND f.proallargtypes IS NULL
            AND f.pronargdefaults=0 AND f.provariadic=0 AND f.prosupport=0 AND f.probin IS NULL AND f.prosqlbody IS NULL
            AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
            AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')=e.digest
            AND NOT EXISTS(SELECT FROM pg_proc sibling WHERE sibling.pronamespace=f.pronamespace
                 AND sibling.proname=f.proname AND sibling.oid<>f.oid)
            AND NOT EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
                 WHERE a.grantee<>owner_oid AND (NOT e.service OR a.grantee<>executor
                     OR a.grantor<>owner_oid OR a.is_grantable OR a.privilege_type<>'EXECUTE'))
            AND NOT has_function_privilege(p_runtime,f.oid,'EXECUTE')
            AND has_function_privilege(executor,f.oid,'EXECUTE')=e.service));
END;
$ready$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_access_key_registration_install_v1(p_runtime regrole,p_executor regrole,
    p_model text,p_catalog text,p_projector text,p_revision bigint,p_digest text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE item record; fn regprocedure; seat name;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_drain();
    IF NOT (kaname._authority_access_key_registration_profile_v1(1,p_model,p_catalog,p_projector,p_revision,p_digest) IS TRUE
         OR kaname._authority_access_key_registration_profile_v1(2,p_model,p_catalog,p_projector,p_revision,p_digest) IS TRUE)
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_bundle_handoff b WHERE b.singleton AND b.model_id=p_model
           AND encode(sha256(convert_to(b.model_source,'UTF8')),'hex')=p_model
           AND kaname._authority_user_token_issue_model_v1(b.model_source)) THEN
        RAISE EXCEPTION 'access key registration installation requires its signed identity' USING ERRCODE='42501';
    END IF;
    SELECT e.role_name INTO seat FROM ONLY kaname.authority_role_actor_login e
        JOIN pg_roles r ON (r.oid,r.rolname)=(e.runtime_oid,e.runtime_name)
        JOIN pg_roles s ON (s.oid,s.rolname)=(e.role_oid,e.role_name)
        WHERE e.singleton AND e.runtime_oid=p_runtime::oid AND e.role_oid=p_executor::oid AND e.runtime_oid<>e.role_oid
          AND kaname._authority_role_actor_ordinary_login_v1(e.runtime_oid)
          AND kaname._authority_role_actor_ordinary_login_v1(e.role_oid)
          AND NOT EXISTS(SELECT FROM pg_auth_members WHERE roleid=e.role_oid);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'access key registration installation requires an independent executor' USING ERRCODE='42501';
    END IF;
    LOCK TABLE ONLY kaname.user_access_keys IN ACCESS EXCLUSIVE MODE;
    FOREACH fn IN ARRAY ARRAY[
        'kaname.authority_access_key_registration_ready_v1(oid,text,text,text,text,bigint,text)'::regprocedure,
        'kaname.authority_access_key_registration_enter_gen1_v1(text,text,text,jsonb,oid,text)'::regprocedure,
        'kaname.authority_access_key_registration_prewait_v1(text,jsonb,text,bytea,timestamptz,timestamptz,bigint,text,oid,text,text,text,text,bigint,text)'::regprocedure,
        'kaname.authority_access_key_registration_execute_v1(timestamptz)'::regprocedure
    ] LOOP
        FOR item IN SELECT a.grantee,r.rolname FROM pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
                CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
        END LOOP;
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,seat);
    END LOOP;
    ALTER TABLE kaname.user_access_keys ENABLE ALWAYS TRIGGER authority_access_key_registration_row;
    ALTER TABLE kaname.user_access_keys ENABLE ALWAYS TRIGGER authority_access_key_registration_no_truncate;
END;
$install$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE item record;
BEGIN
    FOR item IN SELECT p.oid::regprocedure AS fn,a.grantee,r.rolname FROM pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.pronamespace='kaname'::regnamespace AND p.proname IN(
          '_authority_access_key_registration_profile_v1','_authority_access_key_registration_frame_v1',
          '_authority_access_key_registration_storage_v1','_authority_access_key_registration_guard_v1',
          'authority_access_key_registration_enter_gen1_v1','authority_access_key_registration_prewait_v1',
          'authority_access_key_registration_execute_v1','authority_access_key_registration_ready_v1',
          'authority_access_key_registration_install_v1') AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',item.fn,
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
LOCK TABLE ONLY kaname.user_access_keys IN ACCESS EXCLUSIVE MODE;
-- +goose StatementBegin
DO $down$
BEGIN
    IF EXISTS(SELECT FROM pg_trigger WHERE tgrelid='kaname.user_access_keys'::regclass
        AND tgname IN('authority_access_key_registration_row','authority_access_key_registration_no_truncate') AND tgenabled<>'D') THEN
        RAISE EXCEPTION 'deactivate access key registration admission before downgrade' USING ERRCODE='55000';
    END IF;
END;
$down$;
-- +goose StatementEnd
DROP TRIGGER authority_access_key_registration_no_truncate ON kaname.user_access_keys;
DROP TRIGGER authority_access_key_registration_row ON kaname.user_access_keys;
DROP FUNCTION kaname.authority_access_key_registration_install_v1(regrole,regrole,text,text,text,bigint,text);
DROP FUNCTION kaname.authority_access_key_registration_ready_v1(oid,text,text,text,text,bigint,text);
DROP FUNCTION kaname.authority_access_key_registration_execute_v1(timestamptz);
DROP FUNCTION kaname.authority_access_key_registration_prewait_v1(text,jsonb,text,bytea,timestamptz,timestamptz,bigint,text,oid,text,text,text,text,bigint,text);
DROP FUNCTION kaname.authority_access_key_registration_enter_gen1_v1(text,text,text,jsonb,oid,text);
DROP FUNCTION kaname._authority_access_key_registration_guard_v1();
DROP FUNCTION kaname._authority_access_key_registration_storage_v1();
DROP FUNCTION kaname._authority_access_key_registration_frame_v1(boolean,bigint,text);
DROP FUNCTION kaname._authority_access_key_registration_profile_v1(integer,text,text,text,bigint,text);
