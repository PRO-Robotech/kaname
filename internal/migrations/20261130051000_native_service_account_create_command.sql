-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Signed first native insertion with protected access labels.
-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

CREATE TABLE kaname.authority_sa_create_executor (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    runtime_oid oid NOT NULL, runtime_name name NOT NULL,
    executor_oid oid NOT NULL, executor_name name NOT NULL,
    CHECK(runtime_oid<>executor_oid)
);

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_sa_create_proof_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $proof$
DECLARE proof jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    proof:=kaname.authority_protocol_attestation();
    IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed'
       OR proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR proof->>'nonce' IS NULL OR proof->>'decision_at' IS NULL
       OR (proof->>'invoker_oid')::oid IS DISTINCT FROM (kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
           CROSS JOIN ONLY kaname.authority_semantic_identity a
           WHERE c.singleton AND a.singleton AND
             ((c.required_contract=2 AND a.phase='active'
               AND proof->>'writer_contract'='2' AND proof->>'purpose'='decision')
              OR (c.required_contract=1 AND c.staged_contract=1 AND a.phase IN ('prepared','active')
               AND proof->>'writer_contract'='1' AND proof->>'purpose'='participant'))) THEN
        RAISE EXCEPTION 'native service account creation requires a current signed resource transaction' USING ERRCODE='42501';
    END IF;
    RETURN proof;
END;
$proof$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_sa_create_complete_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $complete$
DECLARE proof jsonb; command jsonb; final_at timestamptz;
BEGIN
    IF TG_OP<>'INSERT' OR TG_WHEN<>'AFTER' OR TG_LEVEL<>'ROW' THEN
        RAISE EXCEPTION 'native service account creation completion origin differs' USING ERRCODE='42501';
    END IF;
    proof:=kaname._authority_sa_create_proof_v1();
    command:=kaname._authority_sequence_store_v3()->'frozen';
    IF TG_RELID IS DISTINCT FROM (command->>'state_oid')::oid
       OR TG_RELID IS DISTINCT FROM to_regclass('pg_temp.kaname_sa_create_command')::oid
       OR NOT EXISTS(SELECT FROM pg_catalog.pg_class WHERE oid=TG_RELID AND relnamespace=pg_my_temp_schema()
                     AND relowner=current_user::regrole AND relpersistence='t' AND relkind='r') THEN
        RAISE EXCEPTION 'native service account creation completion state differs' USING ERRCODE='42501';
    END IF;
    SELECT c.completed_at INTO final_at FROM ONLY pg_temp.kaname_sa_create_command c
        WHERE c.nonce=(proof->>'nonce')::uuid AND c.nonce=NEW.nonce AND c.phase='completed';
    IF final_at IS NULL OR final_at IS DISTINCT FROM (proof->>'decision_at')::timestamptz THEN
        RAISE EXCEPTION 'native service account creation is incomplete' USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_sequence_complete_v3();
    RETURN NULL;
END;
$complete$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_sa_create_insert_origin_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $origin$
DECLARE proof jsonb; program jsonb; command jsonb; image jsonb; decision_at timestamptz;
BEGIN
    proof:=kaname._authority_sa_create_proof_v1();
    program:=kaname._authority_sequence_store_v3();
    command:=program->'frozen';
    decision_at:=(proof->>'decision_at')::timestamptz;
    IF program->>'family' IS DISTINCT FROM 'resource'
       OR command->>'kind' IS DISTINCT FROM 'service_account.create'
       OR (program->>'decision_at')::timestamptz IS DISTINCT FROM decision_at
       OR program->'selected' IS NULL OR program->'selected'='null'::jsonb
       OR NOT EXISTS(SELECT FROM pg_catalog.pg_class WHERE oid=to_regclass('pg_temp.kaname_sa_create_command')
           AND oid=(command->>'state_oid')::oid AND relnamespace=pg_my_temp_schema()
           AND relowner=current_user::regrole AND relkind='r' AND relpersistence='t') THEN
        RAISE EXCEPTION 'native service account creation journal origin differs' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_sa_create_command SET phase='checked'
        WHERE nonce=(proof->>'nonce')::uuid AND phase='inserting' AND completed_at IS NULL
        RETURNING new_image INTO image;
    IF image IS DISTINCT FROM ((command->'service_account')||jsonb_build_object('created_at',decision_at))
       OR image IS NULL THEN
        RAISE EXCEPTION 'native service account creation has no held insertion' USING ERRCODE='42501';
    END IF;
    RETURN jsonb_build_object('new',image);
END;
$origin$;
-- +goose StatementEnd

-- The immutable label trigger consumes the exact owner marker first.
-- This second guard also protects empty labels after current-contract enrollment.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_sa_create_insert_guard_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE proof jsonb; command jsonb; image jsonb;
BEGIN
    IF TG_RELID IS DISTINCT FROM 'kaname.service_accounts'::regclass::oid
       OR TG_OP<>'INSERT' OR TG_WHEN<>'BEFORE' OR TG_LEVEL<>'ROW' THEN
        RAISE EXCEPTION 'invalid native service account creation origin' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS(SELECT FROM ONLY kaname.authority_sa_create_executor WHERE singleton)
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_semantic_identity WHERE singleton AND phase IN ('prepared','active')) THEN
        RETURN NEW;
    END IF;
    proof:=kaname._authority_sa_create_proof_v1();
    command:=kaname._authority_sequence_store_v3()->'frozen';
    IF command->>'kind' IS DISTINCT FROM 'service_account.create'
       OR NOT EXISTS(SELECT FROM pg_catalog.pg_class WHERE oid=to_regclass('pg_temp.kaname_sa_create_command')
           AND oid=(command->>'state_oid')::oid AND relnamespace=pg_my_temp_schema()
           AND relowner=current_user::regrole AND relkind='r' AND relpersistence='t') THEN
        RAISE EXCEPTION 'native service account requires its held creation command' USING ERRCODE='42501';
    END IF;
    SELECT c.new_image INTO image FROM ONLY pg_temp.kaname_sa_create_command c
        WHERE c.nonce=(proof->>'nonce')::uuid AND c.phase='checked' AND c.completed_at IS NULL;
    IF image IS DISTINCT FROM to_jsonb(NEW) THEN
        RAISE EXCEPTION 'native service account creation guard differs from exact NEW' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END;
$guard$;
-- +goose StatementEnd

CREATE TRIGGER service_accounts_create_command_guard BEFORE INSERT ON kaname.service_accounts
    FOR EACH ROW EXECUTE FUNCTION kaname._authority_sa_create_insert_guard_v1();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_sa_create_reserve_v1(p_reads integer) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $reserve$
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    RETURN kaname._authority_sequence_reserve_v3('resource',jsonb_build_array(
        jsonb_build_object('ordinal',1,'table','resource_journal','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction'),
        jsonb_build_object('ordinal',2,'table','fga_outbox','origin','{}'::jsonb,'row','{}'::jsonb,'stamp','transaction')),p_reads);
END;
$reserve$;
-- +goose StatementEnd

-- No generic resource participant entry is granted to the enrolled executor.
-- Escrow the only two admissible sequence effects before returning this join.
-- +goose StatementBegin
CREATE FUNCTION kaname.authority_sa_create_enter_prepared_v1(p_account text,p_model text,p_catalog text,
    p_projector text,p_population jsonb,p_runtime oid,p_runtime_name text) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $entry$
DECLARE proof jsonb; at_time timestamptz; seq_reads integer; role_name text;
BEGIN
    IF kaname.authority_sa_create_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true OR pg_trigger_depth()<>0
       OR current_setting('transaction_isolation') IS DISTINCT FROM 'read committed'
       OR coalesce(p_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
       OR to_regclass('pg_temp.kaname_sa_create_entry') IS NOT NULL
       OR to_regclass('pg_temp.kaname_sa_create_command') IS NOT NULL THEN
        RAISE EXCEPTION 'native service account prepared entry differs' USING ERRCODE='42501';
    END IF;
    at_time:=kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],
        jsonb_build_array(jsonb_build_object('kind','account','id',p_account)),
        'resource',p_model,p_catalog,p_projector,'participant',p_population);
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'resource' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'purpose' IS DISTINCT FROM 'participant' OR proof->>'writer_contract' IS DISTINCT FROM '1'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'
       OR proof->>'invoker_oid' IS DISTINCT FROM (kaname._authority_role_actor_login_current_v1()->>'invoker_oid')
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
           CROSS JOIN ONLY kaname.authority_semantic_identity a
           WHERE c.singleton AND a.singleton AND c.required_contract=1 AND c.staged_contract=1 AND a.phase IN ('prepared','active')) THEN
        RAISE EXCEPTION 'native service account entry requires signed Gen1 participant' USING ERRCODE='42501';
    END IF;
    LOCK TABLE ONLY kaname.resource_journal, ONLY kaname.fga_outbox IN ROW EXCLUSIVE MODE NOWAIT;
    seq_reads:=kaname._authority_sa_create_reserve_v1(12);
    CREATE TEMP TABLE kaname_sa_create_entry(nonce uuid PRIMARY KEY,account_id text NOT NULL,seq_reads integer NOT NULL) ON COMMIT DROP;
    REVOKE ALL ON pg_temp.kaname_sa_create_entry FROM PUBLIC;
    FOR role_name IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE c.oid='pg_temp.kaname_sa_create_entry'::regclass AND a.grantee<>c.relowner
    LOOP EXECUTE format('REVOKE ALL ON pg_temp.kaname_sa_create_entry FROM %I',role_name); END LOOP;
    INSERT INTO pg_temp.kaname_sa_create_entry VALUES((proof->>'nonce')::uuid,p_account,seq_reads);
    RETURN at_time;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'native service account prepared entry changed' USING ERRCODE='40001';
END;
$entry$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_sa_create_prewait_v1(p_sa jsonb,p_actor_type text,p_actor_id text,
    p_audit text,p_rows integer,p_reads integer,p_runtime oid,p_runtime_name text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE
    proof jsonb;
    program jsonb;
    seq_reads integer;
    sid text:=p_sa->>'id';
    aid text:=p_sa->>'account_id';
    account_present boolean;
    id_present boolean;
    name_present boolean;
    latent boolean;
    quota_limit bigint;
    image jsonb;
    journal jsonb;
    pointer jsonb;
    compile jsonb;
    receipt jsonb;
    rec_id bigint;
    used_rows integer:=24;
    used_reads integer:=48;
    role_name text;
BEGIN
    IF kaname.authority_sa_create_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true OR pg_trigger_depth()<>0 THEN
        RAISE EXCEPTION 'native service account creation executor pair differs' USING ERRCODE='42501';
    END IF;
    proof:=kaname._authority_sa_create_proof_v1();
    IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 60 AND 4096 THEN
        RAISE EXCEPTION 'native service account creation budget exhausted' USING ERRCODE='54000';
    END IF;
    IF jsonb_typeof(p_sa) IS DISTINCT FROM 'object' OR octet_length(p_sa::text)>8388608
       OR (p_sa-ARRAY['id','account_id','name','description','labels','access_labels']) IS DISTINCT FROM '{}'::jsonb
       OR NOT (p_sa ?& ARRAY['id','account_id','name','description','labels','access_labels'])
       OR EXISTS(SELECT FROM unnest(ARRAY['id','account_id','name','description']) f(key)
           WHERE jsonb_typeof(p_sa->f.key) IS DISTINCT FROM 'string')
       OR coalesce(sid,'') COLLATE "C" !~ '^sva[a-zA-Z0-9_-]{1,61}$'
       OR coalesce(aid,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'
       OR p_sa->>'name' COLLATE "C" !~ '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'
       OR length(p_sa->>'description')>256 OR kaname.labels_valid(p_sa->'labels') IS DISTINCT FROM true
       OR kaname.access_labels_valid_v1(p_sa->'access_labels') IS DISTINCT FROM true
       OR p_actor_type IS NULL OR p_actor_type NOT IN ('user','service_account')
       OR coalesce(p_actor_id,'') COLLATE "C" !~ '^[^:#*[:space:][:cntrl:]]{1,64}$'
       OR coalesce(p_audit,'') COLLATE "C" !~ '^evt_[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{20,30}$' THEN
        RAISE EXCEPTION 'invalid native service account creation image' USING ERRCODE='22023';
    END IF;
    IF to_regclass('pg_temp.kaname_sa_create_command') IS NOT NULL THEN
        RAISE EXCEPTION 'native service account creation command already present' USING ERRCODE='42501';
    END IF;
    program:=kaname._authority_sequence_store_v3();
    IF proof->>'writer_contract'='1' THEN
        IF program->>'family' IS DISTINCT FROM 'resource' OR program->'frozen' IS DISTINCT FROM '{}'::jsonb
           OR program->'selected' IS DISTINCT FROM 'null'::jsonb
           OR NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=to_regclass('pg_temp.kaname_sa_create_entry')
               AND c.relnamespace=pg_my_temp_schema() AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
               AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)) THEN
            RAISE EXCEPTION 'native service account creation lacks prepared entry' USING ERRCODE='42501';
        END IF;
        SELECT e.seq_reads INTO seq_reads FROM ONLY pg_temp.kaname_sa_create_entry e
            WHERE e.nonce=(proof->>'nonce')::uuid AND e.account_id=aid;
        IF NOT FOUND THEN RAISE EXCEPTION 'native service account creation account differs from prepared entry' USING ERRCODE='42501';END IF;
        used_reads:=used_reads+seq_reads;
    ELSIF program IS NOT NULL OR to_regclass('pg_temp.kaname_sa_create_entry') IS NOT NULL THEN
        RAISE EXCEPTION 'native service account creation sequence already present' USING ERRCODE='42501';
    END IF;

    -- The signed global fence precedes absent identity and policy predicates.
    -- Relation/key locks below reserve every native key touched by the insert.
    IF NOT pg_try_advisory_xact_lock(hashtextextended('kaname.resource_registration_writers',0)) THEN
        RAISE EXCEPTION 'native service account creation registration writer busy' USING ERRCODE='40001';
    END IF;
    LOCK TABLE ONLY kaname.service_accounts, ONLY kaname.relation_fact IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    LOCK TABLE ONLY kaname.authority_policy_epoch IN EXCLUSIVE MODE NOWAIT;
    LOCK TABLE ONLY kaname.own_ceilings, ONLY kaname.authority_access_label_definition IN SHARE MODE NOWAIT;
    LOCK TABLE ONLY kaname.audit_outbox, ONLY kaname.resource_reconcile_outbox, ONLY kaname.fga_outbox,
               ONLY kaname.resource_journal, ONLY kaname.project_resource_quotas IN ROW EXCLUSIVE MODE NOWAIT;
    PERFORM id FROM ONLY kaname.accounts WHERE id=aid FOR KEY SHARE NOWAIT;
    account_present:=FOUND;
    SELECT EXISTS(SELECT FROM ONLY kaname.service_accounts WHERE id=sid),
           EXISTS(SELECT FROM ONLY kaname.service_accounts WHERE account_id=aid AND name=p_sa->>'name')
        INTO id_present,name_present;
    SELECT oc.limit_value INTO quota_limit FROM ONLY kaname.own_ceilings oc WHERE kind='iam.serviceAccount.credential';
    IF NOT pg_try_advisory_xact_lock(1262569303,hashtext(kaname._authority_crud_unique_key_v3('service_accounts',p_sa)))
       OR NOT pg_try_advisory_xact_lock(1262569303,hashtext(kaname._authority_crud_unique_key_v3('project_resource_quotas',
           jsonb_build_object('carrier_type','iam.serviceAccount','carrier_id',sid,'kind','iam.serviceAccount.credential')))) THEN
        RAISE EXCEPTION 'native service account creation keys busy' USING ERRCODE='40001';
    END IF;
    latent:=EXISTS(SELECT FROM ONLY kaname.cluster_admin_grants WHERE subject_type='service_account' AND subject_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.access_bindings WHERE subject_type='service_account' AND subject_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.access_binding_subjects WHERE subject_type='service_account' AND subject_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.group_members WHERE member_type='service_account' AND member_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.grant_delegations WHERE active_delegate_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.service_accounts WHERE created_by_type='service_account' AND created_by_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.producer_source_receipt WHERE active AND subject_type='service_account' AND subject_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE subject='service_account:'||sid)
       OR EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE object_type='iam_service_account' AND object_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.resource_mirror WHERE object_type='iam.serviceAccount' AND object_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.object_project_binding WHERE object_type='iam_service_account' AND object_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.producer_source_receipt WHERE object_type='iam_service_account' AND object_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.producer_source_receipt WHERE catalog_type='iam.serviceAccount' AND object_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.public_read_publication WHERE object_type='iam_service_account' AND object_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.resource_registration_scope WHERE object_type='iam_service_account' AND object_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.resource_registration_pointer WHERE object_type='iam_service_account' AND object_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.resource_registration_retirement WHERE object_type='iam_service_account' AND object_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.resource_parent_edge WHERE object_type='iam_service_account' AND object_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.resource_parent_edge WHERE parent_type='iam_service_account' AND parent_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.access_binding_target_members WHERE object_type='iam.serviceAccount' AND object_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE object='iam_service_account:'||sid)
       OR EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE member_object_type='iam.serviceAccount' AND member_object_id=sid)
       OR EXISTS(SELECT FROM ONLY kaname.project_resource_quotas WHERE carrier_type='iam.serviceAccount' AND carrier_id=sid
                  AND kind='iam.serviceAccount.credential');

    image:=p_sa||jsonb_build_object('enabled',true,'created_by_type',p_actor_type,'created_by_id',p_actor_id);
    -- Keep constraint witnesses and access label outcomes in the owner frame
    -- until the caller has refreshed its create authorization at final time.
    IF account_present AND NOT (id_present OR name_present OR latent) AND image->'access_labels'<>'{}'::jsonb THEN
        BEGIN
            compile:=kaname._authority_resource_access_label_requirements_v1('service_account',
                image||jsonb_build_object('access_labels','{}'::jsonb),image,p_rows-used_rows,p_reads-used_reads);
            used_rows:=used_rows+(compile->>'rows')::integer;
            used_reads:=used_reads+(compile->>'reads')::integer;
            receipt:=kaname._authority_resource_access_label_sources_hold_v1(p_actor_type,p_actor_id,
                compile->'requirements',p_rows-used_rows,p_reads-used_reads);
            used_rows:=used_rows+(receipt->>'rows')::integer;
            used_reads:=used_reads+(receipt->>'reads')::integer;
        EXCEPTION WHEN insufficient_privilege THEN
            receipt:=NULL;
        END;
    END IF;
    rec_id:=nextval('kaname.resource_reconcile_outbox_id_seq');
    IF rec_id<=0 OR NOT pg_try_advisory_xact_lock(1262569298,hashtext(p_audit))
       OR NOT pg_try_advisory_xact_lock(1262569299,hashtext(rec_id::text))
       OR EXISTS(SELECT FROM ONLY kaname.audit_outbox WHERE id=p_audit)
       OR EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox WHERE id=rec_id) THEN
        RAISE EXCEPTION 'native service account creation event keys changed' USING ERRCODE='40001';
    END IF;
    journal:=jsonb_build_object('resource_kind','iam_service_account','resource_id',sid,
        'project_id',kaname.resource_journal_project('iam_service_account',image),
        'scope',kaname.resource_journal_scope('iam_service_account',image),
        'event_type','CREATED','payload',jsonb_build_object('id',sid));
    pointer:=jsonb_build_object('event_type','fga.tuple.write','payload',
        jsonb_build_object('user','account:'||aid,'relation','account','object','iam_service_account:'||sid));
    IF proof->>'writer_contract'='2' THEN
        used_reads:=used_reads+kaname._authority_sa_create_reserve_v1(p_reads-used_reads);
    END IF;
    CREATE TEMP TABLE kaname_sa_create_command(
        nonce uuid PRIMARY KEY, account_present boolean NOT NULL, id_present boolean NOT NULL,
        name_present boolean NOT NULL, latent boolean NOT NULL, phase text NOT NULL DEFAULT 'prepared',
        new_image jsonb, completed_at timestamptz
    ) ON COMMIT DROP;
    REVOKE ALL ON pg_temp.kaname_sa_create_command FROM PUBLIC;
    FOR role_name IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE c.oid='pg_temp.kaname_sa_create_command'::regclass AND a.grantee<>c.relowner
    LOOP EXECUTE format('REVOKE ALL ON pg_temp.kaname_sa_create_command FROM %I',role_name); END LOOP;
    CREATE CONSTRAINT TRIGGER sa_create_complete AFTER INSERT ON pg_temp.kaname_sa_create_command
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaname._authority_sa_create_complete_v1();
    INSERT INTO pg_temp.kaname_sa_create_command(nonce,account_present,id_present,name_present,latent)
        VALUES ((proof->>'nonce')::uuid,account_present,id_present,name_present,latent);
    PERFORM kaname._authority_sequence_freeze_v3(jsonb_build_object('kind','service_account.create',
        'state_oid','pg_temp.kaname_sa_create_command'::regclass::oid,'service_account',image,
        'audit_id',p_audit,'reconcile_id',rec_id,'pointer',pointer,'journal',journal,
        'requirements',compile->'requirements','receipt',receipt,'quota_limit',quota_limit));
    RETURN jsonb_build_object('rows',used_rows,'reads',used_reads);
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'native service account creation changed while preparing' USING ERRCODE='40001';
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_sa_create_apply_v1(p_decision timestamptz,p_rows integer,p_reads integer,
    p_runtime oid,p_runtime_name text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE
    proof jsonb;
    program jsonb;
    command jsonb;
    body jsonb;
    actual jsonb;
    held record;
    applied jsonb;
    quota jsonb;
    aid text;
    sid text;
    stamp timestamptz:=transaction_timestamp();
    affected integer;
BEGIN
    IF kaname.authority_sa_create_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true OR pg_trigger_depth()<>0 THEN
        RAISE EXCEPTION 'native service account creation executor pair differs' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN 16 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 24 AND 4096 THEN
        RAISE EXCEPTION 'native service account execution budget exhausted' USING ERRCODE='54000';
    END IF;
    proof:=kaname._authority_sa_create_proof_v1();
    program:=kaname._authority_sequence_store_v3();
    command:=program->'frozen';
    IF program->>'family' IS DISTINCT FROM 'resource' OR command->>'kind' IS DISTINCT FROM 'service_account.create'
       OR program->'selected' IS DISTINCT FROM 'null'::jsonb OR p_decision IS NULL OR NOT isfinite(p_decision)
       OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM p_decision
       OR (program->>'staged_decision_at')::timestamptz IS NULL OR (program->>'staged_decision_at')::timestamptz>=p_decision
       OR NOT EXISTS(SELECT FROM pg_catalog.pg_class WHERE oid=to_regclass('pg_temp.kaname_sa_create_command')
           AND oid=(command->>'state_oid')::oid AND relnamespace=pg_my_temp_schema()
           AND relowner=current_user::regrole AND relkind='r' AND relpersistence='t') THEN
        RAISE EXCEPTION 'native service account creation needs its refreshed clock and held command' USING ERRCODE='42501';
    END IF;
    SELECT c.account_present,c.id_present,c.name_present,c.latent INTO held FROM ONLY pg_temp.kaname_sa_create_command c
        WHERE c.nonce=(proof->>'nonce')::uuid AND c.phase='prepared' AND c.completed_at IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'native service account creation command consumed' USING ERRCODE='42501';END IF;
    IF NOT held.account_present THEN
        RAISE EXCEPTION 'service account account missing' USING ERRCODE='23503',CONSTRAINT='service_accounts_account_fk';
    END IF;
    IF held.id_present THEN
        RAISE EXCEPTION 'service account id already exists' USING ERRCODE='23505',CONSTRAINT='service_accounts_pkey';
    END IF;
    IF held.name_present THEN
        RAISE EXCEPTION 'service account name already exists' USING ERRCODE='23505',CONSTRAINT='service_accounts_account_name_unique';
    END IF;
    IF held.latent THEN
        RAISE EXCEPTION 'service account identity has prior authority' USING ERRCODE='42501',CONSTRAINT='service_account_create_identity_residue';
    END IF;
    body:=(command->'service_account')||jsonb_build_object('created_at',p_decision);
    IF body->'access_labels'<>'{}'::jsonb AND jsonb_typeof(command->'receipt') IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'service account access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='service_account_create_apply';
    END IF;
    IF body->'access_labels'='{}'::jsonb THEN
        applied:=jsonb_build_object('rows',0,'reads',0);
    ELSE
        IF command#>'{receipt,actor}' IS DISTINCT FROM jsonb_build_object('type',body->>'created_by_type','id',body->>'created_by_id') THEN
            RAISE EXCEPTION 'native service account creation actor differs' USING ERRCODE='42501';
        END IF;
        BEGIN
            applied:=kaname._authority_resource_access_label_sources_require_v1(command->'receipt',
                command->'requirements',p_decision,p_rows-16,p_reads-23);
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE EXCEPTION 'service account access label Apply unavailable' USING ERRCODE='42501',CONSTRAINT='service_account_create_apply';
        END;
    END IF;
    aid:=body->>'account_id';
    sid:=body->>'id';
    PERFORM kaname._authority_sequence_bind_v3(jsonb_build_array(
        jsonb_build_object('ordinal',1,'origin',jsonb_build_object('table','service_accounts',
           'operation','INSERT','when','AFTER','old',NULL,'new',body),'row',command->'journal'),
        jsonb_build_object('ordinal',2,'origin',jsonb_build_object('family','service_account.create','id',sid),'row',command->'pointer')),p_decision);
    UPDATE ONLY pg_temp.kaname_sa_create_command SET phase='inserting',new_image=body
        WHERE nonce=(proof->>'nonce')::uuid AND phase='prepared';
    INSERT INTO kaname.service_accounts AS s(id,account_id,name,description,created_at,enabled,labels,created_by_type,created_by_id,access_labels)
        VALUES (sid,aid,body->>'name',body->>'description',p_decision,true,body->'labels',
                body->>'created_by_type',body->>'created_by_id',body->'access_labels')
        RETURNING to_jsonb(s) INTO STRICT actual;
    IF actual IS DISTINCT FROM body THEN
        RAISE EXCEPTION 'native service account creation insert image differs' USING ERRCODE='40001';
    END IF;
    SELECT to_jsonb(q) INTO quota FROM ONLY kaname.project_resource_quotas q
        WHERE q.carrier_type='iam.serviceAccount' AND q.carrier_id=sid AND q.kind='iam.serviceAccount.credential';
    IF (command->'quota_limit'='null'::jsonb AND quota IS NOT NULL)
       OR (command->'quota_limit'<>'null'::jsonb AND quota IS DISTINCT FROM jsonb_build_object(
           'carrier_type','iam.serviceAccount','carrier_id',sid,'kind','iam.serviceAccount.credential',
           'used',0,'limit_value',command->'quota_limit','source_scope','DEFAULT','source_scope_id','',
           'limit_revision',0,'synced_at',stamp,'account_id',aid,'created_at',stamp,'updated_at',stamp)) THEN
        RAISE EXCEPTION 'native service account creation quota image differs' USING ERRCODE='40001';
    END IF;
    INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload,status,attempts,created_at,next_attempt_at)
        VALUES (command->>'audit_id','iam.service_account.created',aid,jsonb_build_object('actor',body->>'created_by_id',
           'resource_type','service_account','resource_id',sid,'account_id',aid,'name',body->>'name'),'pending',0,stamp,stamp);
    INSERT INTO kaname.fga_outbox(event_type,payload,created_at)
        VALUES (command#>>'{pointer,event_type}',command#>'{pointer,payload}',stamp);
    INSERT INTO kaname.resource_reconcile_outbox(id,object_type,object_id,event_type,created_at)
        OVERRIDING SYSTEM VALUE VALUES ((command->>'reconcile_id')::bigint,'iam.serviceAccount',sid,'mirror.upsert',stamp);
    IF NOT EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE object_type='iam_service_account' AND object_id=sid
         AND relation='account' AND subject='account:'||aid AND condition_name='' AND condition_params='{}'::jsonb) THEN
        RAISE EXCEPTION 'native service account creation structural fact was not folded' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY pg_temp.kaname_sa_create_command SET phase='completed',completed_at=p_decision
        WHERE nonce=(proof->>'nonce')::uuid AND phase='checked' AND completed_at IS NULL;
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN RAISE EXCEPTION 'native service account creation completion lifetime differs' USING ERRCODE='42501';END IF;
    PERFORM kaname._authority_sequence_complete_v3();
    RETURN jsonb_build_object('service_account',actual,'decision_at',p_decision,
        'rows',16+(applied->>'rows')::integer,'reads',23+(applied->>'reads')::integer);
END;
$apply$;
-- +goose StatementEnd

-- Validate the closed functions and their ACLs from the enrolled session.
-- +goose StatementBegin
CREATE FUNCTION kaname.authority_sa_create_ready_v1(p_runtime oid,p_runtime_name text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE root oid:=current_user::regrole;
    executor oid:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
BEGIN
    RETURN executor IS NOT NULL
        AND kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS TRUE
        AND EXISTS(SELECT FROM ONLY kaname.authority_sa_create_executor c WHERE c.singleton
            AND c.runtime_oid=p_runtime AND c.runtime_name::text=p_runtime_name
            AND c.executor_oid=executor AND c.executor_name=session_user)
        AND EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_sa_create_executor'::regclass
            AND c.relkind='r' AND c.relpersistence='p' AND c.relowner=root AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
            AND has_table_privilege(p_runtime,c.oid,'SELECT')
            AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
                WHERE a.grantee<>root AND (a.grantee<>p_runtime OR a.privilege_type<>'SELECT' OR a.is_grantable))
            AND NOT EXISTS(SELECT FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attacl IS NOT NULL)
            AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE c.oid IN(i.inhparent,i.inhrelid)))
        AND EXISTS(SELECT FROM pg_catalog.pg_trigger t WHERE t.tgrelid='kaname.service_accounts'::regclass
            AND t.tgname='service_accounts_create_command_guard'
            AND t.tgfoid='kaname._authority_sa_create_insert_guard_v1()'::regprocedure
            AND t.tgenabled='O' AND t.tgtype=7 AND NOT t.tgisinternal AND t.tgnargs=0 AND t.tgqual IS NULL)
        AND NOT has_any_column_privilege(executor,'kaname.service_accounts','INSERT')
        AND NOT has_table_privilege(executor,'kaname.service_accounts','TRIGGER,TRUNCATE')
        AND has_table_privilege(p_runtime,'kaname.service_accounts','SELECT')
        AND has_table_privilege(p_runtime,'kaname.service_accounts','INSERT')
        AND has_table_privilege(executor,'kaname.service_accounts','SELECT')
        AND has_table_privilege(p_runtime,'kaname.project_resource_quotas','INSERT')
        AND has_table_privilege(p_runtime,'kaname.own_ceilings','SELECT')
        AND NOT EXISTS(SELECT FROM unnest(ARRAY['audit_outbox','fga_outbox','resource_journal','resource_reconcile_outbox']) t(name)
            WHERE NOT has_table_privilege(p_runtime,to_regclass('kaname.'||t.name),'INSERT'))
        AND has_sequence_privilege(p_runtime,'kaname.resource_reconcile_outbox_id_seq','USAGE,UPDATE')
        AND NOT EXISTS(SELECT FROM (VALUES
            ('resource_journal','resource_journal_sequence_no_seq'),('fga_outbox','fga_outbox_id_seq')
        ) t(table_name,sequence_name) WHERE NOT has_table_privilege(executor,to_regclass('kaname.'||t.table_name),'INSERT')
            OR NOT has_sequence_privilege(executor,to_regclass('kaname.'||t.sequence_name),'USAGE,UPDATE'))
        AND kaname._authority_full_contract_storage_v3() IS TRUE
        AND kaname.authority_access_label_storage_valid_v1() IS TRUE
        AND EXISTS(SELECT FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
            WHERE t.tgrelid='kaname.service_accounts'::regclass AND t.tgname='service_accounts_quota_carrier_credential'
            AND t.tgtype=13 AND t.tgenabled='O' AND NOT t.tgisinternal AND t.tgnargs=1 AND t.tgqual IS NULL
            AND encode(t.tgargs,'hex')=encode(convert_to('iam.serviceAccount.credential','UTF8'),'hex')||'00'
            AND p.oid='kaname.quota_carrier_lifecycle()'::regprocedure AND p.proowner=root
            AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='1b08ec210d1256e205ae5a2490704a8c1524dd4c423c995d409300539cae6fc3')
        AND NOT EXISTS(SELECT FROM (VALUES
            ('_authority_sa_create_reserve_v1(integer)','5e900d2844dd130052eaa5030d0d95a6c849a72b4452512c1ec03b6c2e988b81',false,'v','integer',ARRAY['p_reads'],false),
            ('authority_sa_create_enter_prepared_v1(text,text,text,text,jsonb,oid,text)','111491270d45d5259b2a1929625aa51f6151eb8b805f3d6d1bdc5a30270a8c34',true,'v','timestamptz',
                ARRAY['p_account','p_model','p_catalog','p_projector','p_population','p_runtime','p_runtime_name'],true),
            ('_authority_sa_create_proof_v1()','b5475b6741ea3220e46d0f5eed641960965eb52f63016d8c39ec666c10bab498',false,'v','jsonb',NULL::text[],false),
            ('_authority_sa_create_insert_origin_v1()','eebb132a5866c17fc48138f7ad64116d3f93b4fee00576333d974bb4a6c56348',false,'v','jsonb',NULL::text[],false),
            ('_authority_sa_create_insert_guard_v1()','ae23dece91146d38c5b43a1bb2464ca0c9ca143bb8e7f53569cabf8065f508de',true,'v','trigger',NULL::text[],false),
            ('_authority_sa_create_complete_v1()','6436c8c707ec43ea74fce94935e8f66058ea66dd7ffe51153f703f709874b676',true,'v','trigger',NULL::text[],false),
            ('authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)','291e98c63b50d48772d2ca19a73c408468fce3608ad9a2c8161723a8c2ff243f',true,'v','jsonb',
                ARRAY['p_sa','p_actor_type','p_actor_id','p_audit','p_rows','p_reads','p_runtime','p_runtime_name'],true),
            ('authority_sa_create_apply_v1(timestamptz,integer,integer,oid,text)','6935ba07439c32243bc48015bef4cdb81a7ae14b3cdac7656ab229e635694050',true,'v','jsonb',
                ARRAY['p_decision','p_rows','p_reads','p_runtime','p_runtime_name'],true),
            ('_authority_resource_access_label_requirements_v1(text,jsonb,jsonb,integer,integer)',
                '38c56887f8c63dcd7f16477a4cf33542da9ee3449cf1b41ab9f70496dda873eb',false,'v','jsonb',
                ARRAY['p_resource','p_old','p_new','p_rows','p_reads'],false),
            ('_authority_resource_access_label_sources_require_v1(jsonb,jsonb,timestamptz,integer,integer)',
                'cc67f3220faa4440e9afbd81e9f644833871b85f598df52c77c7a5339716c416',false,'v','jsonb',
                ARRAY['p_receipt','p_requirements','p_at','p_rows','p_reads'],false)
        ) x(signature,digest,definer,vol,ret,args,exported) WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_proc f
            WHERE f.oid=to_regprocedure('kaname.'||x.signature) AND f.proowner=root
            AND f.prosecdef=x.definer AND f.provolatile::text=x.vol AND f.prorettype=to_regtype(x.ret)
            AND f.proargnames IS NOT DISTINCT FROM x.args
            AND f.prokind='f' AND NOT(f.proretset OR f.proisstrict OR f.proleakproof) AND f.proparallel='u'
            AND f.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
            AND f.proargmodes IS NULL AND f.proallargtypes IS NULL AND f.pronargdefaults=0 AND f.provariadic=0
            AND f.prosupport=0 AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
            AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')=x.digest
            AND (NOT x.exported OR has_function_privilege(executor,f.oid,'EXECUTE'))
            AND NOT EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
                WHERE a.grantee<>root AND (NOT x.exported OR a.grantee<>executor
                    OR a.is_grantable OR a.privilege_type<>'EXECUTE'))));
END;
$ready$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_sa_create_install_v1(p_runtime regrole,p_executor regrole) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE seat name; runtime_name name; fn regprocedure; grant_row record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    SELECT r.rolname,shared.rolname INTO seat,runtime_name FROM ONLY kaname.authority_role_actor_login e
        JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(e.role_oid,e.role_name)
        JOIN pg_catalog.pg_roles shared ON (shared.oid,shared.rolname)=(e.runtime_oid,e.runtime_name)
        WHERE e.singleton AND e.runtime_oid=p_runtime::oid AND e.role_oid=p_executor::oid
        AND e.runtime_oid<>e.role_oid
        AND kaname._authority_role_actor_ordinary_login_v1(p_runtime::oid)
        AND kaname._authority_role_actor_ordinary_login_v1(p_executor::oid)
        AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members WHERE roleid=e.role_oid)
        AND NOT has_any_column_privilege(e.role_oid,'kaname.service_accounts','INSERT')
        AND NOT has_table_privilege(e.role_oid,'kaname.service_accounts','TRIGGER,TRUNCATE');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'native service account creation needs the enrolled restricted pair' USING ERRCODE='42501';
    END IF;
    FOR grant_row IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname.authority_sa_create_executor'::regclass AND a.grantee<>c.relowner
    LOOP EXECUTE format('REVOKE ALL ON TABLE kaname.authority_sa_create_executor FROM %s CASCADE',
        CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END); END LOOP;
    EXECUTE format('GRANT SELECT ON TABLE kaname.authority_sa_create_executor TO %I',runtime_name);
    INSERT INTO kaname.authority_sa_create_executor VALUES(true,p_runtime::oid,runtime_name,p_executor::oid,seat)
       ON CONFLICT(singleton) DO UPDATE SET runtime_oid=EXCLUDED.runtime_oid,runtime_name=EXCLUDED.runtime_name,
           executor_oid=EXCLUDED.executor_oid,executor_name=EXCLUDED.executor_name;
    FOREACH fn IN ARRAY ARRAY['kaname.authority_sa_create_ready_v1(oid,text)'::regprocedure,
        'kaname.authority_sa_create_enter_prepared_v1(text,text,text,text,jsonb,oid,text)'::regprocedure,
        'kaname.authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)'::regprocedure,
        'kaname.authority_sa_create_apply_v1(timestamptz,integer,integer,oid,text)'::regprocedure]
    LOOP
        FOR grant_row IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
            CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END); END LOOP;
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,seat);
    END LOOP;
END;
$install$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure; grant_row record;
BEGIN
    FOR grant_row IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname.authority_sa_create_executor'::regclass AND a.grantee<>c.relowner
    LOOP EXECUTE format('REVOKE ALL ON TABLE kaname.authority_sa_create_executor FROM %s CASCADE',
        CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END); END LOOP;
    FOREACH fn IN ARRAY ARRAY['kaname._authority_sa_create_proof_v1()'::regprocedure,
        'kaname._authority_sa_create_insert_origin_v1()'::regprocedure,
        'kaname._authority_sa_create_complete_v1()'::regprocedure,
        'kaname._authority_sa_create_reserve_v1(integer)'::regprocedure,
        'kaname._authority_sa_create_insert_guard_v1()'::regprocedure,
        'kaname.authority_sa_create_ready_v1(oid,text)'::regprocedure,
        'kaname.authority_sa_create_enter_prepared_v1(text,text,text,text,jsonb,oid,text)'::regprocedure,
        'kaname.authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)'::regprocedure,
        'kaname.authority_sa_create_apply_v1(timestamptz,integer,integer,oid,text)'::regprocedure,
        'kaname.authority_sa_create_install_v1(regrole,regrole)'::regprocedure]
    LOOP
        FOR grant_row IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
            CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END); END LOOP;
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- New creation guard attestation.

-- +goose StatementBegin
DO $storage$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; marker text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'native service account creation predecessor storage graph differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('access_labels_immutable_v1()',
         'bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9',
         '24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1',
         jsonb_build_array(
          jsonb_build_array($prior$ IF TG_OP='INSERT' THEN
  IF NEW.access_labels IS DISTINCT FROM '{}'::jsonb THEN$prior$,$next$ IF TG_OP='INSERT' THEN
  IF TG_RELID='kaname.service_accounts'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1
   AND to_regclass('pg_temp.kaname_sa_create_command') IS NOT NULL
   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
   command:=kaname._authority_sa_create_insert_origin_v1();
   IF command->'new' IS DISTINCT FROM to_jsonb(NEW) THEN
    RAISE EXCEPTION 'native service account insertion differs from frozen NEW' USING ERRCODE='42501';END IF;
   RETURN NEW;
  END IF;
  IF NEW.access_labels IS DISTINCT FROM '{}'::jsonb THEN$next$))),
        ('authority_access_label_storage_valid_v1()',
         '6d10b86d4a32c659816dd992a31906fe272176a87418f6ddd1510ea2205ec7ea',
         '3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6',
         jsonb_build_array(
          jsonb_build_array($prior$bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9$prior$,$next$24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1$next$))),
        ('_authority_crud_storage_v3()',
         '10caa5596e47f44c15a6fbeeb1afa245b941c3c5b0d24462932f76d116c21f38',
         'c38b8dcd825c18c0550dc07d7c406145bb01796ab69d0e362864ab9adbea8637',
         jsonb_build_array(
          jsonb_build_array($prior$ ('access_labels_immutable_v1()','bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9',false,'v',true,'private'),$prior$,$next$ ('_authority_sa_create_proof_v1()','b5475b6741ea3220e46d0f5eed641960965eb52f63016d8c39ec666c10bab498',false,'v',true,'private'),
 ('_authority_sa_create_insert_origin_v1()','eebb132a5866c17fc48138f7ad64116d3f93b4fee00576333d974bb4a6c56348',false,'v',true,'private'),
 ('_authority_sa_create_complete_v1()','6436c8c707ec43ea74fce94935e8f66058ea66dd7ffe51153f703f709874b676',true,'v',true,'private'),
 ('_authority_sa_create_insert_guard_v1()','ae23dece91146d38c5b43a1bb2464ca0c9ca143bb8e7f53569cabf8065f508de',true,'v',true,'private'),
 ('_authority_sa_create_reserve_v1(integer)','5e900d2844dd130052eaa5030d0d95a6c849a72b4452512c1ec03b6c2e988b81',false,'v',true,'private'),
 ('authority_sa_create_enter_prepared_v1(text,text,text,text,jsonb,oid,text)','111491270d45d5259b2a1929625aa51f6151eb8b805f3d6d1bdc5a30270a8c34',true,'v',true,'role_login'),
 ('authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)','291e98c63b50d48772d2ca19a73c408468fce3608ad9a2c8161723a8c2ff243f',true,'v',true,'role_login'),
 ('authority_sa_create_apply_v1(timestamptz,integer,integer,oid,text)','6935ba07439c32243bc48015bef4cdb81a7ae14b3cdac7656ab229e635694050',true,'v',true,'role_login'),
 ('authority_sa_create_ready_v1(oid,text)','e292dcf532087a0016193a7c9ed528ae3d6b0ed54d79250f567223e3426c5b13',true,'s',true,'role_login'),
 ('authority_sa_create_install_v1(regrole,regrole)','35c9397f372979b2a428bda0d6982a4638b3725df62596885e5aa8f6b24a7267',false,'v',true,'private'),
 ('access_labels_immutable_v1()','24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1',false,'v',true,'private'),$next$),
          jsonb_build_array($prior$  ('authority_role_actor_pair_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime_oid','p_runtime_name']),$prior$,$next$  ('_authority_sa_create_proof_v1()','jsonb',0,NULL::text[]),
  ('_authority_sa_create_insert_origin_v1()','jsonb',0,NULL::text[]),
  ('_authority_sa_create_complete_v1()','trigger',0,NULL::text[]),
  ('_authority_sa_create_insert_guard_v1()','trigger',0,NULL::text[]),
  ('_authority_sa_create_reserve_v1(integer)','integer',1,ARRAY['p_reads']),
  ('authority_sa_create_enter_prepared_v1(text,text,text,text,jsonb,oid,text)','timestamptz',7,ARRAY['p_account','p_model','p_catalog','p_projector','p_population','p_runtime','p_runtime_name']),
  ('authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)','jsonb',8,ARRAY['p_sa','p_actor_type','p_actor_id','p_audit','p_rows','p_reads','p_runtime','p_runtime_name']),
  ('authority_sa_create_apply_v1(timestamptz,integer,integer,oid,text)','jsonb',5,ARRAY['p_decision','p_rows','p_reads','p_runtime','p_runtime_name']),
  ('authority_sa_create_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime','p_runtime_name']),
  ('authority_sa_create_install_v1(regrole,regrole)','void',2,ARRAY['p_runtime','p_executor']),
  ('authority_role_actor_pair_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime_oid','p_runtime_name']),$next$))),
        ('_authority_full_contract_storage_v3()',
         '8413f6a58dd04c584c47649dbc3e29a8ae665a898e03c3cf85a21e6bc97a4dc6',
         '40e33ce0ec813c61fcf7e676000d612ba2adccabe841741937930588928c2334',
         jsonb_build_array(
          jsonb_build_array($prior$10caa5596e47f44c15a6fbeeb1afa245b941c3c5b0d24462932f76d116c21f38$prior$,$next$c38b8dcd825c18c0550dc07d7c406145bb01796ab69d0e362864ab9adbea8637$next$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '39b26e4cf74701c3ed31a36bf56b706c70aacbb4bd531f1bf19591742f124fa3',
         '357087575166552d7fdad9741f1e1255c0f78b7b0398e084d0281264186d1989',
         jsonb_build_array(
          jsonb_build_array($prior$bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9$prior$,$next$24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1$next$),
          jsonb_build_array($prior$6d10b86d4a32c659816dd992a31906fe272176a87418f6ddd1510ea2205ec7ea$prior$,$next$3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6$next$),
          jsonb_build_array($prior$10caa5596e47f44c15a6fbeeb1afa245b941c3c5b0d24462932f76d116c21f38$prior$,$next$c38b8dcd825c18c0550dc07d7c406145bb01796ab69d0e362864ab9adbea8637$next$),
          jsonb_build_array($prior$8413f6a58dd04c584c47649dbc3e29a8ae665a898e03c3cf85a21e6bc97a4dc6$prior$,$next$40e33ce0ec813c61fcf7e676000d612ba2adccabe841741937930588928c2334$next$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'ce2d6cbd7d1e64222b5feecb807747391b50330ce8a3d8d29a6acd766a650b7c',
         '8c7fb015453f2b5adf71780dcd97240ef46a3216e439a96e5cedf69d56c36f81',
         jsonb_build_array(
          jsonb_build_array($prior$6d10b86d4a32c659816dd992a31906fe272176a87418f6ddd1510ea2205ec7ea$prior$,$next$3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6$next$),
          jsonb_build_array($prior$8413f6a58dd04c584c47649dbc3e29a8ae665a898e03c3cf85a21e6bc97a4dc6$prior$,$next$40e33ce0ec813c61fcf7e676000d612ba2adccabe841741937930588928c2334$next$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '3fc6a02a5284561b62f0c5ff6a711a9ee3722d57b1d8199635ff4e57abb69b96',
         '36d5d4079ed005643d8ef3770a4a74869fef52d8f894198b3285b134aa7e85ff',
         jsonb_build_array(
          jsonb_build_array($prior$ce2d6cbd7d1e64222b5feecb807747391b50330ce8a3d8d29a6acd766a650b7c$prior$,$next$8c7fb015453f2b5adf71780dcd97240ef46a3216e439a96e5cedf69d56c36f81$next$)))
    ) v(signature,previous,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.previous
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'native service account creation predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'native service account creation replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'native service account creation replacement differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'native service account creation installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'native service account creation installed storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $storage$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; marker text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'native service account creation predecessor storage graph differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '36d5d4079ed005643d8ef3770a4a74869fef52d8f894198b3285b134aa7e85ff',
         '3fc6a02a5284561b62f0c5ff6a711a9ee3722d57b1d8199635ff4e57abb69b96',
         jsonb_build_array(
          jsonb_build_array($prior$8c7fb015453f2b5adf71780dcd97240ef46a3216e439a96e5cedf69d56c36f81$prior$,$next$ce2d6cbd7d1e64222b5feecb807747391b50330ce8a3d8d29a6acd766a650b7c$next$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '8c7fb015453f2b5adf71780dcd97240ef46a3216e439a96e5cedf69d56c36f81',
         'ce2d6cbd7d1e64222b5feecb807747391b50330ce8a3d8d29a6acd766a650b7c',
         jsonb_build_array(
          jsonb_build_array($prior$40e33ce0ec813c61fcf7e676000d612ba2adccabe841741937930588928c2334$prior$,$next$8413f6a58dd04c584c47649dbc3e29a8ae665a898e03c3cf85a21e6bc97a4dc6$next$),
          jsonb_build_array($prior$3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6$prior$,$next$6d10b86d4a32c659816dd992a31906fe272176a87418f6ddd1510ea2205ec7ea$next$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '357087575166552d7fdad9741f1e1255c0f78b7b0398e084d0281264186d1989',
         '39b26e4cf74701c3ed31a36bf56b706c70aacbb4bd531f1bf19591742f124fa3',
         jsonb_build_array(
          jsonb_build_array($prior$40e33ce0ec813c61fcf7e676000d612ba2adccabe841741937930588928c2334$prior$,$next$8413f6a58dd04c584c47649dbc3e29a8ae665a898e03c3cf85a21e6bc97a4dc6$next$),
          jsonb_build_array($prior$c38b8dcd825c18c0550dc07d7c406145bb01796ab69d0e362864ab9adbea8637$prior$,$next$10caa5596e47f44c15a6fbeeb1afa245b941c3c5b0d24462932f76d116c21f38$next$),
          jsonb_build_array($prior$3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6$prior$,$next$6d10b86d4a32c659816dd992a31906fe272176a87418f6ddd1510ea2205ec7ea$next$),
          jsonb_build_array($prior$24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1$prior$,$next$bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9$next$))),
        ('_authority_full_contract_storage_v3()',
         '40e33ce0ec813c61fcf7e676000d612ba2adccabe841741937930588928c2334',
         '8413f6a58dd04c584c47649dbc3e29a8ae665a898e03c3cf85a21e6bc97a4dc6',
         jsonb_build_array(
          jsonb_build_array($prior$c38b8dcd825c18c0550dc07d7c406145bb01796ab69d0e362864ab9adbea8637$prior$,$next$10caa5596e47f44c15a6fbeeb1afa245b941c3c5b0d24462932f76d116c21f38$next$))),
        ('_authority_crud_storage_v3()',
         'c38b8dcd825c18c0550dc07d7c406145bb01796ab69d0e362864ab9adbea8637',
         '10caa5596e47f44c15a6fbeeb1afa245b941c3c5b0d24462932f76d116c21f38',
         jsonb_build_array(
          jsonb_build_array($prior$  ('_authority_sa_create_proof_v1()','jsonb',0,NULL::text[]),
  ('_authority_sa_create_insert_origin_v1()','jsonb',0,NULL::text[]),
  ('_authority_sa_create_complete_v1()','trigger',0,NULL::text[]),
  ('_authority_sa_create_insert_guard_v1()','trigger',0,NULL::text[]),
  ('_authority_sa_create_reserve_v1(integer)','integer',1,ARRAY['p_reads']),
  ('authority_sa_create_enter_prepared_v1(text,text,text,text,jsonb,oid,text)','timestamptz',7,ARRAY['p_account','p_model','p_catalog','p_projector','p_population','p_runtime','p_runtime_name']),
  ('authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)','jsonb',8,ARRAY['p_sa','p_actor_type','p_actor_id','p_audit','p_rows','p_reads','p_runtime','p_runtime_name']),
  ('authority_sa_create_apply_v1(timestamptz,integer,integer,oid,text)','jsonb',5,ARRAY['p_decision','p_rows','p_reads','p_runtime','p_runtime_name']),
  ('authority_sa_create_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime','p_runtime_name']),
  ('authority_sa_create_install_v1(regrole,regrole)','void',2,ARRAY['p_runtime','p_executor']),
  ('authority_role_actor_pair_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime_oid','p_runtime_name']),$prior$,$next$  ('authority_role_actor_pair_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime_oid','p_runtime_name']),$next$),
          jsonb_build_array($prior$ ('_authority_sa_create_proof_v1()','b5475b6741ea3220e46d0f5eed641960965eb52f63016d8c39ec666c10bab498',false,'v',true,'private'),
 ('_authority_sa_create_insert_origin_v1()','eebb132a5866c17fc48138f7ad64116d3f93b4fee00576333d974bb4a6c56348',false,'v',true,'private'),
 ('_authority_sa_create_complete_v1()','6436c8c707ec43ea74fce94935e8f66058ea66dd7ffe51153f703f709874b676',true,'v',true,'private'),
 ('_authority_sa_create_insert_guard_v1()','ae23dece91146d38c5b43a1bb2464ca0c9ca143bb8e7f53569cabf8065f508de',true,'v',true,'private'),
 ('_authority_sa_create_reserve_v1(integer)','5e900d2844dd130052eaa5030d0d95a6c849a72b4452512c1ec03b6c2e988b81',false,'v',true,'private'),
 ('authority_sa_create_enter_prepared_v1(text,text,text,text,jsonb,oid,text)','111491270d45d5259b2a1929625aa51f6151eb8b805f3d6d1bdc5a30270a8c34',true,'v',true,'role_login'),
 ('authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)','291e98c63b50d48772d2ca19a73c408468fce3608ad9a2c8161723a8c2ff243f',true,'v',true,'role_login'),
 ('authority_sa_create_apply_v1(timestamptz,integer,integer,oid,text)','6935ba07439c32243bc48015bef4cdb81a7ae14b3cdac7656ab229e635694050',true,'v',true,'role_login'),
 ('authority_sa_create_ready_v1(oid,text)','e292dcf532087a0016193a7c9ed528ae3d6b0ed54d79250f567223e3426c5b13',true,'s',true,'role_login'),
 ('authority_sa_create_install_v1(regrole,regrole)','35c9397f372979b2a428bda0d6982a4638b3725df62596885e5aa8f6b24a7267',false,'v',true,'private'),
 ('access_labels_immutable_v1()','24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1',false,'v',true,'private'),$prior$,$next$ ('access_labels_immutable_v1()','bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9',false,'v',true,'private'),$next$))),
        ('authority_access_label_storage_valid_v1()',
         '3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6',
         '6d10b86d4a32c659816dd992a31906fe272176a87418f6ddd1510ea2205ec7ea',
         jsonb_build_array(
          jsonb_build_array($prior$24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1$prior$,$next$bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9$next$))),
        ('access_labels_immutable_v1()',
         '24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1',
         'bb6caa617a96119472eb00d1f03ab82bce497fff75b513943221eb320c835af9',
         jsonb_build_array(
          jsonb_build_array($prior$ IF TG_OP='INSERT' THEN
  IF TG_RELID='kaname.service_accounts'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=1
   AND to_regclass('pg_temp.kaname_sa_create_command') IS NOT NULL
   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
   command:=kaname._authority_sa_create_insert_origin_v1();
   IF command->'new' IS DISTINCT FROM to_jsonb(NEW) THEN
    RAISE EXCEPTION 'native service account insertion differs from frozen NEW' USING ERRCODE='42501';END IF;
   RETURN NEW;
  END IF;
  IF NEW.access_labels IS DISTINCT FROM '{}'::jsonb THEN$prior$,$next$ IF TG_OP='INSERT' THEN
  IF NEW.access_labels IS DISTINCT FROM '{}'::jsonb THEN$next$)))
    ) v(signature,previous,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.previous
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'native service account creation predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'native service account creation replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'native service account creation replacement differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'native service account creation installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'native service account creation installed storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

DROP TRIGGER service_accounts_create_command_guard ON kaname.service_accounts;
DROP FUNCTION kaname.authority_sa_create_install_v1(regrole,regrole);
DROP FUNCTION kaname.authority_sa_create_ready_v1(oid,text);
DROP FUNCTION kaname.authority_sa_create_enter_prepared_v1(text,text,text,text,jsonb,oid,text);
DROP FUNCTION kaname.authority_sa_create_apply_v1(timestamptz,integer,integer,oid,text);
DROP FUNCTION kaname.authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text);
DROP FUNCTION kaname._authority_sa_create_insert_guard_v1();
DROP FUNCTION kaname._authority_sa_create_insert_origin_v1();
DROP FUNCTION kaname._authority_sa_create_complete_v1();
DROP FUNCTION kaname._authority_sa_create_proof_v1();
DROP FUNCTION kaname._authority_sa_create_reserve_v1(integer);
DROP TABLE kaname.authority_sa_create_executor;
