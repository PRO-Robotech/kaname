-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Protected Binding.Create uses the existing Gen1 actor pair and exact binding
-- sequence. Only the command's owner executes writes on behalf of that pair.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_binding_gen1_create_frame_v1(p_proof jsonb) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $frame$
DECLARE storage oid; seat_oid oid; result jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_proof->>'kind' IS DISTINCT FROM 'binding' OR p_proof->>'purpose' IS DISTINCT FROM 'participant'
       OR p_proof->>'mode' IS DISTINCT FROM 'global' OR p_proof->>'writer_contract' IS DISTINCT FROM '1'
       OR p_proof->>'consumer_abi' IS DISTINCT FROM '2' OR p_proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
        RETURN NULL;
    END IF;
    seat_oid:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
    IF seat_oid IS NULL OR seat_oid::text IS DISTINCT FROM p_proof->>'invoker_oid'
       OR has_any_column_privilege(seat_oid,'kaname.access_bindings','INSERT')
       OR has_any_column_privilege(seat_oid,'kaname.access_binding_subjects','INSERT') THEN
        RETURN NULL;
    END IF;
    storage:=to_regclass('pg_temp.kaname_binding_gen1_create');
    IF storage IS NULL THEN RETURN NULL; END IF;
    IF NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=storage
        AND c.relowner=current_user::regrole AND c.relnamespace=pg_my_temp_schema()
        AND c.relkind='r' AND c.relpersistence='t' AND NOT (c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relhassubclass)
        AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
                       WHERE a.grantee<>c.relowner)) THEN
        RAISE EXCEPTION 'untrusted protected binding create frame' USING ERRCODE='42501';
    END IF;
    SELECT to_jsonb(f) INTO result FROM ONLY pg_temp.kaname_binding_gen1_create f
      WHERE f.nonce::text=p_proof->>'nonce' AND f.seat=seat_oid;
    RETURN result;
END;
$frame$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_gen1_create_enter_v1(
    p_id text,p_actor jsonb,p_check boolean,p_owners jsonb,p_model text,p_catalog text,p_projector text,
    p_population jsonb,p_runtime oid,p_runtime_name text
) RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $enter$
DECLARE entered timestamptz; proof jsonb; seat oid; grantee name;
BEGIN
    IF p_check IS NULL OR pg_trigger_depth()<>0 OR to_regclass('pg_temp.kaname_binding_gen1_create') IS NOT NULL
       OR coalesce(p_id,'') COLLATE "C" !~ '^acb[a-zA-Z0-9_-]{1,61}$'
       OR jsonb_typeof(p_actor) IS DISTINCT FROM 'object' OR NOT p_actor ?& ARRAY['type','id']
       OR p_actor-ARRAY['type','id']<>'{}' OR coalesce(p_actor->>'type','') NOT IN ('user','service_account')
       OR jsonb_typeof(p_actor->'type') IS DISTINCT FROM 'string' OR jsonb_typeof(p_actor->'id') IS DISTINCT FROM 'string'
       OR coalesce(p_actor->>'id','') COLLATE "C" !~ '^[a-zA-Z0-9_-]{1,64}$'
       OR kaname.authority_binding_gen1_create_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'protected binding create requires the enrolled Gen1 LOGIN' USING ERRCODE='42501';
    END IF;
    entered:=kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],p_owners,'binding',
        p_model,p_catalog,p_projector,'participant',p_population);
    proof:=kaname.authority_protocol_attestation();
    seat:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
    IF seat IS NULL OR proof->>'invoker_oid' IS DISTINCT FROM seat::text
       OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '1'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c CROSS JOIN ONLY kaname.authority_semantic_identity i
             WHERE c.singleton AND i.singleton AND c.required_contract=1 AND c.staged_contract=1
               AND i.phase IN ('prepared','active')) THEN
        RAISE EXCEPTION 'protected binding create requires a signed Gen1 participant' USING ERRCODE='42501';
    END IF;
    CREATE TEMP TABLE pg_temp.kaname_binding_gen1_create(
        nonce uuid PRIMARY KEY, seat oid NOT NULL, binding_id text NOT NULL, actor jsonb NOT NULL,
        check_only boolean NOT NULL, subject_ids bigint[], audit_ids text[], reconcile_id bigint,
        completed boolean NOT NULL DEFAULT false
    ) ON COMMIT DROP;
    REVOKE ALL ON pg_temp.kaname_binding_gen1_create FROM PUBLIC;
    FOR grantee IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
        WHERE c.oid='pg_temp.kaname_binding_gen1_create'::regclass AND a.grantee<>c.relowner LOOP
        EXECUTE format('REVOKE ALL ON pg_temp.kaname_binding_gen1_create FROM %I',grantee);
    END LOOP;
    INSERT INTO pg_temp.kaname_binding_gen1_create(nonce,seat,binding_id,actor,check_only)
        VALUES((proof->>'nonce')::uuid,seat,p_id,p_actor,p_check);
    RETURN entered;
END;
$enter$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_gen1_create_prepare_v1(p_input jsonb,p_held_targets jsonb,p_audit_ids text[])
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE
    proof jsonb; frame jsonb; program jsonb; binding_row jsonb; subject jsonb; target jsonb;
    reserved_subject_ids bigint[]:=ARRAY[]::bigint[]; reserved_reconcile_id bigint; audit_id text; identifier bigint;
    kind text; table_name text; n integer; epochs text[]; epoch_key text; epoch_scope text;
    found_row boolean;
BEGIN
    proof:=kaname.authority_protocol_attestation();
    frame:=kaname._authority_binding_gen1_create_frame_v1(proof);
    IF frame IS NULL OR pg_trigger_depth()<>0 OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR jsonb_typeof(p_input) IS DISTINCT FROM 'object' OR octet_length(p_input::text)>1048576
       OR p_input->>'id' IS DISTINCT FROM frame->>'binding_id'
       OR p_input->'_access_label_actor' IS DISTINCT FROM frame->'actor'
       OR kaname.access_labels_valid_v1(p_input->'access_labels') IS DISTINCT FROM true
       OR p_input->'access_labels'='{}'::jsonb OR coalesce(p_input->>'status','') NOT IN ('','ACTIVE')
       OR p_input->>'revoked_at' IS NOT NULL OR p_input->>'revoked_by_user_id' IS NOT NULL
       OR coalesce(p_input->>'granted_relation','')<>''
       OR jsonb_typeof(p_input->'subjects') IS DISTINCT FROM 'array'
       OR jsonb_array_length(p_input->'subjects') NOT BETWEEN 1 AND 32
       OR jsonb_typeof(p_held_targets) IS DISTINCT FROM 'array' OR jsonb_array_length(p_held_targets)>256
       OR octet_length(p_held_targets::text)>1048576
       OR jsonb_typeof(p_input->'target') IS DISTINCT FROM 'object'
       OR (p_input->'target'='{"allInScope":true}'::jsonb OR
           (p_input->'target'-'resources'='{}'::jsonb AND jsonb_typeof(p_input#>'{target,resources}')='array'
             AND jsonb_array_length(p_input#>'{target,resources}') BETWEEN 1 AND 256)) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'protected binding create request differs from its entry' USING ERRCODE='42501';
    END IF;
    n:=jsonb_array_length(p_input->'subjects');
    IF p_audit_ids IS NULL OR cardinality(p_audit_ids) IS DISTINCT FROM
        (CASE WHEN frame->>'check_only'='true' THEN 0 ELSE n END)
       OR EXISTS(SELECT FROM unnest(p_audit_ids) AS a(id)
                 WHERE coalesce(a.id,'') COLLATE "C" !~ '^evt_[0-9a-hjkmnp-tv-z]{22}$')
       OR cardinality(p_audit_ids)<>(SELECT count(DISTINCT id) FROM unnest(p_audit_ids) a(id))
       OR (p_input->'subjects'->0) IS DISTINCT FROM jsonb_build_object(
            'type',p_input->>'subject_type','id',p_input->>'subject_id')
       OR n<>(SELECT count(DISTINCT value) FROM jsonb_array_elements(p_input->'subjects')) THEN
        RAISE EXCEPTION 'protected binding create subject or audit identity differs' USING ERRCODE='42501';
    END IF;

    PERFORM kaname.authority_grant_mutation_preflight('binding');
    -- Hold admitted registration keys in the same canonical order as Create.
    FOR target IN SELECT item
        FROM (SELECT DISTINCT value AS item FROM jsonb_array_elements(p_held_targets)) refs
        ORDER BY (item->>'type') COLLATE "C",(item->>'id') COLLATE "C" LOOP
        IF NOT coalesce(p_input#>'{target,resources}' @> jsonb_build_array(target),false) THEN
            RAISE EXCEPTION 'binding create registration key outside its target' USING ERRCODE='42501';
        END IF;
        PERFORM m.object_id FROM ONLY kaname.resource_mirror m
         WHERE m.object_type=target->>'type' AND m.object_id=target->>'id' FOR KEY SHARE OF m;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'binding target unregistered before create' USING ERRCODE='23503',CONSTRAINT='binding_create_target_missing';
        END IF;
    END LOOP;
    FOR subject IN SELECT value FROM jsonb_array_elements(p_input->'subjects')
        ORDER BY (value->>'type') COLLATE "C",(value->>'id') COLLATE "C" LOOP
        kind:=subject->>'type';
        table_name:=CASE kind WHEN 'user' THEN 'users' WHEN 'service_account' THEN 'service_accounts'
            WHEN 'group' THEN 'groups' END;
        IF table_name IS NULL THEN
            IF kind IS DISTINCT FROM 'system_class' OR coalesce(subject->>'id','') NOT IN ('anonymous','authenticated') THEN
                RAISE EXCEPTION 'binding recipient kind or class differs' USING ERRCODE='42501';
            END IF;
        ELSE
            EXECUTE format('SELECT true FROM ONLY kaname.%I WHERE id=$1 FOR KEY SHARE',table_name) INTO found_row USING subject->>'id';
            IF found_row IS DISTINCT FROM true THEN
                RAISE EXCEPTION 'binding recipient unavailable before create' USING ERRCODE='23503',CONSTRAINT='binding_create_recipient_missing';
            END IF;
        END IF;
    END LOOP;

    IF frame->>'check_only'='false' THEN
        -- The primary and active-grant unique gaps stay stable through INSERT.
        LOCK TABLE ONLY kaname.access_bindings IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    END IF;
    PERFORM kaname.authority_binding_sequence_prepare_v3('create',p_input);
    program:=kaname._authority_sequence_store_v3();
    binding_row:=program#>'{frozen,binding_object_label_input,row}';
    PERFORM kaname._authority_binding_native_scope_v1(binding_row);
    IF frame->>'check_only'='true' THEN RETURN; END IF;

    -- Epoch rows and outbox key gaps are held before refreshing the signed
    -- clock. NOWAIT on outbox table upgrades prevents a wait cycle with drains.
    PERFORM key FROM ONLY kaname.authority_policy_epoch WHERE key='*' FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'binding create policy root missing' USING ERRCODE='40001'; END IF;
    WITH sources AS MATERIALIZED (
        SELECT e.value->'origin' AS row_origin FROM jsonb_array_elements(program->'maximum') e
        WHERE e.value->>'table'='resource_journal'
    ), keys AS (
        SELECT k FROM sources
        CROSS JOIN LATERAL unnest(kaname.authority_policy_keys(row_origin->>'table',row_origin->'new')) q(k)
        UNION SELECT 'scope:'||kaname.authority_protocol_row_account('access_bindings',binding_row)
    )
    SELECT array_agg(k ORDER BY k COLLATE "C") INTO epochs FROM keys WHERE k IS NOT NULL AND k<>'*';
    FOREACH epoch_key IN ARRAY coalesce(epochs,ARRAY[]::text[]) LOOP
        IF epoch_key LIKE 'carrier_latch:role:%' THEN
            PERFORM key FROM ONLY kaname.authority_policy_epoch WHERE key=epoch_key FOR SHARE;
            IF NOT FOUND THEN RAISE EXCEPTION 'binding create carrier latch missing' USING ERRCODE='40001'; END IF;
        ELSE
            PERFORM key FROM ONLY kaname.authority_policy_epoch WHERE key=epoch_key FOR UPDATE;
        END IF;
    END LOOP;
    PERFORM scope FROM ONLY kaname.authority_binding_epoch WHERE scope='' FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'binding create epoch root missing' USING ERRCODE='40001'; END IF;
    epoch_scope:=kaname.authority_binding_epoch_scope('access_bindings',binding_row);
    IF epoch_scope IS NULL THEN RAISE EXCEPTION 'binding create epoch scope missing' USING ERRCODE='40001'; END IF;
    IF epoch_scope<>'' THEN
        PERFORM scope FROM ONLY kaname.authority_binding_epoch WHERE scope=epoch_scope FOR UPDATE;
    END IF;

    LOCK TABLE ONLY kaname.resource_reconcile_outbox, ONLY kaname.subject_change_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    FOR identifier IN SELECT DISTINCT hashtext(id) FROM unnest(p_audit_ids) q(id) ORDER BY 1 LOOP
        PERFORM pg_advisory_xact_lock(1262569298,identifier::integer);
    END LOOP;
    FOREACH audit_id IN ARRAY p_audit_ids LOOP
        IF EXISTS(SELECT FROM ONLY kaname.audit_outbox o WHERE o.id=audit_id FOR UPDATE NOWAIT) THEN
            RAISE EXCEPTION 'binding create audit slot occupied' USING ERRCODE='40001';
        END IF;
    END LOOP;
    reserved_reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
    PERFORM pg_advisory_xact_lock(1262569299,hashtext(reserved_reconcile_id::text));
    IF EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox o WHERE o.id=reserved_reconcile_id) THEN
        RAISE EXCEPTION 'binding create reconcile slot occupied' USING ERRCODE='40001';
    END IF;
    FOR i IN 1..n LOOP
        identifier:=nextval('kaname.subject_change_outbox_id_seq'::regclass);
        IF EXISTS(SELECT FROM ONLY kaname.subject_change_outbox o WHERE o.id=identifier) THEN
            RAISE EXCEPTION 'binding create subject-change slot occupied' USING ERRCODE='40001';
        END IF;
        reserved_subject_ids:=array_append(reserved_subject_ids,identifier);
    END LOOP;
    FOR identifier IN SELECT DISTINCT hashtext(id::text) FROM unnest(reserved_subject_ids) q(id) ORDER BY 1 LOOP
        PERFORM pg_advisory_xact_lock(1262569301,identifier::integer);
    END LOOP;
    UPDATE ONLY pg_temp.kaname_binding_gen1_create f
       SET subject_ids=reserved_subject_ids,audit_ids=p_audit_ids,reconcile_id=reserved_reconcile_id
     WHERE f.nonce=(proof->>'nonce')::uuid AND f.subject_ids IS NULL AND f.audit_ids IS NULL AND f.reconcile_id IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'binding create reservations already held' USING ERRCODE='42501'; END IF;
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_gen1_create_phase_v1(p_phase text,p_id text,p_rows integer,p_reads integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $phase$
DECLARE proof jsonb; frame jsonb; program jsonb;
BEGIN
    proof:=kaname.authority_protocol_attestation();
    frame:=kaname._authority_binding_gen1_create_frame_v1(proof);
    program:=kaname._authority_sequence_store_v3();
    IF frame IS NULL OR pg_trigger_depth()<>0 OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR frame->>'completed' IS DISTINCT FROM 'false'
       OR program->>'family' IS DISTINCT FROM 'binding' OR program->>'nonce' IS DISTINCT FROM proof->>'nonce'
       OR program#>>'{frozen,mode}' IS DISTINCT FROM 'create'
       OR program#>>'{frozen,id}' IS DISTINCT FROM frame->>'binding_id'
       OR program#>'{frozen,binding_object_label_input,actor}' IS DISTINCT FROM frame->'actor' THEN
        RAISE EXCEPTION 'protected binding create phase lacks its held request' USING ERRCODE='42501';
    END IF;
    IF p_phase='finalize' AND p_id IS NULL AND p_rows=0 AND p_reads=0 THEN
        PERFORM kaname.authority_binding_sequence_finalize_v3();
        RETURN '{}'::jsonb;
    END IF;
    IF p_phase IN ('hold','require') AND frame->>'check_only'='false' AND p_id=frame->>'binding_id' THEN
        RETURN kaname.authority_binding_create_labels_v1(p_phase,p_id,p_rows,p_reads);
    END IF;
    RAISE EXCEPTION 'protected binding create phase differs' USING ERRCODE='42501';
END;
$phase$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_gen1_create_source_v1(
 p_mutation text,p_actor_type text,p_actor_id text,p_scope_kind text,p_scope_id text,p_definition uuid,
 p_at timestamptz,p_binding text,p_recipient_type text,p_recipient_id text,p_rule_fp text,p_role text,
 p_binding_xmin text,p_binding_ctid text,p_role_xmin text,p_role_ctid text,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $source$
DECLARE frame jsonb;
BEGIN
    frame:=kaname._authority_binding_gen1_create_frame_v1(kaname.authority_protocol_attestation());
    IF frame IS NULL OR frame->>'completed' IS DISTINCT FROM 'false' OR frame->>'binding_id' IS DISTINCT FROM p_mutation
       OR frame->'actor' IS DISTINCT FROM jsonb_build_object('type',p_actor_type,'id',p_actor_id) THEN
        RAISE EXCEPTION 'binding transfer Apply lacks its enrolled create' USING ERRCODE='42501';
    END IF;
    RETURN kaname.authority_binding_access_label_source_v1(p_mutation,p_actor_type,p_actor_id,p_scope_kind,p_scope_id,
        p_definition,p_at,p_binding,p_recipient_type,p_recipient_id,p_rule_fp,p_role,p_binding_xmin,p_binding_ctid,
        p_role_xmin,p_role_ctid,p_rows,p_reads);
END;
$source$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_gen1_create_apply_v1(p_decision timestamptz) RETURNS kaname.access_bindings
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE
    proof jsonb; frame jsonb; program jsonb; effect record; subject jsonb;
    actual kaname.access_bindings; binding_id text; audit_tenant text; stamp timestamptz:=transaction_timestamp();
    count_subjects integer:=0;
BEGIN
    proof:=kaname.authority_protocol_attestation();
    frame:=kaname._authority_binding_gen1_create_frame_v1(proof);
    program:=kaname._authority_sequence_store_v3();
    binding_id:=frame->>'binding_id';
    IF frame IS NULL OR pg_trigger_depth()<>0 OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR frame->>'check_only' IS DISTINCT FROM 'false' OR frame->>'completed' IS DISTINCT FROM 'false'
       OR frame->>'reconcile_id' IS NULL OR jsonb_typeof(frame->'subject_ids') IS DISTINCT FROM 'array'
       OR jsonb_typeof(frame->'audit_ids') IS DISTINCT FROM 'array'
       OR program->>'family' IS DISTINCT FROM 'binding' OR program->>'nonce' IS DISTINCT FROM proof->>'nonce'
       OR program#>>'{frozen,mode}' IS DISTINCT FROM 'create' OR program#>>'{frozen,id}' IS DISTINCT FROM binding_id
       OR program#>'{frozen,binding_object_label_input,actor}' IS DISTINCT FROM frame->'actor'
       OR jsonb_typeof(program->'selected') IS DISTINCT FROM 'array'
       OR p_decision IS NULL OR NOT isfinite(p_decision)
       OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM p_decision
       OR (program->>'decision_at')::timestamptz IS DISTINCT FROM p_decision
       OR (program#>>'{frozen,binding_object_label_input,row,expires_at}')::timestamptz<=p_decision THEN
        RAISE EXCEPTION 'protected binding create requires its held final decision' USING ERRCODE='42501';
    END IF;

    actual:=kaname.authority_binding_create_protected_insert_v1(binding_id);
    UPDATE ONLY kaname.access_bindings b SET grant_capability_version=1
        WHERE b.id=binding_id AND b.grant_capability_version=0 RETURNING b.* INTO STRICT actual;
    audit_tenant:=CASE WHEN actual.resource_type='account' THEN actual.resource_id END;
    FOR effect IN SELECT e.origin FROM ONLY pg_temp.kaname_authority_sequence_effects e
        WHERE e.nonce=(proof->>'nonce')::uuid AND e.selected AND e.table_name='resource_journal'
          AND e.origin->>'table'='access_binding_subjects' ORDER BY e.ordinal LOOP
        subject:=effect.origin->'new';
        IF subject->>'binding_id' IS DISTINCT FROM binding_id
           OR (subject->>'ordinal')::integer IS DISTINCT FROM count_subjects
           OR count_subjects>=jsonb_array_length(frame->'audit_ids')
           OR count_subjects>=jsonb_array_length(frame->'subject_ids') THEN
            RAISE EXCEPTION 'protected binding create subject outside selected body' USING ERRCODE='42501';
        END IF;
        INSERT INTO kaname.access_binding_subjects(binding_id,subject_type,subject_id,ordinal)
            VALUES(binding_id,subject->>'subject_type',subject->>'subject_id',count_subjects);
        INSERT INTO kaname.subject_change_outbox(id,subject_id,op,event_type,payload)
            VALUES((frame->'subject_ids'->>count_subjects)::bigint,subject->>'subject_id',
            'binding_upsert','binding_grant',jsonb_build_object('subject_id',subject->>'subject_id',
            'subject_type',subject->>'subject_type','op','binding_upsert','event_type','binding_grant'));
        INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload,status,attempts,created_at,next_attempt_at)
            VALUES(frame->'audit_ids'->>count_subjects,'iam.access_binding.granted',audit_tenant,
                jsonb_build_object('actor',frame#>>'{actor,id}','subject_type',subject->>'subject_type',
                    'subject_id',subject->>'subject_id','resource_type',actual.resource_type,'resource_id',actual.resource_id,
                    'role_id',actual.role_id,'binding_id',binding_id),'pending',0,stamp,stamp);
        count_subjects:=count_subjects+1;
    END LOOP;
    IF count_subjects NOT BETWEEN 1 AND 32 OR count_subjects<>jsonb_array_length(frame->'audit_ids')
       OR count_subjects<>jsonb_array_length(frame->'subject_ids') THEN
        RAISE EXCEPTION 'protected binding create subject set incomplete' USING ERRCODE='42501';
    END IF;
    INSERT INTO kaname.fga_outbox(event_type,payload,created_at)
        SELECT e.row_value->>'event_type',e.row_value->'payload',(e.row_value->>'created_at')::timestamptz
        FROM ONLY pg_temp.kaname_authority_sequence_effects e
        WHERE e.nonce=(proof->>'nonce')::uuid AND e.selected AND e.table_name='fga_outbox' ORDER BY e.ordinal;
    INSERT INTO kaname.access_binding_emitted_tuples(binding_id,fga_user,relation,object,source)
        SELECT binding_id,e.row_value#>>'{payload,user}',e.row_value#>>'{payload,relation}',
            e.row_value#>>'{payload,object}','binding'
        FROM ONLY pg_temp.kaname_authority_sequence_effects e
        WHERE e.nonce=(proof->>'nonce')::uuid AND e.selected AND e.table_name='fga_outbox' ORDER BY e.ordinal;
    INSERT INTO kaname.resource_reconcile_outbox(id,object_type,object_id,event_type)
        OVERRIDING SYSTEM VALUE VALUES((frame->>'reconcile_id')::bigint,'iam.accessBinding',binding_id,'mirror.upsert');
    PERFORM kaname._authority_sequence_complete_v3();
    UPDATE ONLY pg_temp.kaname_binding_gen1_create f SET completed=true
        WHERE f.nonce=(proof->>'nonce')::uuid AND NOT f.completed;
    IF NOT FOUND THEN RAISE EXCEPTION 'protected binding create completion differs' USING ERRCODE='42501'; END IF;
    RETURN actual;
END;
$apply$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_gen1_create_ready_v1(p_runtime oid,p_runtime_name text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE seat oid; owner_oid oid:=current_user::regrole;
BEGIN
    seat:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
    RETURN seat IS NOT NULL
        AND kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS TRUE
        AND NOT has_any_column_privilege(seat,'kaname.access_bindings','INSERT')
        AND NOT has_any_column_privilege(seat,'kaname.access_binding_subjects','INSERT')
        AND kaname.authority_staged_contract_validate_v3() IS TRUE
        AND kaname._authority_full_contract_storage_v3() IS TRUE
        AND NOT EXISTS(SELECT FROM unnest(ARRAY[
            'kaname.authority_binding_gen1_create_ready_v1(oid,text)',
            'kaname.authority_binding_gen1_create_enter_v1(text,jsonb,boolean,jsonb,text,text,text,jsonb,oid,text)',
            'kaname.authority_binding_gen1_create_prepare_v1(jsonb,jsonb,text[])',
            'kaname.authority_binding_gen1_create_phase_v1(text,text,integer,integer)',
            'kaname.authority_binding_gen1_create_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)',
            'kaname.authority_binding_gen1_create_apply_v1(timestamptz)'
        ]) expected(signature) WHERE NOT EXISTS(
            SELECT FROM pg_catalog.pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
            WHERE p.oid=to_regprocedure(expected.signature) AND p.proowner=owner_oid
              AND (a.grantor,a.grantee,a.privilege_type,a.is_grantable)=(owner_oid,seat,'EXECUTE',false)));
END;
$ready$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_gen1_create_install_v1() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE seat name; fn record; grantee record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    SELECT r.rolname INTO seat FROM ONLY kaname.authority_role_actor_login e
        JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(e.role_oid,e.role_name)
        JOIN pg_catalog.pg_roles u ON (u.oid,u.rolname)=(e.runtime_oid,e.runtime_name)
        WHERE e.singleton AND e.runtime_oid<>e.role_oid AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
          AND kaname._authority_role_actor_ordinary_login_v1(u.oid)
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=r.oid)
          AND NOT has_any_column_privilege(r.oid,'kaname.access_bindings','INSERT')
          AND NOT has_any_column_privilege(r.oid,'kaname.access_binding_subjects','INSERT')
          AND has_function_privilege(r.oid,
            'kaname.authority_binding_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,oid,text)','EXECUTE');
    FOR fn IN SELECT signature::regprocedure AS procedure,exported FROM (VALUES
        ('kaname._authority_binding_gen1_create_frame_v1(jsonb)',false),
        ('kaname.authority_binding_gen1_create_install_v1()',false),
        ('kaname.authority_binding_gen1_create_ready_v1(oid,text)',true),
        ('kaname.authority_binding_gen1_create_enter_v1(text,jsonb,boolean,jsonb,text,text,text,jsonb,oid,text)',true),
        ('kaname.authority_binding_gen1_create_prepare_v1(jsonb,jsonb,text[])',true),
        ('kaname.authority_binding_gen1_create_phase_v1(text,text,integer,integer)',true),
        ('kaname.authority_binding_gen1_create_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)',true),
        ('kaname.authority_binding_gen1_create_apply_v1(timestamptz)',true)
    ) expected(signature,exported) LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn.procedure AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn.procedure,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
        IF seat IS NOT NULL AND fn.exported THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn.procedure,seat);
        END IF;
    END LOOP;
END;
$install$;
-- +goose StatementEnd

SELECT kaname.authority_binding_gen1_create_install_v1();

-- Exact predecessor patches follow.
-- +goose StatementBegin
DO $binding_gen1_create_pins$
DECLARE patch record; edit jsonb; fn regprocedure; definition text; original text; body text; needle text;
BEGIN
    FOR patch IN SELECT * FROM (VALUES
        ('authority_binding_sequence_prepare_v3(text,jsonb)',
         '09c35de89c89e94bcec91a070a6e4f006030634994d8f3bdafbec0f13f11911a','38b1c0508d7e6be4a40a778810cc96eb178357518d96382a9bd8d9166c476f26',
         jsonb_build_array(jsonb_build_array($was$source_store oid;$was$,$now$source_store oid;gen1 jsonb;$now$),
            jsonb_build_array($was$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind'<>'binding' OR proof->>'purpose'<>'decision' OR p_mode IS NULL$was$,$now$ proof:=kaname.authority_protocol_attestation();
 gen1:=kaname._authority_binding_gen1_create_frame_v1(proof);
 IF proof IS NULL OR proof->>'kind'<>'binding'
 OR (proof->>'purpose'<>'decision' AND (gen1 IS NULL OR p_mode IS DISTINCT FROM 'create')) OR p_mode IS NULL$now$),
            jsonb_build_array($was$  IF p_input ? 'access_labels' AND (
   proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'mode' IS DISTINCT FROM 'global'$was$,$now$  IF gen1 IS NOT NULL AND (p_input->>'id' IS DISTINCT FROM gen1->>'binding_id'
   OR actor IS DISTINCT FROM gen1->'actor' OR NOT p_input ? 'access_labels') THEN
   RAISE EXCEPTION 'protected binding create compiler frame differs' USING ERRCODE='42501';END IF;
  IF p_input ? 'access_labels' AND (
   (proof->>'writer_contract' IS DISTINCT FROM '2' AND gen1 IS NULL) OR proof->>'mode' IS DISTINCT FROM 'global'$now$),
            jsonb_build_array($was$actor IS NOT NULL AND proof->>'writer_contract'='2');$was$,$now$actor IS NOT NULL AND (proof->>'writer_contract'='2' OR gen1 IS NOT NULL));$now$),
            jsonb_build_array($was$IF p_mode='create' AND proof->>'writer_contract'='2' THEN$was$,$now$IF p_mode='create' AND (proof->>'writer_contract'='2' OR gen1 IS NOT NULL) THEN$now$))),
        ('authority_binding_create_labels_v1(text,text,integer,integer)',
         '63f36819fe79d002c2fe377d7610f9e2d2bd52ca8f1cc583a0de16956147d833','ed12d47afee9ecca78f525a95fb2b08f5547503a36331eb9af7eb556354920dc',
         jsonb_build_array(jsonb_build_array($was$IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'$was$,$now$IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR ((proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'writer_contract' IS DISTINCT FROM '2')
           AND kaname._authority_binding_gen1_create_frame_v1(proof) IS NULL)$now$))),
        ('_authority_binding_create_insert_origin_v1(text,boolean)',
         '1e526431924df893c12f300a52808331fe3bb4e909782bd742ced2c4f3ed8073','11ac3b96f178f1543d867d23c2799b3f8c2f07cc56abbfddcd514cd54a712b78',
         jsonb_build_array(jsonb_build_array($was$IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'$was$,$now$IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR ((proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'writer_contract' IS DISTINCT FROM '2')
           AND kaname._authority_binding_gen1_create_frame_v1(proof) IS NULL)$now$))),
        ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)',
         'bccb6bbf25a1e15c5da8bc5e385bf26bc33c42dcca7469ac6098d245b9fb8871','c750a5147e78f068a0160c5f944e038abfc61e9b8edcbe7158ff5742ba1e1ccb',
         jsonb_build_array(jsonb_build_array($was$IF proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'kind' IS DISTINCT FROM 'binding'
  OR proof->>'purpose' IS DISTINCT FROM 'decision' OR header->>'family' IS DISTINCT FROM 'binding'$was$,$now$IF proof->>'kind' IS DISTINCT FROM 'binding'
  OR ((proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision')
      AND kaname._authority_binding_gen1_create_frame_v1(proof) IS NULL)
  OR header->>'family' IS DISTINCT FROM 'binding'$now$))),
        ('authority_protocol_row_guard()',
         '8203ddb9d6c44eacdc96c360c4ec40fa3e0e8789ea402f538f2b40030b4f5a60','43bf452261ebb05360cd97b73603d8d728b3be85135f881b2d0767e99169222d',
         jsonb_build_array(jsonb_build_array($was$ -- A FULL Binding.Create must match the untouched first effect. Verify its source receipts$was$,$now$ -- A signed Binding.Create must match the untouched first effect. Verify its source receipts$now$),
            jsonb_build_array($was$  IF proof->>'writer_contract'='2' AND proof->>'kind'='binding' AND proof->>'purpose'='decision' THEN$was$,$now$  IF (proof->>'writer_contract'='2' AND proof->>'kind'='binding' AND proof->>'purpose'='decision')
     OR kaname._authority_binding_gen1_create_frame_v1(proof) IS NOT NULL THEN$now$))),
        ('authority_binding_gen1_metadata_install_v1()',
         '640d97775d063d542bf25fbbbc7f157a16eeb0992d72a6ecb2a6c7d0f528d69e','499ae1bbc95b84c887a7e5858d6e197f3fc682173274ec55b633078214b69015',
         jsonb_build_array(jsonb_build_array($was$    END LOOP;
END;$was$,$now$    END LOOP;
    PERFORM kaname.authority_binding_gen1_create_install_v1();
END;$now$))),
        ('_authority_same_pair_exec_acl_v1(oid,oid,oid[])',
         '9af3a8e0cf6991f0d546043398d6f20272dc1bc53782644b8860788d9dc9bd2b','796b0ac72c49e2b354dee276be2c9ce27469a3d658554ddc2f3e98f7609ad1f3',
         jsonb_build_array(jsonb_build_array($was$        'kaname.authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)',$was$,$now$        'kaname.authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)',
        'kaname.authority_binding_gen1_create_enter_v1(text,jsonb,boolean,jsonb,text,text,text,jsonb,oid,text)',
        'kaname.authority_binding_gen1_create_prepare_v1(jsonb,jsonb,text[])',
        'kaname.authority_binding_gen1_create_phase_v1(text,text,integer,integer)',
        'kaname.authority_binding_gen1_create_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)',
        'kaname.authority_binding_gen1_create_apply_v1(timestamptz)',
        'kaname.authority_binding_gen1_create_ready_v1(oid,text)',$now$))),
        ('_authority_crud_storage_v3()',
         '3bdc07f3855a6fd29f0ab5859afb22685651e64c1a55a9fc8c2385252de4210b','3325470fdb9ad9538f238f60b8d567d3db9572bf873d1dd858861165ec93c123',
         jsonb_build_array(jsonb_build_array($was$09c35de89c89e94bcec91a070a6e4f006030634994d8f3bdafbec0f13f11911a$was$,$now$38b1c0508d7e6be4a40a778810cc96eb178357518d96382a9bd8d9166c476f26$now$),
            jsonb_build_array($was$bccb6bbf25a1e15c5da8bc5e385bf26bc33c42dcca7469ac6098d245b9fb8871$was$,$now$c750a5147e78f068a0160c5f944e038abfc61e9b8edcbe7158ff5742ba1e1ccb$now$),
            jsonb_build_array($was$9af3a8e0cf6991f0d546043398d6f20272dc1bc53782644b8860788d9dc9bd2b$was$,$now$796b0ac72c49e2b354dee276be2c9ce27469a3d658554ddc2f3e98f7609ad1f3$now$),
            jsonb_build_array($was$63f36819fe79d002c2fe377d7610f9e2d2bd52ca8f1cc583a0de16956147d833$was$,$now$ed12d47afee9ecca78f525a95fb2b08f5547503a36331eb9af7eb556354920dc$now$),
            jsonb_build_array($was$1e526431924df893c12f300a52808331fe3bb4e909782bd742ced2c4f3ed8073$was$,$now$11ac3b96f178f1543d867d23c2799b3f8c2f07cc56abbfddcd514cd54a712b78$now$),
            jsonb_build_array($was$ ('authority_binding_create_protected_insert_v1(text)','040df7d637e341e3d4949741e34674c31ba87f74ce89c602f32626528241ff99',true,'v',true,'export'),$was$,$now$ ('authority_binding_create_protected_insert_v1(text)','040df7d637e341e3d4949741e34674c31ba87f74ce89c602f32626528241ff99',true,'v',true,'export'),
 ('_authority_binding_gen1_create_frame_v1(jsonb)','676b41f1a858596c7a32392018b71864eee84f2185076e869dde3643f0e5b30c',false,'s',true,'private'),
 ('authority_binding_gen1_create_install_v1()','ca264bc54e4c27e89097a57393453888db929e3b7b28ebc14bf62f9e9ef9dff6',false,'v',true,'private'),
 ('authority_binding_gen1_create_enter_v1(text,jsonb,boolean,jsonb,text,text,text,jsonb,oid,text)','485fc95fdf00d1bc6301ca8aee8a522b4f703c1c8b723e0558044cb74c0afd57',true,'v',true,'role_login'),
 ('authority_binding_gen1_create_prepare_v1(jsonb,jsonb,text[])','9e35e578769bc06faa1c193b4d63d329e37d5aba10a32336a2bcca9766fd16f9',true,'v',true,'role_login'),
 ('authority_binding_gen1_create_phase_v1(text,text,integer,integer)','9e21b465483f59b4b144b206e39c3426718842713a93e3aa40a7b9e0865abf7c',true,'v',true,'role_login'),
 ('authority_binding_gen1_create_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','4b8ec5903a83bbdfff359e902a8f5b59307b376db79a6f875dd1932846a54e3a',true,'v',true,'role_login'),
 ('authority_binding_gen1_create_apply_v1(timestamptz)','83d94dccdb491f503645100a426c1cff741970659a292d66ead0fbae2ab9cae4',true,'v',true,'role_login'),
 ('authority_binding_gen1_create_ready_v1(oid,text)','5d4bb5e3693533fa21d40ffe9f720cdb161169df72433665e1e15dc193d2ff2c',true,'s',true,'role_login'),$now$),
            jsonb_build_array($was$  ('authority_role_actor_pair_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime_oid','p_runtime_name']),$was$,$now$  ('authority_role_actor_pair_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime_oid','p_runtime_name']),
  ('_authority_binding_gen1_create_frame_v1(jsonb)','jsonb',1,ARRAY['p_proof']),
  ('authority_binding_gen1_create_install_v1()','void',0,NULL::text[]),
  ('authority_binding_gen1_create_enter_v1(text,jsonb,boolean,jsonb,text,text,text,jsonb,oid,text)','timestamptz',10,ARRAY['p_id','p_actor','p_check','p_owners','p_model','p_catalog','p_projector','p_population','p_runtime','p_runtime_name']),
  ('authority_binding_gen1_create_prepare_v1(jsonb,jsonb,text[])','void',3,ARRAY['p_input','p_held_targets','p_audit_ids']),
  ('authority_binding_gen1_create_phase_v1(text,text,integer,integer)','jsonb',4,ARRAY['p_phase','p_id','p_rows','p_reads']),
  ('authority_binding_gen1_create_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','jsonb',18,ARRAY['p_mutation','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads']),
  ('authority_binding_gen1_create_apply_v1(timestamptz)','kaname.access_bindings',1,ARRAY['p_decision']),
  ('authority_binding_gen1_create_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime','p_runtime_name']),$now$))),
        ('_authority_full_contract_storage_v3()',
         'ca9672f61e9e18d9f3a1e71af586dc630c9b3dc1e0b142fedf22bf29fd501d0f','d3a018de5fce1b1524e6ebdfb78c13704241166567dcd1a0cd9af90fceb30a6a',
         jsonb_build_array(jsonb_build_array($was$8203ddb9d6c44eacdc96c360c4ec40fa3e0e8789ea402f538f2b40030b4f5a60$was$,$now$43bf452261ebb05360cd97b73603d8d728b3be85135f881b2d0767e99169222d$now$),
            jsonb_build_array($was$3bdc07f3855a6fd29f0ab5859afb22685651e64c1a55a9fc8c2385252de4210b$was$,$now$3325470fdb9ad9538f238f60b8d567d3db9572bf873d1dd858861165ec93c123$now$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'c8ac65a0c5a1c064b79db23ecfa3af8f5dfd0feeed9b41c13d745c15622bcc0a','d574b9a3d20c87add0c88fa7485dee0a63728c2d603f590e292567e4e709b5a7',
         jsonb_build_array(jsonb_build_array($was$8203ddb9d6c44eacdc96c360c4ec40fa3e0e8789ea402f538f2b40030b4f5a60$was$,$now$43bf452261ebb05360cd97b73603d8d728b3be85135f881b2d0767e99169222d$now$),
            jsonb_build_array($was$3bdc07f3855a6fd29f0ab5859afb22685651e64c1a55a9fc8c2385252de4210b$was$,$now$3325470fdb9ad9538f238f60b8d567d3db9572bf873d1dd858861165ec93c123$now$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'b5492d2fc597851157aab277f49aea948147bf71f09bf8961bb95fe3fceff631','6ab93d681c785836f6472706c26dad05b4017a91478b4b54f1510941e5ed8974',
         jsonb_build_array(jsonb_build_array($was$ca9672f61e9e18d9f3a1e71af586dc630c9b3dc1e0b142fedf22bf29fd501d0f$was$,$now$d3a018de5fce1b1524e6ebdfb78c13704241166567dcd1a0cd9af90fceb30a6a$now$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         'a2b3aa255891d7f56d107a28a23eca4bf503094ad12394bf3a01b18184f737d0','45aa83ce239fb78f655897d40aab3d1dc8ccecc82e992e43a3593221716f8c33',
         jsonb_build_array(jsonb_build_array($was$b5492d2fc597851157aab277f49aea948147bf71f09bf8961bb95fe3fceff631$was$,$now$6ab93d681c785836f6472706c26dad05b4017a91478b4b54f1510941e5ed8974$now$)))
    ) AS patches(signature,previous_digest,next_digest,edits) LOOP
        fn:=to_regprocedure('kaname.'||patch.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM patch.previous_digest
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'protected binding create predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
            needle:=edit->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'protected binding create patch is ambiguous for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM patch.next_digest THEN
            RAISE EXCEPTION 'protected binding create hash differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,body);
    END LOOP;
END;
$binding_gen1_create_pins$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding_gen1_create_verify$
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'protected binding create storage verification failed' USING ERRCODE='55000';
    END IF;
END;
$binding_gen1_create_verify$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $binding_gen1_create_pins$
DECLARE patch record; edit jsonb; fn regprocedure; definition text; original text; body text; needle text;
BEGIN
    FOR patch IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '45aa83ce239fb78f655897d40aab3d1dc8ccecc82e992e43a3593221716f8c33','a2b3aa255891d7f56d107a28a23eca4bf503094ad12394bf3a01b18184f737d0',
         jsonb_build_array(jsonb_build_array($was$6ab93d681c785836f6472706c26dad05b4017a91478b4b54f1510941e5ed8974$was$,$now$b5492d2fc597851157aab277f49aea948147bf71f09bf8961bb95fe3fceff631$now$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '6ab93d681c785836f6472706c26dad05b4017a91478b4b54f1510941e5ed8974','b5492d2fc597851157aab277f49aea948147bf71f09bf8961bb95fe3fceff631',
         jsonb_build_array(jsonb_build_array($was$d3a018de5fce1b1524e6ebdfb78c13704241166567dcd1a0cd9af90fceb30a6a$was$,$now$ca9672f61e9e18d9f3a1e71af586dc630c9b3dc1e0b142fedf22bf29fd501d0f$now$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'd574b9a3d20c87add0c88fa7485dee0a63728c2d603f590e292567e4e709b5a7','c8ac65a0c5a1c064b79db23ecfa3af8f5dfd0feeed9b41c13d745c15622bcc0a',
         jsonb_build_array(jsonb_build_array($was$3325470fdb9ad9538f238f60b8d567d3db9572bf873d1dd858861165ec93c123$was$,$now$3bdc07f3855a6fd29f0ab5859afb22685651e64c1a55a9fc8c2385252de4210b$now$),
            jsonb_build_array($was$43bf452261ebb05360cd97b73603d8d728b3be85135f881b2d0767e99169222d$was$,$now$8203ddb9d6c44eacdc96c360c4ec40fa3e0e8789ea402f538f2b40030b4f5a60$now$))),
        ('_authority_full_contract_storage_v3()',
         'd3a018de5fce1b1524e6ebdfb78c13704241166567dcd1a0cd9af90fceb30a6a','ca9672f61e9e18d9f3a1e71af586dc630c9b3dc1e0b142fedf22bf29fd501d0f',
         jsonb_build_array(jsonb_build_array($was$3325470fdb9ad9538f238f60b8d567d3db9572bf873d1dd858861165ec93c123$was$,$now$3bdc07f3855a6fd29f0ab5859afb22685651e64c1a55a9fc8c2385252de4210b$now$),
            jsonb_build_array($was$43bf452261ebb05360cd97b73603d8d728b3be85135f881b2d0767e99169222d$was$,$now$8203ddb9d6c44eacdc96c360c4ec40fa3e0e8789ea402f538f2b40030b4f5a60$now$))),
        ('_authority_crud_storage_v3()',
         '3325470fdb9ad9538f238f60b8d567d3db9572bf873d1dd858861165ec93c123','3bdc07f3855a6fd29f0ab5859afb22685651e64c1a55a9fc8c2385252de4210b',
         jsonb_build_array(jsonb_build_array($was$  ('authority_role_actor_pair_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime_oid','p_runtime_name']),
  ('_authority_binding_gen1_create_frame_v1(jsonb)','jsonb',1,ARRAY['p_proof']),
  ('authority_binding_gen1_create_install_v1()','void',0,NULL::text[]),
  ('authority_binding_gen1_create_enter_v1(text,jsonb,boolean,jsonb,text,text,text,jsonb,oid,text)','timestamptz',10,ARRAY['p_id','p_actor','p_check','p_owners','p_model','p_catalog','p_projector','p_population','p_runtime','p_runtime_name']),
  ('authority_binding_gen1_create_prepare_v1(jsonb,jsonb,text[])','void',3,ARRAY['p_input','p_held_targets','p_audit_ids']),
  ('authority_binding_gen1_create_phase_v1(text,text,integer,integer)','jsonb',4,ARRAY['p_phase','p_id','p_rows','p_reads']),
  ('authority_binding_gen1_create_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','jsonb',18,ARRAY['p_mutation','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads']),
  ('authority_binding_gen1_create_apply_v1(timestamptz)','kaname.access_bindings',1,ARRAY['p_decision']),
  ('authority_binding_gen1_create_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime','p_runtime_name']),$was$,$now$  ('authority_role_actor_pair_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime_oid','p_runtime_name']),$now$),
            jsonb_build_array($was$ ('authority_binding_create_protected_insert_v1(text)','040df7d637e341e3d4949741e34674c31ba87f74ce89c602f32626528241ff99',true,'v',true,'export'),
 ('_authority_binding_gen1_create_frame_v1(jsonb)','676b41f1a858596c7a32392018b71864eee84f2185076e869dde3643f0e5b30c',false,'s',true,'private'),
 ('authority_binding_gen1_create_install_v1()','ca264bc54e4c27e89097a57393453888db929e3b7b28ebc14bf62f9e9ef9dff6',false,'v',true,'private'),
 ('authority_binding_gen1_create_enter_v1(text,jsonb,boolean,jsonb,text,text,text,jsonb,oid,text)','485fc95fdf00d1bc6301ca8aee8a522b4f703c1c8b723e0558044cb74c0afd57',true,'v',true,'role_login'),
 ('authority_binding_gen1_create_prepare_v1(jsonb,jsonb,text[])','9e35e578769bc06faa1c193b4d63d329e37d5aba10a32336a2bcca9766fd16f9',true,'v',true,'role_login'),
 ('authority_binding_gen1_create_phase_v1(text,text,integer,integer)','9e21b465483f59b4b144b206e39c3426718842713a93e3aa40a7b9e0865abf7c',true,'v',true,'role_login'),
 ('authority_binding_gen1_create_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','4b8ec5903a83bbdfff359e902a8f5b59307b376db79a6f875dd1932846a54e3a',true,'v',true,'role_login'),
 ('authority_binding_gen1_create_apply_v1(timestamptz)','83d94dccdb491f503645100a426c1cff741970659a292d66ead0fbae2ab9cae4',true,'v',true,'role_login'),
 ('authority_binding_gen1_create_ready_v1(oid,text)','5d4bb5e3693533fa21d40ffe9f720cdb161169df72433665e1e15dc193d2ff2c',true,'s',true,'role_login'),$was$,$now$ ('authority_binding_create_protected_insert_v1(text)','040df7d637e341e3d4949741e34674c31ba87f74ce89c602f32626528241ff99',true,'v',true,'export'),$now$),
            jsonb_build_array($was$11ac3b96f178f1543d867d23c2799b3f8c2f07cc56abbfddcd514cd54a712b78$was$,$now$1e526431924df893c12f300a52808331fe3bb4e909782bd742ced2c4f3ed8073$now$),
            jsonb_build_array($was$ed12d47afee9ecca78f525a95fb2b08f5547503a36331eb9af7eb556354920dc$was$,$now$63f36819fe79d002c2fe377d7610f9e2d2bd52ca8f1cc583a0de16956147d833$now$),
            jsonb_build_array($was$796b0ac72c49e2b354dee276be2c9ce27469a3d658554ddc2f3e98f7609ad1f3$was$,$now$9af3a8e0cf6991f0d546043398d6f20272dc1bc53782644b8860788d9dc9bd2b$now$),
            jsonb_build_array($was$c750a5147e78f068a0160c5f944e038abfc61e9b8edcbe7158ff5742ba1e1ccb$was$,$now$bccb6bbf25a1e15c5da8bc5e385bf26bc33c42dcca7469ac6098d245b9fb8871$now$),
            jsonb_build_array($was$38b1c0508d7e6be4a40a778810cc96eb178357518d96382a9bd8d9166c476f26$was$,$now$09c35de89c89e94bcec91a070a6e4f006030634994d8f3bdafbec0f13f11911a$now$))),
        ('_authority_same_pair_exec_acl_v1(oid,oid,oid[])',
         '796b0ac72c49e2b354dee276be2c9ce27469a3d658554ddc2f3e98f7609ad1f3','9af3a8e0cf6991f0d546043398d6f20272dc1bc53782644b8860788d9dc9bd2b',
         jsonb_build_array(jsonb_build_array($was$        'kaname.authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)',
        'kaname.authority_binding_gen1_create_enter_v1(text,jsonb,boolean,jsonb,text,text,text,jsonb,oid,text)',
        'kaname.authority_binding_gen1_create_prepare_v1(jsonb,jsonb,text[])',
        'kaname.authority_binding_gen1_create_phase_v1(text,text,integer,integer)',
        'kaname.authority_binding_gen1_create_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)',
        'kaname.authority_binding_gen1_create_apply_v1(timestamptz)',
        'kaname.authority_binding_gen1_create_ready_v1(oid,text)',$was$,$now$        'kaname.authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)',$now$))),
        ('authority_binding_gen1_metadata_install_v1()',
         '499ae1bbc95b84c887a7e5858d6e197f3fc682173274ec55b633078214b69015','640d97775d063d542bf25fbbbc7f157a16eeb0992d72a6ecb2a6c7d0f528d69e',
         jsonb_build_array(jsonb_build_array($was$    END LOOP;
    PERFORM kaname.authority_binding_gen1_create_install_v1();
END;$was$,$now$    END LOOP;
END;$now$))),
        ('authority_protocol_row_guard()',
         '43bf452261ebb05360cd97b73603d8d728b3be85135f881b2d0767e99169222d','8203ddb9d6c44eacdc96c360c4ec40fa3e0e8789ea402f538f2b40030b4f5a60',
         jsonb_build_array(jsonb_build_array($was$  IF (proof->>'writer_contract'='2' AND proof->>'kind'='binding' AND proof->>'purpose'='decision')
     OR kaname._authority_binding_gen1_create_frame_v1(proof) IS NOT NULL THEN$was$,$now$  IF proof->>'writer_contract'='2' AND proof->>'kind'='binding' AND proof->>'purpose'='decision' THEN$now$),
            jsonb_build_array($was$ -- A signed Binding.Create must match the untouched first effect. Verify its source receipts$was$,$now$ -- A FULL Binding.Create must match the untouched first effect. Verify its source receipts$now$))),
        ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)',
         'c750a5147e78f068a0160c5f944e038abfc61e9b8edcbe7158ff5742ba1e1ccb','bccb6bbf25a1e15c5da8bc5e385bf26bc33c42dcca7469ac6098d245b9fb8871',
         jsonb_build_array(jsonb_build_array($was$IF proof->>'kind' IS DISTINCT FROM 'binding'
  OR ((proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision')
      AND kaname._authority_binding_gen1_create_frame_v1(proof) IS NULL)
  OR header->>'family' IS DISTINCT FROM 'binding'$was$,$now$IF proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'kind' IS DISTINCT FROM 'binding'
  OR proof->>'purpose' IS DISTINCT FROM 'decision' OR header->>'family' IS DISTINCT FROM 'binding'$now$))),
        ('_authority_binding_create_insert_origin_v1(text,boolean)',
         '11ac3b96f178f1543d867d23c2799b3f8c2f07cc56abbfddcd514cd54a712b78','1e526431924df893c12f300a52808331fe3bb4e909782bd742ced2c4f3ed8073',
         jsonb_build_array(jsonb_build_array($was$IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR ((proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'writer_contract' IS DISTINCT FROM '2')
           AND kaname._authority_binding_gen1_create_frame_v1(proof) IS NULL)$was$,$now$IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'$now$))),
        ('authority_binding_create_labels_v1(text,text,integer,integer)',
         'ed12d47afee9ecca78f525a95fb2b08f5547503a36331eb9af7eb556354920dc','63f36819fe79d002c2fe377d7610f9e2d2bd52ca8f1cc583a0de16956147d833',
         jsonb_build_array(jsonb_build_array($was$IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR ((proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'writer_contract' IS DISTINCT FROM '2')
           AND kaname._authority_binding_gen1_create_frame_v1(proof) IS NULL)$was$,$now$IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
       OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'$now$))),
        ('authority_binding_sequence_prepare_v3(text,jsonb)',
         '38b1c0508d7e6be4a40a778810cc96eb178357518d96382a9bd8d9166c476f26','09c35de89c89e94bcec91a070a6e4f006030634994d8f3bdafbec0f13f11911a',
         jsonb_build_array(jsonb_build_array($was$IF p_mode='create' AND (proof->>'writer_contract'='2' OR gen1 IS NOT NULL) THEN$was$,$now$IF p_mode='create' AND proof->>'writer_contract'='2' THEN$now$),
            jsonb_build_array($was$actor IS NOT NULL AND (proof->>'writer_contract'='2' OR gen1 IS NOT NULL));$was$,$now$actor IS NOT NULL AND proof->>'writer_contract'='2');$now$),
            jsonb_build_array($was$  IF gen1 IS NOT NULL AND (p_input->>'id' IS DISTINCT FROM gen1->>'binding_id'
   OR actor IS DISTINCT FROM gen1->'actor' OR NOT p_input ? 'access_labels') THEN
   RAISE EXCEPTION 'protected binding create compiler frame differs' USING ERRCODE='42501';END IF;
  IF p_input ? 'access_labels' AND (
   (proof->>'writer_contract' IS DISTINCT FROM '2' AND gen1 IS NULL) OR proof->>'mode' IS DISTINCT FROM 'global'$was$,$now$  IF p_input ? 'access_labels' AND (
   proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'mode' IS DISTINCT FROM 'global'$now$),
            jsonb_build_array($was$ proof:=kaname.authority_protocol_attestation();
 gen1:=kaname._authority_binding_gen1_create_frame_v1(proof);
 IF proof IS NULL OR proof->>'kind'<>'binding'
 OR (proof->>'purpose'<>'decision' AND (gen1 IS NULL OR p_mode IS DISTINCT FROM 'create')) OR p_mode IS NULL$was$,$now$ proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind'<>'binding' OR proof->>'purpose'<>'decision' OR p_mode IS NULL$now$),
            jsonb_build_array($was$source_store oid;gen1 jsonb;$was$,$now$source_store oid;$now$)))
    ) AS patches(signature,previous_digest,next_digest,edits) LOOP
        fn:=to_regprocedure('kaname.'||patch.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM patch.previous_digest
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'protected binding create predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
            needle:=edit->>0;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'protected binding create patch is ambiguous for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM patch.next_digest THEN
            RAISE EXCEPTION 'protected binding create hash differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,body);
    END LOOP;
END;
$binding_gen1_create_pins$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_binding_gen1_create_ready_v1(oid,text);
DROP FUNCTION kaname.authority_binding_gen1_create_apply_v1(timestamptz);
DROP FUNCTION kaname.authority_binding_gen1_create_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer);
DROP FUNCTION kaname.authority_binding_gen1_create_phase_v1(text,text,integer,integer);
DROP FUNCTION kaname.authority_binding_gen1_create_prepare_v1(jsonb,jsonb,text[]);
DROP FUNCTION kaname.authority_binding_gen1_create_enter_v1(text,jsonb,boolean,jsonb,text,text,text,jsonb,oid,text);
DROP FUNCTION kaname.authority_binding_gen1_create_install_v1();
DROP FUNCTION kaname._authority_binding_gen1_create_frame_v1(jsonb);

-- +goose StatementBegin
DO $binding_gen1_create_verify$
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'protected binding create storage verification failed' USING ERRCODE='55000';
    END IF;
END;
$binding_gen1_create_verify$;
-- +goose StatementEnd
