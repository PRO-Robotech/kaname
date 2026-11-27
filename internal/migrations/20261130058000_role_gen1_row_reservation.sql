-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- Same physical token as the role preparation. A project-scoped role also
-- depends on its current owning account. Capture both in the same snapshot;
-- in the RC command the parent row is acquired before the project row.
CREATE FUNCTION kaname._authority_role_gen1_scope_v1(p_role jsonb,p_hold boolean)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $scope$
DECLARE v_account_id text:=nullif(p_role->>'account_id',''); v_project_id text:=nullif(p_role->>'project_id','');
    a jsonb; p jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_hold IS NULL OR num_nonnulls(v_account_id,v_project_id)<>1 THEN
        RAISE EXCEPTION 'invalid Gen1 role scope' USING ERRCODE='22023';
    END IF;
    IF v_project_id IS NOT NULL THEN
        SELECT t.account_id INTO v_account_id FROM ONLY kaname.projects t WHERE t.id=v_project_id;
    END IF;
    IF p_hold THEN
        SELECT jsonb_build_array(t.xmin::text,t.ctid::text,to_jsonb(t)) INTO a
            FROM ONLY kaname.accounts t WHERE t.id=v_account_id FOR SHARE OF t NOWAIT;
        IF v_project_id IS NOT NULL THEN
            SELECT jsonb_build_array(t.xmin::text,t.ctid::text,to_jsonb(t)) INTO p
                FROM ONLY kaname.projects t WHERE t.id=v_project_id AND t.account_id=a#>>'{2,id}' FOR SHARE OF t NOWAIT;
        END IF;
    ELSE
        SELECT jsonb_build_array(t.xmin::text,t.ctid::text,to_jsonb(t)) INTO a
            FROM ONLY kaname.accounts t WHERE t.id=v_account_id;
        IF v_project_id IS NOT NULL THEN
            SELECT jsonb_build_array(t.xmin::text,t.ctid::text,to_jsonb(t)) INTO p
                FROM ONLY kaname.projects t WHERE t.id=v_project_id AND t.account_id=a#>>'{2,id}';
        END IF;
    END IF;
    IF a IS NULL OR (v_project_id IS NOT NULL AND p IS NULL) THEN
        RAISE EXCEPTION 'Gen1 role definition scope changed' USING ERRCODE='40001';
    END IF;
    RETURN jsonb_build_object('account',a,'project',p);
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'Gen1 role definition scope is busy' USING ERRCODE='40001';
END;
$scope$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Compute precisely the root row written by insertAt/updateCASAt. Keep every
-- untouched physical column on Update, including protected labels. A rules
-- mask also stores the permissions projection. Selector-move commands have
-- their own lossless image; they may not use this ordinary image as approval.
CREATE FUNCTION kaname._authority_role_gen1_row_image_v1(p_request jsonb,p_old jsonb,p_stamp timestamptz)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $image$
DECLARE r jsonb:=p_request->'role'; mask jsonb:=p_request->'mask'; result jsonb:=p_old; field text;
BEGIN
    IF p_stamp IS NULL OR NOT isfinite(p_stamp) THEN RAISE EXCEPTION 'invalid Gen1 role row stamp' USING ERRCODE='22023'; END IF;
    IF p_request->'create'='true' THEN
        IF p_old IS NOT NULL THEN RAISE EXCEPTION 'unexpected Gen1 role creation OLD' USING ERRCODE='40001'; END IF;
        RETURN to_jsonb(jsonb_populate_record(NULL::kaname.roles,r||jsonb_build_object(
            'account_id',nullif(r->>'account_id',''),'project_id',nullif(r->>'project_id',''),
            'cluster_id',NULL,'is_system',false,'owner_module',NULL,'owner_module_live',true,'live',true,
            'retired_at',NULL,'retired_reason',NULL,'retired_by',NULL,'access_labels','{}'::jsonb,
            'created_at',p_stamp,'updated_at',p_stamp)));
    END IF;
    IF p_old->'id' IS DISTINCT FROM r->'id' OR p_old->>'created_at' IS NULL THEN
        RAISE EXCEPTION 'unexpected Gen1 role update OLD' USING ERRCODE='40001';
    END IF;
    IF mask='[]' THEN mask:='["name","description","rules","permissions","labels"]'; END IF;
    IF mask ? 'rules' AND NOT mask ? 'permissions' THEN mask:=mask||'"permissions"'::jsonb; END IF;
    FOR field IN SELECT value FROM jsonb_array_elements_text(mask) LOOP
        IF field IS NULL OR field NOT IN ('name','description','rules','permissions','labels') THEN
            RAISE EXCEPTION 'unexpected Gen1 role update mask' USING ERRCODE='22023';
        END IF;
        result:=result||jsonb_build_object(field,r->field);
    END LOOP;
    RETURN result||jsonb_build_object('updated_at',greatest(p_stamp,(p_old->>'created_at')::timestamptz));
END;
$image$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Reuse the exact FULL role table/sequence lock order. Even an already-held
-- role row does not exclude a SHARE table lock blocking later projection,
-- trigger, journal or carrier work after the final authorization clock.
DO $prewait$
DECLARE original text; start_at integer; tail text; end_at integer; bounded text;
BEGIN
    SELECT p.prosrc INTO STRICT original FROM pg_catalog.pg_proc p
      WHERE p.oid='kaname.authority_role_stage_epoch_lock(text[],jsonb)'::regprocedure
        AND p.proowner=current_user::regrole AND p.prosecdef;
    IF encode(sha256(convert_to(original,'UTF8')),'hex')<>'2f4e6d4569577abe84313594f72e973d8b5fb63ac2adbd5605640751c7bc5021' THEN
        RAISE EXCEPTION 'unexpected FULL role table prewait' USING ERRCODE='55000';
    END IF;
    start_at:=strpos(original,' LOCK TABLE kaname.access_binding_emitted_tuples,');
    tail:=substr(original,start_at);
    end_at:=strpos(tail,' IF p_accounts IS NULL THEN');
    IF start_at=0 OR end_at=0 THEN RAISE EXCEPTION 'role table prewait body missing' USING ERRCODE='55000'; END IF;
    bounded:=left(tail,end_at-1);
    IF encode(sha256(convert_to(bounded,'UTF8')),'hex')<>'e983913b0d59184e2e1623b360c6ab8c5bd2b86e5fca3763c4b54391e88bb6a3' THEN
        RAISE EXCEPTION 'unexpected extracted role table prewait' USING ERRCODE='55000';
    END IF;
    EXECUTE format('CREATE FUNCTION kaname._authority_role_gen1_table_prewait_v1() RETURNS void
        LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS %L',
        $prefix$DECLARE sequence_id regclass; BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 PERFORM kaname._authority_sequence_expect_v3('role');
$prefix$||bounded||'END;');
END;
$prewait$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Reserve the ID / scope-specific unique name before any consumer finalizes
-- its clock. The table writer lock also covers writers that do not take an
-- advisory key. Distinguish name conflicts only inside the private command.
CREATE FUNCTION kaname._authority_role_gen1_hold_row_v1(p_actor jsonb,p_request jsonb,p_expected_scope jsonb,p_binding_epochs jsonb,p_policy_epochs jsonb,
    p_runtime_oid oid,p_runtime_name text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $hold$
DECLARE receipt jsonb; r jsonb:=p_request->'role'; physical jsonb; observed jsonb; scope_image jsonb;
    old_row jsonb; new_row jsonb; name_owner text; held jsonb;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    receipt:=kaname._authority_role_gen1_receipt_v1(p_actor,p_request,p_runtime_oid,p_runtime_name);
    PERFORM kaname._authority_role_gen1_table_prewait_v1();
    physical:=nullif(receipt->'physical','null'::jsonb);
    old_row:=physical->2;
    new_row:=kaname._authority_role_gen1_row_image_v1(p_request,old_row,transaction_timestamp());
    IF p_request->'create'='true' OR new_row->'name' IS DISTINCT FROM old_row->'name' THEN
        LOCK TABLE ONLY kaname.roles IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    END IF;
    IF EXISTS(SELECT FROM pg_catalog.pg_inherits WHERE inhparent IN ('kaname.roles'::regclass,'kaname.accounts'::regclass,'kaname.projects'::regclass)
          OR inhrelid IN ('kaname.roles'::regclass,'kaname.accounts'::regclass,'kaname.projects'::regclass)) THEN
        RAISE EXCEPTION 'unexpected Gen1 role or scope relation hierarchy' USING ERRCODE='42501';
    END IF;
    scope_image:=kaname._authority_role_gen1_scope_v1(r,true);
    IF scope_image IS DISTINCT FROM p_expected_scope THEN
        RAISE EXCEPTION 'Gen1 role definition scope differs from discovery' USING ERRCODE='40001';
    END IF;
    SELECT jsonb_build_array(t.xmin::text,t.ctid::text,to_jsonb(t)) INTO observed
        FROM ONLY kaname.roles t WHERE t.id=r->>'id';
    IF observed IS DISTINCT FROM physical THEN RAISE EXCEPTION 'Gen1 role row moved before reservation' USING ERRCODE='40001'; END IF;
    IF p_request->'create'='true' OR new_row->'name' IS DISTINCT FROM old_row->'name' THEN
        SELECT t.id INTO name_owner FROM ONLY kaname.roles t
          WHERE NOT t.is_system AND t.name=new_row->>'name' AND t.id<>r->>'id'
            AND ((t.account_id=new_row->>'account_id') OR (t.project_id=new_row->>'project_id'));
    END IF;
    IF jsonb_typeof(p_binding_epochs) IS DISTINCT FROM 'object' OR NOT (p_binding_epochs ?& ARRAY['$count','$sum','$generation',''])
      OR kaname.authority_binding_epoch_read(NULL::text[]) IS DISTINCT FROM p_binding_epochs THEN
        RAISE EXCEPTION 'Gen1 role binding population differs from discovery' USING ERRCODE='40001';
    END IF;
    IF jsonb_typeof(p_policy_epochs) IS DISTINCT FROM 'object' OR NOT (p_policy_epochs ? '*') OR
        (SELECT count(*) FROM jsonb_object_keys(p_policy_epochs))>4096 THEN
        RAISE EXCEPTION 'Gen1 role policy epoch discovery missing' USING ERRCODE='22023';
    END IF;
    held:=jsonb_build_object('old',old_row,'new',new_row,'scope',scope_image,'name_owner',name_owner,
        'binding_epochs',p_binding_epochs,'policy_epochs',p_policy_epochs,'population',receipt->'population',
        'version_matches',p_request->'create'='true' OR physical->>0=p_request->>'version');
    -- This one column belongs to the same private ON COMMIT DROP receipt.
    -- A second reservation in this transaction must not replace the first.
    IF EXISTS(SELECT FROM pg_catalog.pg_attribute WHERE attrelid='pg_temp.kaname_role_gen1_preparation'::regclass
        AND attname='held_row' AND NOT attisdropped) THEN RAISE EXCEPTION 'Gen1 role row already held' USING ERRCODE='42501'; END IF;
    ALTER TABLE ONLY pg_temp.kaname_role_gen1_preparation ADD COLUMN held_row jsonb;
    UPDATE ONLY pg_temp.kaname_role_gen1_preparation SET held_row=held WHERE singleton AND proof=receipt->'proof';
    IF NOT FOUND THEN RAISE EXCEPTION 'Gen1 role preparation changed during reservation' USING ERRCODE='42501'; END IF;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'Gen1 role key reservation busy' USING ERRCODE='40001';
END;
$hold$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Recheck only the reserved row and scope at a signed consumer clock. A
-- caller cannot supply a result for Method, Tier, Grant or effect selection.
CREATE FUNCTION kaname._authority_role_gen1_held_row_v1(p_actor jsonb,p_request jsonb,p_runtime_oid oid,p_runtime_name text,p_final timestamptz)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $read$
DECLARE v_proof jsonb; held jsonb; physical jsonb; observed jsonb; name_owner text; r jsonb:=p_request->'role';
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF kaname.authority_role_actor_pair_ready_v1(p_runtime_oid,p_runtime_name) IS DISTINCT FROM true OR NOT EXISTS(
        SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
        WHERE c.oid=to_regclass('pg_temp.kaname_role_gen1_preparation') AND c.relowner=current_user::regrole
          AND c.relpersistence='t' AND c.relkind='r' AND c.relnamespace=pg_my_temp_schema()
          AND NOT (c.relhasrules OR c.relrowsecurity OR c.relhastriggers OR c.relhassubclass)
          AND a.attname='held_row' AND NOT a.attisdropped AND a.atttypid='jsonb'::regtype
          AND NOT EXISTS(SELECT FROM aclexplode(c.relacl) x WHERE x.grantee<>c.relowner)
    ) THEN RAISE EXCEPTION 'Gen1 role reservation required' USING ERRCODE='42501'; END IF;
    v_proof:=kaname.authority_protocol_attestation();
    SELECT s.held_row,s.physical INTO held,physical
      FROM ONLY pg_temp.kaname_role_gen1_preparation s JOIN ONLY pg_temp.kaname_authority_consumer c
        ON c.singleton AND c.nonce=(v_proof->>'nonce')::uuid AND c.population=s.population
      WHERE s.singleton AND s.actor=p_actor AND s.request=p_request AND s.runtime_oid=p_runtime_oid
        AND s.runtime_name COLLATE "C"=p_runtime_name AND s.proof->>'consumer_finalized'='false'
        AND v_proof->>'consumer_finalized'='true' AND (v_proof->>'decision_at')::timestamptz=p_final
        AND isfinite(p_final) AND p_final>(s.proof->>'decision_at')::timestamptz
        AND s.proof-ARRAY['decision_at','consumer_finalized']=v_proof-ARRAY['decision_at','consumer_finalized'];
    IF held IS NULL THEN RAISE EXCEPTION 'Gen1 role clock or command differs from preparation' USING ERRCODE='42501'; END IF;
    SELECT jsonb_build_array(t.xmin::text,t.ctid::text,to_jsonb(t)) INTO observed FROM ONLY kaname.roles t WHERE t.id=r->>'id';
    IF observed IS DISTINCT FROM physical OR kaname._authority_role_gen1_scope_v1(r,false) IS DISTINCT FROM held->'scope' THEN
        RAISE EXCEPTION 'Gen1 role or scope changed after reservation' USING ERRCODE='40001';
    END IF;
    IF p_request->'create'='true' OR held#>'{new,name}' IS DISTINCT FROM held#>'{old,name}' THEN
        SELECT t.id INTO name_owner FROM ONLY kaname.roles t
          WHERE NOT t.is_system AND t.name=held#>>'{new,name}' AND t.id<>r->>'id'
            AND ((t.account_id=held#>>'{new,account_id}') OR (t.project_id=held#>>'{new,project_id}'));
        IF name_owner IS DISTINCT FROM held->>'name_owner' THEN
            RAISE EXCEPTION 'Gen1 role name reservation changed' USING ERRCODE='40001';
        END IF;
    END IF;
    RETURN held;
END;
$read$;
-- +goose StatementEnd

-- +goose StatementBegin
-- The policy epoch/root locks precede the binding root. The existing Gen1
-- participant lock compares all binding scopes and records its own new clock.
CREATE FUNCTION kaname._authority_role_gen1_hold_epochs_v1(p_actor jsonb,p_request jsonb,p_runtime_oid oid,p_runtime_name text,p_policy_at timestamptz)
RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $epochs$
DECLARE held jsonb; locked_at timestamptz;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    held:=kaname._authority_role_gen1_held_row_v1(p_actor,p_request,p_runtime_oid,p_runtime_name,p_policy_at);
    IF held ? 'binding_locked_at' THEN RAISE EXCEPTION 'Gen1 role binding population already held' USING ERRCODE='42501'; END IF;
    locked_at:=kaname.authority_binding_epoch_lock(NULL::text[],held->'binding_epochs');
    IF locked_at IS NULL OR NOT isfinite(locked_at) OR locked_at<=p_policy_at THEN
        RAISE EXCEPTION 'Gen1 role binding root clock was not refreshed' USING ERRCODE='40001';
    END IF;
    UPDATE ONLY pg_temp.kaname_role_gen1_preparation
        SET held_row=held||jsonb_build_object('binding_locked_at',locked_at) WHERE singleton AND held_row=held;
    IF NOT FOUND THEN RAISE EXCEPTION 'Gen1 role binding reservation changed' USING ERRCODE='42501'; END IF;
    RETURN locked_at;
END;
$epochs$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Only this final policy lock can mint the clock for the closed command.
-- Comparing timestamps alone would also accept a later binding-only clock.
CREATE FUNCTION kaname._authority_role_gen1_refresh_v1(p_actor jsonb,p_request jsonb,p_runtime_oid oid,p_runtime_name text,p_limit integer)
RETURNS TABLE(decision_at timestamptz,population_rows integer)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $refresh$
DECLARE held jsonb; current_at timestamptz; locked_at timestamptz; refreshed timestamptz; scanned integer;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF to_regclass('pg_temp.kaname_role_gen1_preparation') IS NULL THEN
        RAISE EXCEPTION 'Gen1 role reservation required' USING ERRCODE='42501';
    END IF;
    current_at:=(kaname.authority_protocol_attestation()->>'decision_at')::timestamptz;
    held:=kaname._authority_role_gen1_held_row_v1(p_actor,p_request,p_runtime_oid,p_runtime_name,current_at);
    locked_at:=(held->>'binding_locked_at')::timestamptz;
    IF locked_at IS NULL OR held ? 'policy_final_at' OR current_at<locked_at THEN
        RAISE EXCEPTION 'Gen1 role binding reservation missing or already finalized' USING ERRCODE='42501';
    END IF;
    SELECT e.decision_at,e.population_rows INTO STRICT refreshed,scanned
      FROM kaname.authority_policy_epoch_lock_full_v2(held->'policy_epochs',ARRAY[]::text[],held->'population',p_limit) e;
    IF refreshed IS NULL OR NOT isfinite(refreshed) OR refreshed<=current_at
        OR scanned IS DISTINCT FROM (held#>>'{population,count}')::integer THEN
        RAISE EXCEPTION 'Gen1 role policy population or final clock changed' USING ERRCODE='40001';
    END IF;
    UPDATE ONLY pg_temp.kaname_role_gen1_preparation
        SET held_row=held||jsonb_build_object('policy_final_at',refreshed) WHERE singleton AND held_row=held;
    IF NOT FOUND THEN RAISE EXCEPTION 'Gen1 role reservation changed during policy lock' USING ERRCODE='42501'; END IF;
    RETURN QUERY SELECT refreshed,scanned;
END;
$refresh$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Called after all remaining command waits and the SECOND policy check.
-- This verifies the two epoch witnesses. Semantic Method/Tier/Grant and
-- the selected effect program have their own acceptance conditions.
CREATE FUNCTION kaname._authority_role_gen1_final_row_v1(p_actor jsonb,p_request jsonb,p_runtime_oid oid,p_runtime_name text,p_final timestamptz)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $final$
DECLARE held jsonb; locked_at timestamptz;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    held:=kaname._authority_role_gen1_held_row_v1(p_actor,p_request,p_runtime_oid,p_runtime_name,p_final);
    locked_at:=(held->>'binding_locked_at')::timestamptz;
    IF locked_at IS NULL OR NOT isfinite(locked_at) OR p_final<=locked_at
      OR (held->>'policy_final_at')::timestamptz IS DISTINCT FROM p_final THEN
        RAISE EXCEPTION 'Gen1 role requires a policy refresh after the binding-root wait' USING ERRCODE='42501';
    END IF;
    IF kaname.authority_binding_epoch_read(NULL::text[]) IS DISTINCT FROM held->'binding_epochs' THEN
        RAISE EXCEPTION 'Gen1 role binding population changed after reservation' USING ERRCODE='40001';
    END IF;
    RETURN held;
END;
$final$;
-- +goose StatementEnd

-- +goose StatementBegin
-- The worker returns after CAS when no business field changed. Resubmitting
-- rules is recorded even when their JSON is unchanged.
CREATE FUNCTION kaname._authority_role_gen1_outputs_v1(p_request jsonb,p_actor jsonb,p_audit text,p_old jsonb,p_new jsonb)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $outputs$
DECLARE
    creation boolean:=(p_request->>'create')::boolean;
    fields jsonb;
    audit kaname.audit_outbox;
    reconcile kaname.resource_reconcile_outbox;
    need_reconcile boolean;
    invoker oid:=(kaname.authority_protocol_attestation()->>'invoker_oid')::oid;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_audit IS NULL OR p_audit COLLATE "C" !~ '^evt_[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{20,30}$' OR
      p_new->'id' IS DISTINCT FROM p_request#>'{role,id}' OR creation IS DISTINCT FROM (p_old IS NULL) THEN
        RAISE EXCEPTION 'invalid Gen1 role output coordinates' USING ERRCODE='22023';
    END IF;
    SELECT coalesce(jsonb_agg(k ORDER BY pos),'[]') INTO fields
      FROM unnest(ARRAY['name','description','rules','labels']) WITH ORDINALITY AS f(k,pos)
      WHERE NOT creation AND CASE WHEN k='rules' THEN (p_request->>'rules')::boolean ELSE p_old->k IS DISTINCT FROM p_new->k END;
    IF NOT creation AND fields='[]'::jsonb THEN
        RETURN jsonb_build_object('changed_fields',fields,'audit_row',NULL,'reconcile_row',NULL);
    END IF;
    need_reconcile:=creation OR fields ? 'labels';
    IF NOT coalesce(has_table_privilege(invoker,'kaname.audit_outbox','INSERT'),false)
      OR (need_reconcile AND NOT coalesce(has_table_privilege(invoker,'kaname.resource_reconcile_outbox','INSERT')
          AND has_sequence_privilege(invoker,'kaname.resource_reconcile_outbox_id_seq','USAGE,UPDATE'),false)) THEN
        RAISE EXCEPTION 'Gen1 role output privileges changed' USING ERRCODE='42501';
    END IF;
    IF EXISTS (SELECT FROM pg_catalog.pg_inherits WHERE inhparent IN ('kaname.audit_outbox'::regclass,'kaname.resource_reconcile_outbox'::regclass)
          OR inhrelid IN ('kaname.audit_outbox'::regclass,'kaname.resource_reconcile_outbox'::regclass)) THEN
        RAISE EXCEPTION 'unexpected Gen1 role output hierarchy' USING ERRCODE='42501';
    END IF;
    LOCK TABLE ONLY kaname.audit_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    IF NOT pg_try_advisory_xact_lock(1262569298,hashtext(p_audit))
      OR EXISTS(SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=p_audit) THEN
        RAISE EXCEPTION 'Gen1 role audit slot busy' USING ERRCODE='40001';
    END IF;
    audit.id:=p_audit;
    audit.event_type:=CASE WHEN creation THEN 'iam.role.created' ELSE 'iam.role.updated' END;
    audit.tenant_account_id:=p_new->>'account_id';
    audit.event_payload:=jsonb_build_object('actor',p_actor->>'id','resource_type','role','resource_id',p_new->>'id',
      'account_id',coalesce(p_new->>'account_id','')) ||
      CASE WHEN creation THEN jsonb_build_object('name',p_new->>'name') ELSE jsonb_build_object('changed_fields',fields) END;
    audit.status:='pending';
    audit.attempts:=0;
    audit.created_at:=transaction_timestamp();
    audit.next_attempt_at:=audit.created_at;
    IF need_reconcile THEN
        LOCK TABLE ONLY kaname.resource_reconcile_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
        reconcile.id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        IF reconcile.id<=0 OR NOT pg_try_advisory_xact_lock(1262569299,hashtext(reconcile.id::text))
           OR EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox r WHERE r.id=reconcile.id) THEN
            RAISE EXCEPTION 'Gen1 role reconcile slot busy' USING ERRCODE='40001';
        END IF;
        reconcile.object_type:='iam.role';
        reconcile.object_id:=p_new->>'id';
        reconcile.event_type:='mirror.upsert';
        reconcile.created_at:=transaction_timestamp();
        reconcile.attempt_count:=0;
    END IF;
    RETURN jsonb_build_object('changed_fields',fields,'audit_row',to_jsonb(audit),'reconcile_row',CASE WHEN need_reconcile THEN to_jsonb(reconcile) END);
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'Gen1 role output reservation busy' USING ERRCODE='40001';
END;
$outputs$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Snapshot all six groups replaced by Role.Rules under the same locks used
-- by their eventual DML. Metadata-only never reads these tables. Table names
-- and ordering are fixed here. The caller cannot supply any OLD rows.
CREATE FUNCTION kaname._authority_role_gen1_projection_rows_v1(p_role_id text,p_invoker oid,p_rows integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $rows$
DECLARE
    source record; batch record; snapshot jsonb:='{}'; used integer:=0; used_bytes bigint:=0;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_rows IS NULL OR p_rows NOT BETWEEN 1 AND 100000 OR p_role_id IS NULL OR p_invoker IS NULL THEN
        RAISE EXCEPTION 'invalid Gen1 projection census inputs' USING ERRCODE='54000'; END IF;
    FOR source IN SELECT * FROM (VALUES
        (1,'selectors','role_rule_selectors'),(2,'verbs','role_verb'),(3,'refs','role_rule_ref'),
        (4,'create_rules','role_create_binding_rule'),(5,'bind_rules','role_bind_role_rule'),(6,'pending','role_selector_verbs_pending')
      ) t(ord,group_name,table_name) ORDER BY t.ord LOOP
        IF NOT coalesce(has_table_privilege(p_invoker,format('kaname.%I',source.table_name),'SELECT'),false) THEN
            RAISE EXCEPTION 'Gen1 projection source read denied' USING ERRCODE='42501';
        END IF;
        EXECUTE format($sql$WITH held AS MATERIALIZED (
              SELECT r.ctid,to_jsonb(r) row_value FROM ONLY kaname.%I r WHERE r.role_id=$1 ORDER BY r.ctid LIMIT $2 FOR UPDATE OF r NOWAIT
            ), measured AS (SELECT count(*) row_count,coalesce(sum(octet_length(row_value::text)),0) byte_count FROM held)
            SELECT m.row_count,m.byte_count,CASE WHEN m.row_count<$2 AND m.byte_count<=$3 THEN
              (SELECT coalesce(jsonb_agg(h.row_value ORDER BY h.ctid),'[]') FROM held h) END row_values FROM measured m$sql$,source.table_name)
          INTO STRICT batch USING p_role_id,p_rows-used+1,8388608-used_bytes;
        IF batch.row_values IS NULL THEN RAISE EXCEPTION 'Gen1 projection OLD census overbound' USING ERRCODE='54000'; END IF;
        used:=used+batch.row_count;
        used_bytes:=used_bytes+batch.byte_count;
        snapshot:=snapshot||jsonb_build_object(source.group_name,batch.row_values);
    END LOOP;
    RETURN jsonb_build_object('old',snapshot,'work',used);
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'Gen1 role projection row busy' USING ERRCODE='40001';
END;
$rows$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Only the signed role fence supplies its receipt and physical images.
-- The two existing pure compilers derive the projection from catalog bytes
-- held until commit. A metadata-only command must preserve both rule columns.
CREATE FUNCTION kaname._authority_role_gen1_projection_v1(p_request jsonb,p_old jsonb,p_new jsonb,p_proof jsonb,p_rows integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $projection$
DECLARE
    handoff record; catalog jsonb; split jsonb; projected jsonb; authored jsonb:=p_new->'rules';
    invoker oid:=(p_proof->>'invoker_oid')::oid; stored jsonb; physical jsonb; writes jsonb;
    catalog_rows integer; used integer; auth_rules integer; future_rows integer;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_proof IS DISTINCT FROM kaname.authority_protocol_attestation() OR invoker IS NULL
        OR p_proof->>'kind' IS DISTINCT FROM 'role' OR p_proof->>'purpose' IS DISTINCT FROM 'participant'
        OR p_proof->>'writer_contract' IS DISTINCT FROM '1' OR p_proof->>'consumer_finalized' IS DISTINCT FROM 'false' THEN
        RAISE EXCEPTION 'Gen1 role projection lacks the current participant' USING ERRCODE='42501';
    END IF;
    IF p_request->'rules'='false' THEN
        IF p_old IS NULL OR p_old->'rules' IS DISTINCT FROM authored OR p_old->'permissions' IS DISTINCT FROM p_new->'permissions' THEN
            RAISE EXCEPTION 'Gen1 role metadata changed the rule image' USING ERRCODE='42501';
        END IF;
        RETURN jsonb_build_object('work',0,'projection',NULL,'physical',NULL);
    END IF;
    IF NOT coalesce(has_table_privilege(invoker,'kaname.authority_semantic_identity','SELECT'),false)
        OR NOT coalesce(has_function_privilege(invoker,'kaname.authority_protocol_read_bundle()','EXECUTE'),false) THEN
        RAISE EXCEPTION 'Gen1 role bundle read denied' USING ERRCODE='42501';
    END IF;
    SELECT b.model_source,b.catalog_json,b.model_id,b.catalog_id,b.projector_version INTO handoff
        FROM ONLY kaname.authority_bundle_handoff b WHERE b.singleton FOR SHARE OF b NOWAIT;
    IF NOT FOUND OR handoff.model_id IS DISTINCT FROM p_proof->>'model_id' OR handoff.catalog_id IS DISTINCT FROM p_proof->>'catalog_id'
        OR handoff.projector_version IS DISTINCT FROM p_proof->>'projector_version' OR octet_length(handoff.catalog_json) NOT BETWEEN 1 AND 8388608
        OR encode(sha256(handoff.catalog_json),'hex') IS DISTINCT FROM handoff.catalog_id
        OR encode(sha256(convert_to(handoff.model_source,'UTF8')),'hex') IS DISTINCT FROM handoff.model_id THEN
        RAISE EXCEPTION 'Gen1 role projection bundle changed' USING ERRCODE='40001';
    END IF;
    catalog:=convert_from(handoff.catalog_json,'UTF8')::jsonb;
    SELECT sum(jsonb_array_length(coalesce(nullif(catalog#>ARRAY[part,field],'null'),'[]'))) INTO catalog_rows
      FROM unnest(ARRAY['Live','Retired']) part CROSS JOIN unnest(ARRAY['Modules','Resources','Verbs']) field;
    auth_rules:=jsonb_array_length(authored);
    IF p_rows IS NULL OR p_rows NOT BETWEEN 1 AND 100000 OR 3*catalog_rows+auth_rules+1>p_rows THEN
        RAISE EXCEPTION 'Gen1 role catalog work budget exhausted' USING ERRCODE='54000';
    END IF;
    split:=kaname._authority_resource_withdrawal_split_v2(authored);
    IF split->'valid' IS DISTINCT FROM 'true'::jsonb THEN RAISE EXCEPTION 'Gen1 role capability split invalid' USING ERRCODE='42501'; END IF;
    projected:=kaname._authority_resource_withdrawal_role_projection_v2(p_new,authored,split->'ordinary',catalog);
    IF projected->'permissions' IS DISTINCT FROM p_new->'permissions' THEN
        RAISE EXCEPTION 'Gen1 role stored permissions differ from authored rules' USING ERRCODE='42501';
    END IF;
    used:=1+auth_rules+(projected->>'work')::integer+jsonb_array_length(split->'capabilities');
    IF used>p_rows THEN RAISE EXCEPTION 'Gen1 role projection work budget exhausted' USING ERRCODE='54000'; END IF;
    stored:=kaname._authority_role_gen1_projection_rows_v1(p_new->>'id',invoker,p_rows-used);
    used:=used+(stored->>'work')::integer;
    IF used+catalog_rows>p_rows THEN RAISE EXCEPTION 'Gen1 physical projection catalog overbound' USING ERRCODE='54000'; END IF;
    physical:=kaname._authority_resource_withdrawal_role_images_v2(p_new,authored,projected,split->'capabilities',
        stored->'old',catalog,transaction_timestamp(),(p_new->>'updated_at')::timestamptz);
    SELECT sum(jsonb_array_length(x.value)) INTO future_rows FROM jsonb_each(physical->'projections') x;
    IF octet_length((physical->'projections')::text)>8388608 THEN RAISE EXCEPTION 'Gen1 projection result overbound' USING ERRCODE='54000'; END IF;
    -- Precharge the post-write census and the two normalized comparisons.
    used:=used+(physical->>'work')::integer+3*future_rows+6;
    IF used>p_rows THEN RAISE EXCEPTION 'Gen1 physical projection work exhausted' USING ERRCODE='54000'; END IF;
    -- The shared compiler's root and capability-retention order belong to
    -- resource withdrawal. Keep only projection statements, ordered as the
    -- Role RPC issues them. Preserve repeated selector upserts and chunking.
    SELECT coalesce(jsonb_agg(t.step-ARRAY['images','operations'] ORDER BY CASE
          WHEN t.step->>'table' IN ('role_rule_selectors','role_selector_verbs_pending') THEN 1
          WHEN t.step->>'table'='role_verb' THEN 2
          WHEN t.step->>'table' IN ('role_create_binding_rule','role_bind_role_rule') THEN 3
          ELSE 4 END,t.ord),'[]') INTO writes
      FROM jsonb_array_elements(physical->'steps') WITH ORDINALITY t(step,ord)
      WHERE t.step->>'kind' IN ('withdrawal_projection_delete','withdrawal_projection_insert');
    -- The resource compiler also computes its own UPDATE of roles. Role
    -- commands have their own pinned root image and order. Only the six
    -- physical projection groups are shared between the two writers.
    RETURN jsonb_build_object('work',used,'projection',(projected-'work')||jsonb_build_object('capabilities',split->'capabilities'),
        'physical',jsonb_build_object('old',stored->'old','new',physical->'projections','steps',writes));
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'Gen1 role projection handoff is busy' USING ERRCODE='40001';
END;
$projection$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Build the two private Gen1 compilers from the installed, exact FULL
-- implementation. FULL keeps its original OID, proof predicate and callers.
-- The ordinary Gen1 program validates the RR spool even when no selector
-- moves were requested. Its frozen mode does not permit body writes.
DO $compilers$
DECLARE fn regprocedure; body text; marker text; edits jsonb; edit jsonb;
BEGIN
    IF EXISTS(SELECT FROM (VALUES
          ('kaname._authority_resource_withdrawal_role_images_v2(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,timestamptz,timestamptz)'::regprocedure,'a89f11ab8338e4937cc32bb1bc6e5e4a771aea853599004e6b10d4f24c40f568'),
          ('kaname._authority_resource_withdrawal_split_v2(jsonb)'::regprocedure,'27da9c2fbe328e2cd4013f991dc62e7ee75ee1031a5bd5e42dd86bcd1fac7282'),
          ('kaname._authority_resource_withdrawal_role_projection_v2(jsonb,jsonb,jsonb,jsonb)'::regprocedure,'642058e050b38a067db51d6bbc15717c8dbbc5ded5703b341da439d95d53e86e')
        ) src(signature,digest) JOIN pg_catalog.pg_proc p ON p.oid=src.signature
        WHERE p.proowner<>current_user::regrole OR NOT p.prosecdef OR p.provolatile<>'i'
            OR encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')<>src.digest) THEN
        RAISE EXCEPTION 'Gen1 installed role projection compiler differs' USING ERRCODE='55000';
    END IF;
    fn:='kaname._authority_role_move_stage_tuple_census_v1(boolean,integer,integer)'::regprocedure;
    SELECT p.prosrc INTO STRICT body FROM pg_catalog.pg_proc p
      WHERE p.oid=fn AND p.proowner=current_user::regrole AND NOT p.prosecdef;
    IF encode(sha256(convert_to(body,'UTF8')),'hex')<>'b14c4cae3e8cd03329139aeb83e13a0de0df6589453589f4fe56c1054197eb6a' THEN
        RAISE EXCEPTION 'unexpected signed role tuple census' USING ERRCODE='55000';
    END IF;
    marker:='proof:=kaname._authority_role_move_attestation_v1();';
    IF strpos(body,marker)=0 THEN RAISE EXCEPTION 'role tuple census source marker differs'; END IF;
    body:=replace(body,marker,$seat$proof:=kaname._authority_role_gen1_receipt_v1(p_bound_actor,p_request,p_runtime_oid,p_runtime_name)->'proof';
    IF p_retier IS DISTINCT FROM (p_request->>'retier')::boolean THEN
        RAISE EXCEPTION 'Gen1 role tuple request changed' USING ERRCODE='42501'; END IF;$seat$);
    EXECUTE format('CREATE FUNCTION kaname._authority_role_gen1_tuple_census_v1(p_retier boolean,p_rows integer,p_reads integer,
        p_bound_actor jsonb,p_request jsonb,p_runtime_oid oid,p_runtime_name text)
        RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS %L',body);

    fn:='kaname._authority_role_move_sequence_prepare_v1(jsonb,jsonb,jsonb,integer,integer)'::regprocedure;
    SELECT p.prosrc INTO STRICT body FROM pg_catalog.pg_proc p
      WHERE p.oid=fn AND p.proowner=current_user::regrole AND NOT p.prosecdef;
    IF encode(sha256(convert_to(body,'UTF8')),'hex')<>'f0973c70d07bbd6c512136f3bc6876d0bd7543a16aed3db0d46f236fa581db91' THEN
        RAISE EXCEPTION 'unexpected signed role effect compiler' USING ERRCODE='55000';
    END IF;
    -- The move payload and actor argument of the original compiler are
    -- deliberately fixed to SQL NULL. The bound issuer is a different input.
    edits:=jsonb_build_array(
      jsonb_build_array(E'
DECLARE ',E'
DECLARE p_move CONSTANT jsonb:=NULL; p_actor CONSTANT jsonb:=NULL; held_root jsonb; entry_receipt jsonb; role_outputs jsonb; role_projection jsonb;
 ledger_items jsonb[]:=ARRAY[]::jsonb[]; ledger_old jsonb; ledger_new jsonb; ledger_bytes bigint:=0; '),
      jsonb_build_array(E'
BEGIN
',E'
BEGIN
'||$enter$
 PERFORM kaname.authority_protocol_require_owner();
 entry_receipt:=kaname._authority_role_gen1_receipt_v1(p_bound_actor,p_input,p_runtime_oid,p_runtime_name);
 SELECT r.held_row INTO held_root FROM ONLY pg_temp.kaname_role_gen1_preparation r
    WHERE r.singleton AND r.proof=entry_receipt->'proof';
 IF held_root IS NULL THEN RAISE EXCEPTION 'Gen1 role effect preparation requires reserved row' USING ERRCODE='42501'; END IF;
 $enter$),
      jsonb_build_array($old$proof->>'purpose'<>'decision'$old$,$new$proof->>'purpose' IS DISTINCT FROM 'participant'$new$),
      jsonb_build_array(' IF old_role IS DISTINCT FROM new_role THEN',$images$
 IF old_role IS DISTINCT FROM nullif(held_root->'old','null'::jsonb) OR new_role IS DISTINCT FROM held_root->'new' THEN
    RAISE EXCEPTION 'Gen1 role effect compiler differs from reserved physical images' USING ERRCODE='40001'; END IF;
 IF old_role IS DISTINCT FROM new_role THEN$images$),
      jsonb_build_array(E' IF p_move IS NOT NULL THEN
  move_stage:=kaname._authority_role_move_stage_tuple_census_v1(retier,p_rows-scanned,p_reads-reads);',
        E' IF retier THEN
  move_stage:=kaname._authority_role_gen1_tuple_census_v1(retier,p_rows-scanned,p_reads-reads,p_bound_actor,p_input,p_runtime_oid,p_runtime_name);'),
      jsonb_build_array(E'    IF p_move IS NOT NULL THEN
     -- Обе стороны EXCEPT',E'    IF retier THEN
     -- Обе стороны EXCEPT'),
      jsonb_build_array('IF p_move IS NOT NULL AND move_stage_matched IS DISTINCT FROM','IF retier AND move_stage_matched IS DISTINCT FROM'),
      jsonb_build_array($check$   IF retier AND carrier->>'status'<>'REVOKED' THEN$check$,
        $require$   IF NOT retier AND carrier->>'status'<>'REVOKED' THEN
    RAISE EXCEPTION 'Gen1 role carrier requires the pinned tuple builder' USING ERRCODE='42501';
   END IF;
   IF retier AND carrier->>'status'<>'REVOKED' THEN$require$),
      jsonb_build_array($loop$    FOREACH side_name IN ARRAY ARRAY['old','new'] LOOP$loop$,$ledger$
    -- Both sides are derived by the installed role compiler and compared
    -- with the complete RR spool before reaching this point. Preserve full
    -- NEW tuples for replacement, even when only one relation changes.
    scanned:=scanned+jsonb_array_length(old_tuples)+jsonb_array_length(new_tuples);
    IF scanned>p_rows THEN RAISE EXCEPTION 'Gen1 role ledger image budget exhausted' USING ERRCODE='54000'; END IF;
    SELECT coalesce(jsonb_agg(DISTINCT v ORDER BY v),'[]') INTO ledger_old FROM jsonb_array_elements(old_tuples) v;
    SELECT coalesce(jsonb_agg(DISTINCT v ORDER BY v),'[]') INTO ledger_new FROM jsonb_array_elements(new_tuples) v;
    IF ledger_old<>ledger_new THEN
        reads:=reads+1;scanned:=scanned+jsonb_array_length(ledger_old)+1;
        IF scanned>p_rows OR reads>p_reads THEN RAISE EXCEPTION 'Gen1 role ledger reread overbound' USING ERRCODE='54000'; END IF;
        ledger_bytes:=ledger_bytes+octet_length(ledger_old::text)+octet_length(ledger_new::text)+octet_length(carrier->>'id')+64;
        IF ledger_bytes>8388608 THEN RAISE EXCEPTION 'Gen1 role ledger bytes exhausted' USING ERRCODE='54000'; END IF;
        ledger_items:=array_append(ledger_items,jsonb_build_object('binding',carrier->'id','old',ledger_old,'new',ledger_new));
    END IF;
    FOREACH side_name IN ARRAY ARRAY['old','new'] LOOP$ledger$),
      jsonb_build_array($reserve$ cost:=kaname._authority_sequence_reserve_v3('role',maximum,p_reads-reads);$reserve$,$mode$
 IF access_label_frozen ? 'mode' OR coalesce(access_label_frozen#>>'{access_label_scope_census,mode}','ordinary')<>'ordinary' THEN
   RAISE EXCEPTION 'Gen1 protected role requires its dedicated authorization and effect command' USING ERRCODE='42501'; END IF;
 scanned:=scanned+2;reads:=reads+15;
 IF p_input->'rules'='true' THEN reads:=reads+12; END IF;
 IF scanned>p_rows OR reads>=p_reads THEN RAISE EXCEPTION 'Gen1 role output budget exhausted' USING ERRCODE='54000'; END IF;
 role_projection:=kaname._authority_role_gen1_projection_v1(p_input,old_role,new_role,entry_receipt->'proof',p_rows-scanned);
 scanned:=scanned+(role_projection->>'work')::integer;
 role_outputs:=kaname._authority_role_gen1_outputs_v1(p_input,p_bound_actor,p_audit,old_role,new_role);
 cost:=kaname._authority_sequence_reserve_v3('role',maximum,p_reads-reads);$mode$),
      jsonb_build_array($kind$'kind','role.mutation','id',new_role->>'id'$kind$,
        $sealed$'kind','role.gen1.mutation','id',new_role->>'id','mode','authorize','actor',p_bound_actor,'outputs',role_outputs,'projection',role_projection->'projection','projection_rows',role_projection->'physical','ledger',to_jsonb(ledger_items)$sealed$)
    );
    FOR edit IN SELECT value FROM jsonb_array_elements(edits) LOOP
        marker:=edit->>0;
        IF (length(body)-length(replace(body,marker,'')))/length(marker)<>1 THEN
            RAISE EXCEPTION 'Gen1 role compiler source marker differs: %',left(marker,72) USING ERRCODE='55000';
        END IF;
        body:=replace(body,marker,edit->>1);
    END LOOP;
    EXECUTE format('CREATE FUNCTION kaname._authority_role_gen1_effects_v1(p_input jsonb,p_bound_actor jsonb,p_runtime_oid oid,
        p_runtime_name text,p_audit text,p_rows integer,p_reads integer) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
        SET search_path=pg_catalog,pg_temp AS %L',body);
END;
$compilers$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Used by the enclosing owner command after final Method, Tier and Grant.
-- Return the exact TTL selection and stable conflicts without publishing
-- selected slots to the generic sequence/default or role stamp functions.
CREATE FUNCTION kaname._authority_role_gen1_final_effects_v1(p_actor jsonb,p_request jsonb,p_runtime_oid oid,p_runtime_name text,p_final timestamptz)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $final_effects$
DECLARE
    held jsonb; program jsonb; frozen jsonb; ordinals jsonb; conflict_name text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    held:=kaname._authority_role_gen1_final_row_v1(p_actor,p_request,p_runtime_oid,p_runtime_name,p_final);
    program:=kaname._authority_sequence_store_v3();
    frozen:=program->'frozen';
    IF program->>'family' IS DISTINCT FROM 'role' OR frozen->>'kind' IS DISTINCT FROM 'role.gen1.mutation'
        OR frozen->>'mode' IS DISTINCT FROM 'authorize' OR frozen->'actor' IS DISTINCT FROM p_actor
        OR frozen->'request' IS DISTINCT FROM p_request OR program->'selected' IS DISTINCT FROM 'null'::jsonb
        OR NOT coalesce((frozen->'outputs') ?& ARRAY['audit_row','reconcile_row','changed_fields'],false)
        OR ((frozen#>>'{outputs,audit_row,id}') IS NOT NULL) IS DISTINCT FROM
            ((p_request->>'create')::boolean OR frozen#>'{outputs,changed_fields}'<>'[]'::jsonb)
        OR NOT coalesce(p_final>(program->>'staged_decision_at')::timestamptz,false) THEN
        RAISE EXCEPTION 'Gen1 role effects differ from final command' USING ERRCODE='42501';
    END IF;
    IF held->'version_matches' IS DISTINCT FROM 'true'::jsonb THEN
        RAISE EXCEPTION 'Role was modified concurrently, retry' USING ERRCODE='P0001',CONSTRAINT='role_gen1_stale_version';
    END IF;
    IF held->>'name_owner' IS NOT NULL THEN
        conflict_name:=CASE WHEN held#>>'{new,account_id}' IS NOT NULL THEN 'roles_acc_custom_unique' ELSE 'roles_prj_custom_unique' END;
        RAISE EXCEPTION 'Role name already exists' USING ERRCODE='23505',CONSTRAINT=conflict_name;
    END IF;
    SELECT coalesce(jsonb_agg((slot->>'ordinal')::integer ORDER BY (slot->>'ordinal')::integer),'[]'::jsonb) INTO ordinals
      FROM jsonb_array_elements(program->'maximum') x(slot)
      WHERE frozen#>>ARRAY['expiry',slot->>'ordinal'] IS NULL
        OR (frozen#>>ARRAY['expiry',slot->>'ordinal'])::timestamptz>p_final;
    RETURN jsonb_build_object('row',held,'ordinals',ordinals,'outputs',frozen->'outputs');
END;
$final_effects$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Go can finish RR and keep the same enrolled connection for these two
-- fixed owner operations. They mint read/epoch receipts only. Neither
-- publishes selected slots or accepts an authorization result from the caller.
CREATE FUNCTION kaname._authority_role_gen1_fence_v1(p_actor jsonb,p_request jsonb,p_old jsonb,p_scope jsonb,p_binding jsonb,
    p_policy jsonb,p_population jsonb,p_model text,p_catalog text,p_projector text,p_runtime oid,p_login text,
    p_audit text,p_rows integer,p_reads integer,p_expected_projection jsonb)
RETURNS TABLE(entered timestamptz,cost jsonb) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fence$
BEGIN
    entered:=kaname._authority_role_gen1_prepare_v1(p_actor,p_request,p_old,p_model,p_catalog,p_projector,p_population,p_runtime,p_login);
    PERFORM kaname._authority_role_gen1_hold_row_v1(p_actor,p_request,p_scope,p_binding,p_policy,p_runtime,p_login);
    cost:=kaname._authority_role_gen1_effects_v1(p_request,p_actor,p_runtime,p_login,p_audit,p_rows,p_reads);
    IF kaname._authority_sequence_store_v3()#>'{frozen,projection}' IS DISTINCT FROM coalesce(p_expected_projection,'null'::jsonb) THEN
        RAISE EXCEPTION 'Gen1 held role projection differs from staged compiler' USING ERRCODE='42501';
    END IF;
    RETURN NEXT;
END;
$fence$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_gen1_decision_clock_v1(p_actor jsonb,p_request jsonb,p_runtime oid,p_login text,
    p_first timestamptz,p_limit integer)
RETURNS TABLE(decision_at timestamptz,population_rows integer) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $clock$
BEGIN
    PERFORM kaname._authority_role_gen1_hold_epochs_v1(p_actor,p_request,p_runtime,p_login,p_first);
    RETURN QUERY SELECT e.decision_at,e.population_rows FROM
        kaname._authority_role_gen1_refresh_v1(p_actor,p_request,p_runtime,p_login,p_limit) e;
END;
$clock$;
-- +goose StatementEnd

-- +goose StatementBegin
-- The enrolled Go writer calls this single owner operation after its final
-- native Method, Tier, reference and Grant checks. A business phase begins
-- and ends inside the function. No individual business operation has an RPC.
CREATE FUNCTION kaname._authority_role_gen1_apply_v1(p_actor jsonb,p_request jsonb,p_runtime oid,p_login text,p_at timestamptz)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $apply$
#variable_conflict error
DECLARE
    decision jsonb; program jsonb; sealed jsonb; selected jsonb; expected jsonb; actual jsonb;
    cmd jsonb; outputs jsonb; ledger jsonb; prior jsonb; actual_projection jsonb; expected_projection jsonb;
    ordinals integer[]; row_id text; tab text; op text; item record; v_invoker oid; replacement record; page jsonb; prior_count integer;
    r kaname.roles; audit kaname.audit_outbox; reconcile kaname.resource_reconcile_outbox;
    creation boolean; rule_write boolean; projection_count integer;
BEGIN
    decision:=kaname._authority_role_gen1_final_effects_v1(p_actor,p_request,p_runtime,p_login,p_at);
    program:=kaname._authority_sequence_store_v3();
    sealed:=program->'frozen'; outputs:=decision->'outputs'; expected:=decision#>'{row,new}';
    r:=jsonb_populate_record(NULL::kaname.roles,expected); row_id:=r.id;
    creation:=(p_request->>'create')::boolean; rule_write:=(p_request->>'rules')::boolean;
    v_invoker:=(program->>'invoker_oid')::oid;
    IF v_invoker IS DISTINCT FROM session_user::regrole OR jsonb_typeof(sealed->'ledger') IS DISTINCT FROM 'array'
      OR (rule_write AND (jsonb_typeof(sealed#>'{projection_rows,steps}') IS DISTINCT FROM 'array'
          OR jsonb_typeof(sealed#>'{projection_rows,new}') IS DISTINCT FROM 'object'))
      OR NOT coalesce(has_table_privilege(v_invoker,'kaname.roles',CASE WHEN creation THEN 'INSERT' ELSE 'UPDATE' END),false)
      OR (rule_write AND NOT creation AND NOT coalesce(has_column_privilege(v_invoker,'kaname.access_bindings','grant_capability_version','UPDATE'),false))
      OR (jsonb_array_length(sealed->'ledger')>0 AND EXISTS(SELECT FROM unnest(ARRAY['INSERT','DELETE']) a(priv)
        WHERE NOT coalesce(has_table_privilege(v_invoker,'kaname.access_binding_emitted_tuples',a.priv),false))) THEN
        RAISE EXCEPTION 'Gen1 role execution contract changed' USING ERRCODE='42501';
    END IF;
    -- Validate the entire statement family, operation and original business
    -- privileges before selecting any slot. The stored statements are private.
    FOR cmd IN SELECT v FROM jsonb_array_elements(coalesce(sealed#>'{projection_rows,steps}','[]')) v LOOP
        tab:=cmd->>'table'; op:=cmd->>'kind';
        IF tab IS NULL OR tab NOT IN ('role_rule_selectors','role_selector_verbs_pending','role_verb','role_create_binding_rule','role_bind_role_rule','role_rule_ref')
          OR op IS NULL OR op NOT IN ('withdrawal_projection_insert','withdrawal_projection_delete')
          OR (op='withdrawal_projection_insert' AND (tab='role_selector_verbs_pending' OR jsonb_typeof(cmd->'rows') IS DISTINCT FROM 'array'
            OR jsonb_array_length(cmd->'rows') NOT BETWEEN 1 AND 512
            OR (tab NOT IN ('role_create_binding_rule','role_bind_role_rule') AND jsonb_array_length(cmd->'rows')<>1) OR EXISTS(SELECT FROM jsonb_array_elements(cmd->'rows') v WHERE v->>'role_id' IS DISTINCT FROM row_id)))
          OR (op='withdrawal_projection_delete' AND cmd->>'role_id' IS DISTINCT FROM row_id)
          OR NOT coalesce(has_table_privilege(v_invoker,format('kaname.%I',tab),CASE op WHEN 'withdrawal_projection_insert' THEN 'INSERT' ELSE 'DELETE' END),false)
          OR (tab='role_rule_selectors' AND op='withdrawal_projection_insert' AND NOT coalesce(has_table_privilege(v_invoker,'kaname.role_rule_selectors','UPDATE'),false)) THEN
            RAISE EXCEPTION 'Gen1 role projection statement changed' USING ERRCODE='42501'; END IF;
    END LOOP;
    SELECT coalesce(array_agg(x.v::integer ORDER BY x.n),ARRAY[]::integer[]) INTO ordinals
      FROM jsonb_array_elements_text(decision->'ordinals') WITH ORDINALITY x(v,n);
    PERFORM kaname._authority_sequence_select_v3(ordinals,p_at);
    UPDATE ONLY pg_temp.kaname_authority_sequence_program s SET frozen=s.frozen||jsonb_build_object('mode','role.gen1.executing'),
      frozen_mode='role.gen1.executing' WHERE s.singleton AND s.nonce=(program->>'nonce')::uuid AND s.frozen=sealed RETURNING s.selected INTO STRICT selected;
    IF creation THEN
        INSERT INTO kaname.roles AS t(id,account_id,project_id,name,description,permissions,rules,created_at,updated_at,labels)
          VALUES(r.id,r.account_id,r.project_id,r.name,r.description,r.permissions,r.rules,r.created_at,r.updated_at,r.labels)
          RETURNING to_jsonb(t) INTO STRICT actual;
    ELSE
        UPDATE ONLY kaname.roles t SET name=r.name,description=r.description,rules=r.rules,permissions=r.permissions,labels=r.labels,updated_at=r.updated_at
          WHERE t.id=row_id AND t.xmin::text=p_request->>'version' AND to_jsonb(t)=decision#>'{row,old}' RETURNING to_jsonb(t) INTO actual;
    END IF;
    IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Gen1 role application differs from reserved root' USING ERRCODE='40001'; END IF;
    -- Prepare all per-binding pages in one pass over the selected program.
    -- The Role worker replaces one carrier ledger and emits its FGA changes
    -- before moving to the next carrier. Ties within a page follow ordinals.
    FOR replacement IN
      WITH pages AS (
        SELECT z.entry#>>'{origin,binding}' AS binding_id,z.entry#>>'{origin,side}' AS side,(z.entry#>>'{origin,page}')::integer AS page_no,
          min(z.n) first_ordinal,jsonb_agg(z.entry->'row' ORDER BY z.n) entries
        FROM jsonb_array_elements(selected) WITH ORDINALITY z(entry,n)
        WHERE z.entry->>'table'='fga_outbox' AND z.entry#>>'{origin,family}'='role.retier' GROUP BY 1,2,3
      ), by_binding AS (
        SELECT p.binding_id,jsonb_agg(p.entries ORDER BY p.first_ordinal) AS batches FROM pages p GROUP BY p.binding_id
      ) SELECT l.val,b.batches FROM jsonb_array_elements(sealed->'ledger') WITH ORDINALITY l(val,n)
        LEFT JOIN by_binding b ON b.binding_id=l.val->>'binding' ORDER BY l.n LOOP
        ledger:=replacement.val;
        SELECT count(*),coalesce(jsonb_agg(DISTINCT x.val ORDER BY x.val),'[]') INTO prior_count,prior FROM
          (SELECT jsonb_build_object('user',e.fga_user,'relation',e.relation,'object',e.object) val
            FROM ONLY kaname.access_binding_emitted_tuples e WHERE e.binding_id=ledger->>'binding' AND e.source='binding' LIMIT jsonb_array_length(ledger->'old')+1) x;
        IF prior_count<>jsonb_array_length(ledger->'old') OR prior IS DISTINCT FROM ledger->'old' OR replacement.batches IS NULL THEN
            RAISE EXCEPTION 'Gen1 role ledger changed' USING ERRCODE='40001'; END IF;
        DELETE FROM ONLY kaname.access_binding_emitted_tuples e WHERE e.binding_id=ledger->>'binding' AND e.source='binding';
        INSERT INTO kaname.access_binding_emitted_tuples(binding_id,fga_user,relation,object,source)
          SELECT ledger->>'binding',v->>'user',v->>'relation',v->>'object','binding' FROM jsonb_array_elements(ledger->'new') v
          ORDER BY (v->>'object') COLLATE "C",(v->>'user') COLLATE "C",(v->>'relation') COLLATE "C"
          ON CONFLICT(binding_id,member_object_type,member_object_id,fga_user,relation,object) DO NOTHING;
        FOR page IN SELECT v FROM jsonb_array_elements(replacement.batches) WITH ORDINALITY q(v,n) ORDER BY q.n LOOP
            INSERT INTO kaname.fga_outbox(event_type,payload,created_at) SELECT v->>'event_type',v->'payload',(v->>'created_at')::timestamptz
              FROM jsonb_array_elements(page) WITH ORDINALITY q(v,n) ORDER BY q.n;
        END LOOP;
    END LOOP;
    FOR cmd IN SELECT v FROM jsonb_array_elements(coalesce(sealed#>'{projection_rows,steps}','[]')) v LOOP
        tab:=cmd->>'table';
        IF cmd->>'kind'='withdrawal_projection_delete' THEN
            EXECUTE format('DELETE FROM ONLY kaname.%I t WHERE t.role_id=$1',tab) USING row_id;
        ELSIF tab='role_rule_selectors' THEN
            INSERT INTO kaname.role_rule_selectors(role_id,rule_fp,arm,object_types,resource_names,match_labels,container_type,container_arm,
                container_resource_names,container_match_labels,verbs_by_type,created_by_subject,match_access_labels,container_match_access_labels,created_at,updated_at)
              SELECT n.role_id,n.rule_fp,n.arm,n.object_types,n.resource_names,n.match_labels,n.container_type,n.container_arm,n.container_resource_names,
                n.container_match_labels,n.verbs_by_type,n.created_by_subject,n.match_access_labels,n.container_match_access_labels,n.created_at,n.updated_at
              FROM jsonb_populate_record(NULL::kaname.role_rule_selectors,cmd#>'{rows,0}') n
              ON CONFLICT(role_id,rule_fp) DO UPDATE SET arm=EXCLUDED.arm,object_types=EXCLUDED.object_types,resource_names=EXCLUDED.resource_names,
                match_labels=EXCLUDED.match_labels,container_type=EXCLUDED.container_type,container_arm=EXCLUDED.container_arm,
                container_resource_names=EXCLUDED.container_resource_names,container_match_labels=EXCLUDED.container_match_labels,
                verbs_by_type=EXCLUDED.verbs_by_type,created_by_subject=EXCLUDED.created_by_subject,match_access_labels=EXCLUDED.match_access_labels,
                container_match_access_labels=EXCLUDED.container_match_access_labels,updated_at=EXCLUDED.updated_at;
        ELSIF tab='role_verb' THEN
            INSERT INTO kaname.role_verb(role_id,object_type,verb) SELECT n.role_id,n.object_type,n.verb
              FROM jsonb_populate_record(NULL::kaname.role_verb,cmd#>'{rows,0}') n ON CONFLICT(role_id,object_type,verb) DO NOTHING;
        ELSIF tab='role_rule_ref' THEN
            INSERT INTO kaname.role_rule_ref(role_id,module,resource,verb) SELECT n.role_id,n.module,n.resource,n.verb
              FROM jsonb_populate_record(NULL::kaname.role_rule_ref,cmd#>'{rows,0}') n ON CONFLICT DO NOTHING;
        ELSIF tab='role_create_binding_rule' THEN
            INSERT INTO kaname.role_create_binding_rule(role_id,rule_fp) SELECT v->>'role_id',v->>'rule_fp'
              FROM jsonb_array_elements(cmd->'rows') WITH ORDINALITY z(v,n) ORDER BY z.n ON CONFLICT DO NOTHING;
        ELSIF tab='role_bind_role_rule' THEN
            INSERT INTO kaname.role_bind_role_rule(role_id,rule_fp,bound_role_id) SELECT v->>'role_id',v->>'rule_fp',v->>'bound_role_id'
              FROM jsonb_array_elements(cmd->'rows') WITH ORDINALITY z(v,n) ORDER BY z.n ON CONFLICT DO NOTHING;
        END IF;
    END LOOP;
    IF rule_write THEN
        expected_projection:=sealed#>'{projection_rows,new}';
        SELECT greatest(1,sum(jsonb_array_length(x.value))) INTO projection_count FROM jsonb_each(expected_projection) x;
        actual_projection:=kaname._authority_role_gen1_projection_rows_v1(row_id,v_invoker,projection_count)->'old';
        FOR item IN SELECT x.key,x.value FROM jsonb_each(expected_projection) x LOOP
            SELECT coalesce(jsonb_agg(v ORDER BY v),'[]') INTO prior FROM jsonb_array_elements(item.value) v;
            IF prior IS DISTINCT FROM (SELECT coalesce(jsonb_agg(v ORDER BY v),'[]') FROM jsonb_array_elements(actual_projection->item.key) v) THEN
                RAISE EXCEPTION 'Gen1 role projection application differs' USING ERRCODE='40001'; END IF;
        END LOOP;
    END IF;
    IF outputs->'audit_row'<>'null'::jsonb THEN
        audit:=jsonb_populate_record(NULL::kaname.audit_outbox,outputs->'audit_row');
        INSERT INTO kaname.audit_outbox AS a(id,event_type,tenant_account_id,event_payload,status,attempts,created_at,next_attempt_at)
          VALUES(audit.id,audit.event_type,audit.tenant_account_id,audit.event_payload,audit.status,audit.attempts,audit.created_at,audit.next_attempt_at)
          RETURNING to_jsonb(a) INTO STRICT prior;
        IF prior IS DISTINCT FROM outputs->'audit_row' THEN RAISE EXCEPTION 'Gen1 role audit differs' USING ERRCODE='40001'; END IF;
    END IF;
    IF creation AND r.account_id IS NOT NULL THEN
        SELECT e->'row' INTO STRICT prior FROM jsonb_array_elements(selected) e
          WHERE e->>'table'='fga_outbox' AND e#>>'{origin,family}'='role.create';
        INSERT INTO kaname.fga_outbox(event_type,payload,created_at) VALUES(prior->>'event_type',prior->'payload',(prior->>'created_at')::timestamptz);
    END IF;
    IF outputs->'reconcile_row'<>'null'::jsonb THEN
        reconcile:=jsonb_populate_record(NULL::kaname.resource_reconcile_outbox,outputs->'reconcile_row');
        INSERT INTO kaname.resource_reconcile_outbox AS o(id,object_type,object_id,event_type,created_at,attempt_count)
          OVERRIDING SYSTEM VALUE VALUES(reconcile.id,reconcile.object_type,reconcile.object_id,reconcile.event_type,reconcile.created_at,reconcile.attempt_count)
          RETURNING to_jsonb(o) INTO STRICT prior;
        IF prior IS DISTINCT FROM outputs->'reconcile_row' THEN RAISE EXCEPTION 'Gen1 role reconcile differs' USING ERRCODE='40001'; END IF;
    END IF;
    IF NOT creation AND rule_write THEN
        UPDATE ONLY kaname.access_bindings b SET grant_capability_version=1 WHERE b.role_id=row_id AND b.status IN ('ACTIVE','PENDING')
          AND b.revoked_at IS NULL AND (b.expires_at IS NULL OR b.expires_at>p_at) AND (b.target->'resources' IS NULL OR b.target->'resources'='[]'::jsonb);
    END IF;
    -- Both deferred checks must complete before restoring the authorization-only fence.
    -- Reject duplicate names because SET CONSTRAINTS runs under the definer.
    IF (SELECT count(*)=2 AND count(DISTINCT c.conname)=2 AND bool_and(
        c.contype='t' AND c.condeferrable AND c.condeferred AND EXISTS(
          SELECT FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class k ON k.oid=t.tgrelid
          WHERE t.tgconstraint=c.oid AND t.tgrelid=c.conrelid AND t.tgenabled='O' AND t.tgtype=5
            AND t.tgdeferrable AND t.tginitdeferred AND t.tgnargs=0 AND t.tgqual IS NULL
            AND k.relowner=current_user::regrole AND k.relpersistence='t' AND k.relnamespace=c.connamespace
            AND (c.conname,k.oid,t.tgfoid) IN (
              ('authority_sequence_expectation_complete_v3',to_regclass('pg_temp.kaname_sequence_expectation'),
               'kaname.authority_sequence_expectation_complete_v3()'::regprocedure),
              ('authority_sequence_program_completion_v3',to_regclass('pg_temp.kaname_authority_sequence_program'),
               'kaname.authority_sequence_program_completion_v3()'::regprocedure))))
        FROM pg_catalog.pg_constraint c WHERE c.connamespace=pg_my_temp_schema()
          AND c.conname IN ('authority_sequence_expectation_complete_v3','authority_sequence_program_completion_v3'))
        IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Gen1 role completion constraints changed' USING ERRCODE='42501';
    END IF;
    SET CONSTRAINTS pg_temp.authority_sequence_expectation_complete_v3,
        pg_temp.authority_sequence_program_completion_v3 IMMEDIATE;
    UPDATE ONLY pg_temp.kaname_authority_sequence_program s SET frozen=s.frozen||jsonb_build_object('mode','authorize'),frozen_mode='authorize'
      WHERE s.singleton AND s.nonce=(program->>'nonce')::uuid AND s.frozen_mode='role.gen1.executing';
    IF NOT FOUND THEN RAISE EXCEPTION 'Gen1 role completion changed' USING ERRCODE='42501'; END IF;
    RETURN actual;
END;
$apply$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure; grantee record;
    facades regprocedure[]:=ARRAY[
        'kaname._authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)'::regprocedure,
        'kaname._authority_role_gen1_fence_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,text,text,text,oid,text,text,integer,integer,jsonb)'::regprocedure,
        'kaname._authority_role_gen1_decision_clock_v1(jsonb,jsonb,oid,text,timestamptz,integer)'::regprocedure];
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_role_gen1_projection_rows_v1(text,oid,integer)'::regprocedure,
        'kaname._authority_role_gen1_projection_v1(jsonb,jsonb,jsonb,jsonb,integer)'::regprocedure,
        'kaname._authority_role_gen1_scope_v1(jsonb,boolean)'::regprocedure,
        'kaname._authority_role_gen1_row_image_v1(jsonb,jsonb,timestamptz)'::regprocedure,
        'kaname._authority_role_gen1_hold_row_v1(jsonb,jsonb,jsonb,jsonb,jsonb,oid,text)'::regprocedure,
        'kaname._authority_role_gen1_held_row_v1(jsonb,jsonb,oid,text,timestamptz)'::regprocedure,
        'kaname._authority_role_gen1_hold_epochs_v1(jsonb,jsonb,oid,text,timestamptz)'::regprocedure,
        'kaname._authority_role_gen1_refresh_v1(jsonb,jsonb,oid,text,integer)'::regprocedure,
        'kaname._authority_role_gen1_final_row_v1(jsonb,jsonb,oid,text,timestamptz)'::regprocedure,
        'kaname._authority_role_gen1_tuple_census_v1(boolean,integer,integer,jsonb,jsonb,oid,text)'::regprocedure,
        'kaname._authority_role_gen1_table_prewait_v1()'::regprocedure,
        'kaname._authority_role_gen1_final_effects_v1(jsonb,jsonb,oid,text,timestamptz)'::regprocedure,
        'kaname._authority_role_gen1_outputs_v1(jsonb,jsonb,text,jsonb,jsonb)'::regprocedure,
        'kaname._authority_role_gen1_effects_v1(jsonb,jsonb,oid,text,text,integer,integer)'::regprocedure]||facades LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
          CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
          LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
        END LOOP;
        IF NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole
            AND p.prosecdef=(fn=ANY(facades)) AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                WHERE a.grantee<>p.proowner)) THEN RAISE EXCEPTION 'Gen1 role reservation must remain private'; END IF;
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $images$
DECLARE
    stamp timestamptz:='2020-12-01 00:00:00+00';
    r jsonb:='{"id":"rol_sample","account_id":"acc_sample","project_id":"","name":"viewer","description":"test",
        "rules":[],"permissions":[],"labels":{"team":"one"}}';
    req jsonb; prior jsonb; result jsonb;
BEGIN
    req:=jsonb_build_object('create',true,'role',r,'mask','[]'::jsonb);
    prior:=kaname._authority_role_gen1_row_image_v1(req,NULL,stamp);
    IF prior->>'project_id' IS NOT NULL OR prior->>'account_id' IS DISTINCT FROM 'acc_sample'
      OR prior->'access_labels' IS DISTINCT FROM '{}'::jsonb OR prior->'is_system' IS DISTINCT FROM 'false'::jsonb
      OR prior->'created_at' IS DISTINCT FROM prior->'updated_at' THEN
        RAISE EXCEPTION 'Gen1 role creation image differs';
    END IF;
    prior:=prior||'{"access_labels":{"security":"reviewed"}}'::jsonb;
    r:=r||'{"name":"ignored","labels":{"team":"two"},"rules":[{"module":"iam","resources":["role"],"verbs":["get"]}],
        "permissions":["iam.role.get"]}'::jsonb;
    req:=jsonb_build_object('create',false,'role',r,'mask','["rules","labels"]'::jsonb);
    result:=kaname._authority_role_gen1_row_image_v1(req,prior,stamp-interval '1 day');
    IF result IS DISTINCT FROM prior||jsonb_build_object('labels',r->'labels','rules',r->'rules','permissions',r->'permissions') THEN
        RAISE EXCEPTION 'Gen1 mixed update changed an untouched field or omitted its projection';
    END IF;
    req:=jsonb_set(req,'{mask}','[]');
    result:=kaname._authority_role_gen1_row_image_v1(req,prior,stamp+interval '1 day');
    IF result->>'name' IS DISTINCT FROM 'ignored' OR result->'access_labels' IS DISTINCT FROM prior->'access_labels'
        OR (result->>'updated_at')::timestamptz IS DISTINCT FROM stamp+interval '1 day' THEN
        RAISE EXCEPTION 'Gen1 full-mask role update image differs';
    END IF;
END;
$images$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
DROP FUNCTION kaname._authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz);
DROP FUNCTION kaname._authority_role_gen1_fence_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,text,text,text,oid,text,text,integer,integer,jsonb);
DROP FUNCTION kaname._authority_role_gen1_decision_clock_v1(jsonb,jsonb,oid,text,timestamptz,integer);
DROP FUNCTION kaname._authority_role_gen1_final_effects_v1(jsonb,jsonb,oid,text,timestamptz);
DROP FUNCTION kaname._authority_role_gen1_effects_v1(jsonb,jsonb,oid,text,text,integer,integer);
DROP FUNCTION kaname._authority_role_gen1_projection_v1(jsonb,jsonb,jsonb,jsonb,integer);
DROP FUNCTION kaname._authority_role_gen1_projection_rows_v1(text,oid,integer);
DROP FUNCTION kaname._authority_role_gen1_outputs_v1(jsonb,jsonb,text,jsonb,jsonb);
DROP FUNCTION kaname._authority_role_gen1_tuple_census_v1(boolean,integer,integer,jsonb,jsonb,oid,text);
DROP FUNCTION kaname._authority_role_gen1_final_row_v1(jsonb,jsonb,oid,text,timestamptz);
DROP FUNCTION kaname._authority_role_gen1_refresh_v1(jsonb,jsonb,oid,text,integer);
DROP FUNCTION kaname._authority_role_gen1_hold_epochs_v1(jsonb,jsonb,oid,text,timestamptz);
DROP FUNCTION kaname._authority_role_gen1_held_row_v1(jsonb,jsonb,oid,text,timestamptz);
DROP FUNCTION kaname._authority_role_gen1_hold_row_v1(jsonb,jsonb,jsonb,jsonb,jsonb,oid,text);
DROP FUNCTION kaname._authority_role_gen1_table_prewait_v1();
DROP FUNCTION kaname._authority_role_gen1_row_image_v1(jsonb,jsonb,timestamptz);
DROP FUNCTION kaname._authority_role_gen1_scope_v1(jsonb,boolean);
