-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- Enrolled processes enter the global binding participant with a closed,
-- authorization-only program. Callers cannot select a kind, a purpose, a
-- table, or a set of effects. Existing generic binding finalizers require
-- their own frozen kind and cannot release this program.
CREATE FUNCTION kaname.authority_binding_gen1_metadata_prepare_v1(
    p_actor jsonb,p_id text,p_expected jsonb,p_patch jsonb,p_model text,p_catalog text,p_projector text,p_population jsonb,
    p_runtime_oid oid,p_runtime_name text
) RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE
    seat jsonb; proof jsonb; entry_time timestamptz; physical jsonb; parent jsonb; next_parent jsonb;
    journal jsonb:='[]'::jsonb; reconcile_id bigint; col text; guard_key text; epoch_scope text;
BEGIN
    seat:=kaname._authority_role_actor_login_current_v1();
    IF seat IS NULL OR current_setting('transaction_isolation')<>'read committed'
      OR has_column_privilege((seat->>'invoker_oid')::oid,'kaname.access_bindings','labels','UPDATE')
      OR has_column_privilege((seat->>'invoker_oid')::oid,'kaname.access_bindings','deletion_protection','UPDATE') THEN
        RAISE EXCEPTION 'binding metadata requires the separate enrolled LOGIN' USING ERRCODE='42501';
    END IF;
    IF p_id IS NULL OR p_id COLLATE "C" !~ '^acb[a-zA-Z0-9_-]{1,61}$'
      OR jsonb_typeof(p_actor) IS DISTINCT FROM 'object' OR NOT p_actor ?& ARRAY['type','id']
      OR p_actor-ARRAY['type','id']<>'{}' OR p_actor->>'type' NOT IN ('user','service_account')
      OR jsonb_typeof(p_actor->'type') IS DISTINCT FROM 'string' OR jsonb_typeof(p_actor->'id') IS DISTINCT FROM 'string'
      OR (p_actor->>'id') COLLATE "C" !~ '^[a-zA-Z0-9_-]{1,64}$'
      OR jsonb_typeof(p_expected) IS DISTINCT FROM 'array' OR octet_length(p_expected::text)>1048576
      OR jsonb_typeof(p_patch) IS DISTINCT FROM 'object'
      OR p_patch-ARRAY['labels','deletion_protection']<>'{}' OR octet_length(p_patch::text)>1048576
      OR (p_patch ? 'labels' AND (jsonb_typeof(p_patch->'labels') IS DISTINCT FROM 'object'
          OR kaname.labels_valid(p_patch->'labels') IS DISTINCT FROM true))
      OR (p_patch ? 'deletion_protection' AND jsonb_typeof(p_patch->'deletion_protection') IS DISTINCT FROM 'boolean') THEN
        RAISE EXCEPTION 'invalid binding metadata request' USING ERRCODE='22023';
    END IF;
    entry_time:=kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],
        jsonb_build_array(jsonb_build_object('kind','binding','id',p_id)),
        'binding',p_model,p_catalog,p_projector,'participant',p_population);
    proof:=kaname.authority_protocol_attestation();
    IF kaname.authority_role_actor_pair_ready_v1(p_runtime_oid,p_runtime_name) IS DISTINCT FROM true
      OR proof->>'invoker_oid' IS DISTINCT FROM seat->>'invoker_oid'
      OR proof->>'writer_contract' IS DISTINCT FROM '1' OR proof->>'mode' IS DISTINCT FROM 'global'
      OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'participant'
      OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
      OR proof->>'consumer_finalized' IS DISTINCT FROM 'false' THEN
        RAISE EXCEPTION 'unexpected enrolled binding participant' USING ERRCODE='42501';
    END IF;

    PERFORM kaname.authority_grant_mutation_preflight('binding');
    PERFORM pg_advisory_xact_lock(hashtext(p_id));
    SELECT jsonb_build_array(b.xmin::text,b.ctid::text,to_jsonb(b)),to_jsonb(b) INTO physical,parent
        FROM ONLY kaname.access_bindings b WHERE b.id=p_id FOR UPDATE OF b;
    IF physical IS NULL OR physical IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'binding metadata OLD moved' USING ERRCODE='40001';
    END IF;

    -- Reserve the actual statement-trigger epoch rows and both update journal
    -- origins before the consumer obtains its final policy clock.
    PERFORM e.key FROM ONLY kaname.authority_policy_epoch e WHERE e.key='*' FOR UPDATE OF e;
    IF NOT FOUND THEN RAISE EXCEPTION 'binding metadata policy root is missing' USING ERRCODE='40001'; END IF;
    FOR guard_key IN SELECT DISTINCT k COLLATE "C" FROM unnest(kaname.authority_policy_keys('access_bindings',parent)) k
        WHERE k IS NOT NULL AND k<>'*' ORDER BY k COLLATE "C" LOOP
        IF guard_key LIKE 'carrier_latch:role:%' THEN
            PERFORM e.key FROM ONLY kaname.authority_policy_epoch e WHERE e.key=guard_key FOR SHARE OF e;
            IF NOT FOUND THEN RAISE EXCEPTION 'binding metadata carrier latch is missing' USING ERRCODE='40001'; END IF;
        ELSE
            PERFORM e.key FROM ONLY kaname.authority_policy_epoch e WHERE e.key=guard_key FOR UPDATE OF e;
        END IF;
    END LOOP;
    PERFORM e.scope FROM ONLY kaname.authority_binding_epoch e WHERE e.scope='' FOR UPDATE OF e;
    IF NOT FOUND THEN RAISE EXCEPTION 'binding metadata root is missing' USING ERRCODE='40001'; END IF;
    epoch_scope:=kaname.authority_binding_epoch_scope('access_bindings',parent);
    IF epoch_scope IS NULL THEN RAISE EXCEPTION 'binding metadata scope is unknown' USING ERRCODE='40001'; END IF;
    IF epoch_scope<>'' THEN
        PERFORM e.scope FROM ONLY kaname.authority_binding_epoch e WHERE e.scope=epoch_scope FOR UPDATE OF e;
        IF NOT FOUND THEN RAISE EXCEPTION 'binding metadata account epoch is missing' USING ERRCODE='40001'; END IF;
    END IF;
    IF p_patch ? 'labels' AND p_patch->'labels' IS DISTINCT FROM parent->'labels' THEN
        -- The outbox accepts explicit IDs. A real table lock protects the
        -- selected gap from every legacy writer until this transaction ends.
        BEGIN
            LOCK TABLE ONLY kaname.resource_reconcile_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
        EXCEPTION WHEN lock_not_available THEN
            RAISE EXCEPTION 'binding metadata outbox is busy' USING ERRCODE='40001';
        END;
        reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        IF EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox o WHERE o.id=reconcile_id) THEN
            RAISE EXCEPTION 'binding metadata outbox slot is occupied' USING ERRCODE='40001';
        END IF;
    END IF;
    FOREACH col IN ARRAY ARRAY['deletion_protection','labels'] LOOP
        IF p_patch ? col AND p_patch->col IS DISTINCT FROM parent->col THEN
            next_parent:=parent||jsonb_build_object(col,p_patch->col);
            journal:=journal||jsonb_build_array(kaname._authority_binding_journal_v3('access_bindings','UPDATE',
                parent,next_parent,next_parent,jsonb_array_length(journal)+1));
            parent:=next_parent;
        END IF;
    END LOOP;
    PERFORM kaname._authority_sequence_reserve_v3('binding',journal,256);
    PERFORM kaname._authority_sequence_freeze_v3(jsonb_build_object('kind','binding.metadata.gen1','mode','authorize',
        'actor',p_actor,'binding',p_id,'physical',physical,'patch',p_patch,'result',parent,'seat',seat,'runtime_oid',p_runtime_oid,'runtime_name',p_runtime_name,'reconcile_id',reconcile_id));
    RETURN entry_time;
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
-- The enrolled Go writer calls this on the same leased transaction only after
-- RequireScopeAdministration and RequireMetadataGrant have accepted at p_at.
-- Physical images, recipients' sources and the clock remain under the global
-- locks taken by preparation and the completed policy-plan verification.
CREATE FUNCTION kaname.authority_binding_gen1_metadata_execute_v1(p_actor jsonb,p_at timestamptz)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $execute_body$
DECLARE
    proof jsonb; seat jsonb; program jsonb; expected jsonb; physical jsonb; actual jsonb; wanted jsonb;
    id_key text; labels_changed boolean; ordinals integer[]; affected integer;
BEGIN
    seat:=kaname._authority_role_actor_login_current_v1();
    IF seat IS NULL THEN RAISE EXCEPTION 'enrolled binding metadata approval required' USING ERRCODE='42501'; END IF;
    proof:=kaname.authority_protocol_attestation();
    program:=kaname._authority_sequence_store_v3();
    expected:=program->'frozen';
    IF proof->>'writer_contract' IS DISTINCT FROM '1' OR proof->>'kind' IS DISTINCT FROM 'binding'
      OR proof->>'purpose' IS DISTINCT FROM 'participant' OR proof->>'mode' IS DISTINCT FROM 'global'
      OR proof->>'consumer_profile' IS DISTINCT FROM 'full' OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
      OR proof->>'invoker_oid' IS DISTINCT FROM seat->>'invoker_oid'
      OR program->>'family' IS DISTINCT FROM 'binding' OR expected->>'kind' IS DISTINCT FROM 'binding.metadata.gen1'
      OR expected->>'mode' IS DISTINCT FROM 'authorize' OR expected->'actor' IS DISTINCT FROM p_actor
      OR expected->'patch'='{}'::jsonb OR expected->'seat' IS DISTINCT FROM seat
      OR kaname.authority_role_actor_pair_ready_v1((expected->>'runtime_oid')::oid,expected->>'runtime_name') IS DISTINCT FROM true
      OR program->'selected' IS DISTINCT FROM 'null'::jsonb
      OR p_at IS NULL OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM p_at
      OR NOT coalesce(p_at>(program->>'staged_decision_at')::timestamptz,false) THEN
        RAISE EXCEPTION 'binding metadata approval differs from prepared decision' USING ERRCODE='42501';
    END IF;
    id_key:=expected->>'binding';
    wanted:=expected->'result';
    SELECT jsonb_build_array(b.xmin::text,b.ctid::text,to_jsonb(b)),to_jsonb(b) INTO physical,actual
        FROM ONLY kaname.access_bindings b WHERE b.id=id_key;
    IF physical IS DISTINCT FROM expected->'physical' OR actual IS NULL
      OR wanted IS DISTINCT FROM (actual||(expected->'patch')) THEN
        RAISE EXCEPTION 'binding metadata physical image changed' USING ERRCODE='40001';
    END IF;
    labels_changed:=actual->'labels' IS DISTINCT FROM wanted->'labels';
    SELECT coalesce(array_agg((slot->>'ordinal')::integer ORDER BY (slot->>'ordinal')::integer),ARRAY[]::integer[])
        INTO ordinals FROM jsonb_array_elements(program->'maximum') slot;
    PERFORM kaname._authority_sequence_select_v3(ordinals,p_at);
    UPDATE pg_temp.kaname_authority_sequence_program s SET
        frozen=s.frozen||jsonb_build_object('mode','binding.gen1.executing','approved_at',p_at),
        frozen_mode='binding.gen1.executing'
        WHERE s.singleton AND s.nonce=(proof->>'nonce')::uuid AND s.frozen=expected;
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN RAISE EXCEPTION 'binding metadata approval is stale' USING ERRCODE='42501'; END IF;
    IF actual->'deletion_protection' IS DISTINCT FROM wanted->'deletion_protection' THEN
        UPDATE ONLY kaname.access_bindings AS b SET deletion_protection=(wanted->>'deletion_protection')::boolean
            WHERE b.id=id_key RETURNING to_jsonb(b) INTO STRICT actual;
    END IF;
    IF labels_changed THEN
        UPDATE ONLY kaname.access_bindings AS b SET labels=wanted->'labels'
            WHERE b.id=id_key RETURNING to_jsonb(b) INTO STRICT actual;
        INSERT INTO kaname.resource_reconcile_outbox(id,object_type,object_id,event_type)
        OVERRIDING SYSTEM VALUE VALUES((expected->>'reconcile_id')::bigint,'iam.accessBinding',id_key,'mirror.upsert');
    END IF;
    IF actual IS DISTINCT FROM wanted THEN RAISE EXCEPTION 'binding metadata result changed' USING ERRCODE='40001'; END IF;
    -- Completion checks reject authorization-only transactions. Flush precisely
    -- the two private constraint triggers while this closed write is complete.
    -- PostgreSQL constraint names are not unique per schema; a second match
    -- must never make a caller-owned deferred trigger run inside this definer.
    IF (SELECT count(*)=2 AND bool_and(c.contype='t' AND c.condeferrable AND c.condeferred AND
        EXISTS(SELECT FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class r ON r.oid=t.tgrelid
          WHERE t.tgconstraint=c.oid AND t.tgrelid=c.conrelid AND t.tgenabled='O'
            AND r.relowner=current_user::regrole AND r.relpersistence='t'
            AND (c.conname,r.relname,t.tgfoid) IN (
                ('authority_sequence_expectation_complete_v3','kaname_sequence_expectation',
                 'kaname.authority_sequence_expectation_complete_v3()'::regprocedure),
                ('authority_sequence_program_completion_v3','kaname_authority_sequence_program',
                 'kaname.authority_sequence_program_completion_v3()'::regprocedure))))
        FROM pg_catalog.pg_constraint c WHERE c.connamespace=pg_my_temp_schema()
          AND c.conname IN ('authority_sequence_expectation_complete_v3','authority_sequence_program_completion_v3'))
        IS DISTINCT FROM true THEN RAISE EXCEPTION 'binding metadata completion constraints changed' USING ERRCODE='42501'; END IF;
    SET CONSTRAINTS pg_temp.authority_sequence_expectation_complete_v3, pg_temp.authority_sequence_program_completion_v3 IMMEDIATE;
    UPDATE pg_temp.kaname_authority_sequence_program s SET
        frozen=s.frozen||jsonb_build_object('mode','authorize'),frozen_mode='authorize'
        WHERE s.singleton AND s.nonce=(proof->>'nonce')::uuid AND s.frozen_mode='binding.gen1.executing';
    GET DIAGNOSTICS affected=ROW_COUNT;
    IF affected<>1 THEN RAISE EXCEPTION 'binding metadata completion is stale' USING ERRCODE='42501'; END IF;
    RETURN labels_changed;
END;
$execute_body$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_binding_gen1_selected_v1(p_old jsonb,p_new jsonb)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $selected$
DECLARE seat jsonb; proof jsonb; program jsonb; frozen jsonb;
BEGIN
    seat:=kaname._authority_role_actor_login_current_v1();
    IF seat IS NULL THEN RETURN false; END IF;
    proof:=kaname.authority_protocol_attestation();
    program:=kaname._authority_sequence_store_v3();
    frozen:=program->'frozen';
    RETURN coalesce(program->>'family'='binding' AND frozen->>'kind'='binding.metadata.gen1'
        AND frozen->>'mode'='binding.gen1.executing' AND frozen->'seat'=seat
        AND (frozen->>'approved_at')::timestamptz=(proof->>'decision_at')::timestamptz
        AND frozen->>'binding'=p_old->>'id' AND p_new=frozen->'result'
        AND proof->>'invoker_oid'=seat->>'invoker_oid'
        AND EXISTS(SELECT FROM jsonb_array_elements(program->'selected') s
          WHERE s->>'table'='resource_journal' AND s->'origin'=jsonb_build_object(
            'table','access_bindings','operation','UPDATE','when','AFTER','old',p_old,'new',p_new)),false);
END;
$selected$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $patch$
DECLARE fn regprocedure:='kaname._authority_binding_gen1_label_guard_v1()'::regprocedure;
    original text; ddl text;
BEGIN
    SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,ddl FROM pg_catalog.pg_proc p
    WHERE p.oid=fn AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM 'c07dfa546692ad38a69a959e93f67cdadc0220858ea0fbcf3be3af093fca1b87' THEN
        RAISE EXCEPTION 'unexpected enrolled metadata guard source' USING ERRCODE='55000';
    END IF;
    EXECUTE replace(ddl,original,replace(original,$old$    IF contract=2 THEN RETURN NULL; END IF;$old$,$new$    IF contract=2 THEN RETURN NULL; END IF;
    IF kaname._authority_binding_gen1_selected_v1(to_jsonb(OLD),to_jsonb(NEW)) THEN RETURN NULL; END IF;$new$));
    IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
      IS DISTINCT FROM '0b04fe1a658e0db4befd8e2df0d68f2983ae93e2ac1d1b6e16a67aaa73aca2ff' THEN RAISE EXCEPTION 'enrolled metadata guard hash mismatch' USING ERRCODE='55000'; END IF;
END;
$patch$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Owner installation binds this single entry to the independently enrolled
-- LOGIN. Re-enrollment revokes direct privileges on the old seat through
-- the existing role actor lifecycle; the function also checks at every call.
CREATE FUNCTION kaname.authority_binding_gen1_metadata_install_v1() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE seat name; fn regprocedure;
    grantee record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_require_drain();
    SELECT s.role_name INTO seat FROM ONLY kaname.authority_role_actor_login s
        JOIN pg_catalog.pg_roles r ON (r.oid,r.rolname)=(s.role_oid,s.role_name)
        JOIN pg_catalog.pg_roles u ON (u.oid,u.rolname)=(s.runtime_oid,s.runtime_name)
        WHERE s.singleton AND s.role_oid<>s.runtime_oid AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
          AND kaname._authority_role_actor_ordinary_login_v1(u.oid)
          AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=r.oid)
          AND NOT has_column_privilege(r.oid,'kaname.access_bindings','labels','UPDATE')
          AND NOT has_column_privilege(r.oid,'kaname.access_bindings','deletion_protection','UPDATE');
    FOREACH fn IN ARRAY ARRAY[
        'kaname.authority_binding_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,oid,text)'::regprocedure,
        'kaname.authority_binding_gen1_metadata_execute_v1(jsonb,timestamptz)'::regprocedure,
        'kaname._authority_binding_gen1_selected_v1(jsonb,jsonb)'::regprocedure] LOOP
        FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
        IF seat IS NOT NULL AND fn<>'kaname._authority_binding_gen1_selected_v1(jsonb,jsonb)'::regprocedure THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,seat);
        END IF;
    END LOOP;
END;
$install$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure:='kaname.authority_binding_gen1_metadata_install_v1()'::regprocedure; grantee record;
BEGIN
    FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
            CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
    END LOOP;
    PERFORM kaname.authority_binding_gen1_metadata_install_v1();
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
-- +goose StatementBegin
DO $patch$
DECLARE fn regprocedure:='kaname._authority_binding_gen1_label_guard_v1()'::regprocedure;
    original text; ddl text;
BEGIN
    SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,ddl FROM pg_catalog.pg_proc p
    WHERE p.oid=fn AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM '0b04fe1a658e0db4befd8e2df0d68f2983ae93e2ac1d1b6e16a67aaa73aca2ff' THEN
        RAISE EXCEPTION 'unexpected enrolled metadata guard source' USING ERRCODE='55000';
    END IF;
    EXECUTE replace(ddl,original,replace(original,$old$    IF contract=2 THEN RETURN NULL; END IF;
    IF kaname._authority_binding_gen1_selected_v1(to_jsonb(OLD),to_jsonb(NEW)) THEN RETURN NULL; END IF;$old$,$new$    IF contract=2 THEN RETURN NULL; END IF;$new$));
    IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
      IS DISTINCT FROM 'c07dfa546692ad38a69a959e93f67cdadc0220858ea0fbcf3be3af093fca1b87' THEN RAISE EXCEPTION 'enrolled metadata guard hash mismatch' USING ERRCODE='55000'; END IF;
END;
$patch$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_binding_gen1_metadata_install_v1();
DROP FUNCTION kaname.authority_binding_gen1_metadata_prepare_v1(jsonb,text,jsonb,jsonb,text,text,text,jsonb,oid,text);
DROP FUNCTION kaname.authority_binding_gen1_metadata_execute_v1(jsonb,timestamptz);
DROP FUNCTION kaname._authority_binding_gen1_selected_v1(jsonb,jsonb);
