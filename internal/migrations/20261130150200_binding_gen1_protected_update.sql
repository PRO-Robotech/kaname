-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Admit compound Binding.Update only through the installed Gen1 metadata LOGIN.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_binding_protected_update_admitted_v1(p_proof jsonb)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $admitted$
DECLARE seat jsonb; invoker oid;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_proof->>'kind' IS DISTINCT FROM 'binding' OR p_proof->>'mode' IS DISTINCT FROM 'global'
     OR p_proof->>'consumer_abi' IS DISTINCT FROM '2' OR p_proof->>'consumer_profile' IS DISTINCT FROM 'full'
     OR current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' THEN
        RETURN false;
    END IF;
    IF p_proof->>'writer_contract'='2' AND p_proof->>'purpose'='decision' THEN RETURN true; END IF;
    IF p_proof->>'writer_contract' IS DISTINCT FROM '1' OR p_proof->>'purpose' IS DISTINCT FROM 'participant' THEN
        RETURN false;
    END IF;
    seat:=kaname._authority_role_actor_login_current_v1();
    invoker:=(seat->>'invoker_oid')::oid;
    RETURN coalesce(invoker::text=p_proof->>'invoker_oid'
        AND NOT has_column_privilege(invoker,'kaname.access_bindings','deletion_protection','UPDATE')
        AND NOT has_column_privilege(invoker,'kaname.access_bindings','labels','UPDATE')
        AND NOT has_column_privilege(invoker,'kaname.access_bindings','access_labels','UPDATE'),false);
END;
$admitted$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_gen1_protected_prepare_v1(
    p_id text,p_xmin text,p_ctid text,p_old jsonb,p_patch jsonb,p_actor_type text,p_actor_id text,
    p_model text,p_catalog text,p_projector text,p_population jsonb,p_epochs jsonb,p_runtime_oid oid,p_runtime_name text,
    p_rows integer,p_reads integer,p_work integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE entered timestamptz; proof jsonb; cost record;
BEGIN
    IF kaname._authority_role_actor_login_current_v1() IS NULL
     OR kaname.authority_role_actor_pair_ready_v1(p_runtime_oid,p_runtime_name) IS DISTINCT FROM true
     OR coalesce(p_id,'') COLLATE "C" !~ '^acb[a-zA-Z0-9_-]{1,61}$'
     OR octet_length(p_old::text)>1048576 OR octet_length(p_patch::text)>1048576 THEN
        RAISE EXCEPTION 'protected binding metadata requires the enrolled LOGIN' USING ERRCODE='42501';
    END IF;
    entered:=kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],
        jsonb_build_array(jsonb_build_object('kind','binding','id',p_id)),
        'binding',p_model,p_catalog,p_projector,'participant',p_population);
    proof:=kaname.authority_protocol_attestation();
    IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true
     OR proof->>'writer_contract' IS DISTINCT FROM '1' OR proof->>'consumer_finalized' IS DISTINCT FROM 'false' THEN
        RAISE EXCEPTION 'protected binding metadata admission differs' USING ERRCODE='42501';
    END IF;
    SELECT * INTO STRICT cost FROM kaname._authority_metadata_binding_prepare_v1(
        p_id,p_xmin,p_ctid,p_old,p_patch,p_actor_type,p_actor_id,p_epochs,ARRAY[]::text[],p_rows,p_reads,p_work);
    RETURN jsonb_build_object('entered',entered,'rows',cost.used_rows,'reads',cost.used_reads,'work',cost.used_work);
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_gen1_protected_phase_v1(
    p_phase text,p_payload jsonb,p_actor_type text,p_actor_id text,p_rows integer,p_reads integer,p_work integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $phase$
DECLARE proof jsonb; prepared jsonb; binding_id text; program jsonb; held jsonb; reconcile_id bigint; result jsonb;
BEGIN
    proof:=kaname.authority_protocol_attestation();
    IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true
     OR proof->>'writer_contract' IS DISTINCT FROM '1' OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' THEN
        RAISE EXCEPTION 'protected binding metadata phase requires the enrolled LOGIN' USING ERRCODE='42501';
    END IF;
    prepared:=kaname._authority_metadata_binding_stashed_v1();
    binding_id:=prepared#>>'{root,root_coordinate,1}';
    IF coalesce(binding_id,'')='' OR prepared#>'{root,update_question}' IS DISTINCT FROM jsonb_build_object(
        'subject',p_actor_type||':'||p_actor_id,'relation','v_update','object_type','iam_access_binding','object_id',binding_id) THEN
        RAISE EXCEPTION 'protected binding metadata actor or root differs' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN 5 AND 100000
     OR p_reads IS NULL OR p_reads NOT BETWEEN 7 AND 4096
     OR p_work IS NULL OR p_work NOT BETWEEN 4 AND 400000 THEN
        RAISE EXCEPTION 'protected binding metadata phase budget exhausted' USING ERRCODE='54000';
    END IF;
    CASE p_phase
    WHEN 'inputs' THEN
        PERFORM kaname.authority_grant_mutation_preflight('binding');
        PERFORM pg_advisory_xact_lock(hashtext(binding_id));
        result:=kaname.authority_binding_update_labels_inputs_v1(p_payload,p_actor_type,p_actor_id,p_rows-5,p_reads-7,p_work-4);
    WHEN 'reserve' THEN
        LOCK TABLE ONLY kaname.resource_reconcile_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
        reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        IF EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox o WHERE o.id=reconcile_id) THEN
            RAISE EXCEPTION 'protected binding reconcile slot occupied' USING ERRCODE='40001';
        END IF;
        result:=kaname.authority_binding_update_labels_reserve_v1(p_payload,p_actor_type,p_actor_id,p_rows-5,p_reads-7,p_work-4);
        program:=kaname._authority_sequence_store_v3();
        held:=program->'frozen';
        IF held->>'id' IS DISTINCT FROM binding_id OR held->>'mode' IS DISTINCT FROM 'metadata_access_labels'
         OR program->>'nonce' IS DISTINCT FROM proof->>'nonce' OR program->'selected' IS DISTINCT FROM 'null'::jsonb
         OR held ? 'gen1_reconcile_id' THEN
            RAISE EXCEPTION 'protected binding reconcile slot lacks its journal' USING ERRCODE='42501';
        END IF;
        UPDATE ONLY pg_temp.kaname_authority_sequence_program p
           SET frozen=held||jsonb_build_object('gen1_reconcile_id',reconcile_id)
         WHERE p.singleton AND p.nonce=(proof->>'nonce')::uuid AND p.family='binding' AND p.frozen=held;
        IF NOT FOUND THEN RAISE EXCEPTION 'protected binding journal changed after reserve' USING ERRCODE='42501';END IF;
    WHEN 'execute' THEN
        program:=kaname._authority_sequence_store_v3();
        held:=program->'frozen';
        reconcile_id:=(held->>'gen1_reconcile_id')::bigint;
        IF reconcile_id IS NULL OR reconcile_id<=0 OR held->>'id' IS DISTINCT FROM binding_id
         OR held->>'mode' IS DISTINCT FROM 'metadata_access_labels'
         OR program->>'nonce' IS DISTINCT FROM proof->>'nonce' OR program->'selected' IS DISTINCT FROM 'null'::jsonb
         OR p_payload IS DISTINCT FROM held->'patch' THEN
            RAISE EXCEPTION 'protected binding reconcile command differs' USING ERRCODE='42501';
        END IF;
        PERFORM kaname.authority_binding_sequence_finalize_v3();
        result:=kaname.authority_binding_update_labels_execute_v1(binding_id,p_payload,p_actor_type,p_actor_id,
            p_rows-5,p_reads-7,p_work-4);
        INSERT INTO kaname.resource_reconcile_outbox(id,object_type,object_id,event_type)
        OVERRIDING SYSTEM VALUE VALUES(reconcile_id,'iam.accessBinding',binding_id,'mirror.upsert');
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
    ELSE
        RAISE EXCEPTION 'protected binding metadata phase invalid' USING ERRCODE='42501';
    END CASE;
    RETURN result||jsonb_build_object('rows',5+(result->>'rows')::integer,
        'reads',7+(result->>'reads')::integer,'work',4+(result->>'work')::integer);
END;
$phase$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding_enrolled_acl$
DECLARE fn regprocedure; grant_row record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_binding_protected_update_admitted_v1(jsonb)'::regprocedure,
        'kaname.authority_binding_gen1_protected_prepare_v1(text,text,text,jsonb,jsonb,text,text,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)'::regprocedure,
        'kaname.authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)'::regprocedure
    ] LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',fn);
        FOR grant_row IN SELECT r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a
            JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',fn,grant_row.rolname);
        END LOOP;
    END LOOP;
END;
$binding_enrolled_acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding_gen1_protected$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; needle text; expected integer;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_metadata_binding_early_source_v1(integer,text,text,integer,integer)','556f1b0d73ff24437493ff7809f5fe253d25155e90ecac5368b44eb02a746b74','aaa16449d46a86db066f9a78f762da4d5ca7bdf8b34d52e318b87c5b6508ef00',
            jsonb_build_array(jsonb_build_array($prior$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$prior$,$next$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$next$,1))),
        ('_authority_metadata_binding_held_source_v1(integer,text,text,integer,integer)','dc2c13d2bd01282453fe004ccb5fbd130f824da0561e6c058ebf3b5ef98282c7','b0ad41e0ee970462beaf2576b3d4705abcf15b20425aa2f6c33a8ef740082e0a',
            jsonb_build_array(jsonb_build_array($prior$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$prior$,$next$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$next$,1))),
        ('_authority_metadata_binding_discovery_fence_v1(jsonb)','7570cc693dcbcfac4860bf784ca63a299507fb1546200d86f543028b452a26e2','edccee02ba7a37ec1b07ce0a708327c34aeb8fed5cd4d1457ab66df8fc19d9d4',
            jsonb_build_array(jsonb_build_array($prior$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$prior$,$next$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$next$,1))),
        ('_authority_metadata_binding_source_locks_v1(jsonb,jsonb,jsonb,integer,boolean)','4035c4e32fba7537a93b9048b181f8a755bccf4442af36fbd3a237431c70d932','e8db9bc985bcc34549eba3e5dfd71b4bca7e24115f6eb171a3dd4b050cde461e',
            jsonb_build_array(jsonb_build_array($prior$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$prior$,$next$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$next$,1))),
        ('_authority_metadata_binding_stash_v1(jsonb)','4f3ed4bad536418b5f04ec2274b755a53137666c45ab34f7a11c90686e432511','0f9a547d935dfb66bb2635f2d2dba4658b5449bc6047363d8ce1affda34e3e49',
            jsonb_build_array(jsonb_build_array($prior$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$prior$,$next$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$next$,1))),
        ('_authority_metadata_binding_stashed_v1()','e3e955bbd09d55c48c0d808309f83f8c10c11ae9d2b921c140c13de04e72aff7','5fbb0da97c12f2f19a8e13914320379b657346761f928acfaaa6b615b3e0f31c',
            jsonb_build_array(jsonb_build_array($prior$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$prior$,$next$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$next$,1))),
        ('_authority_metadata_binding_held_replay_v1(integer,integer,integer)','ab26d08df1593d28a8697573334b96d1f7dfcb583e22c571eded63ace46b43c3','6a748190c9f1e707b48c33314173f9b177ebf1860b553bf404bd73ee1b161a46',
            jsonb_build_array(jsonb_build_array($prior$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$prior$,$next$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$next$,1),
                jsonb_build_array($prior$ IF root_type IS DISTINCT FROM 'iam.accessBinding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
    OR proof->>'writer_contract' IS DISTINCT FROM '2' THEN$prior$,$next$ IF root_type IS DISTINCT FROM 'iam.accessBinding' THEN$next$,1))),
        ('_authority_metadata_binding_target_v1(text,text,text,jsonb,text,text,integer,integer)','4d1d4d81056cde69553d7e9d30f5ab4b65b78506b3b30443d109dce2b451dbd9','3061f680c67876b17712c76f5be52c34a9b9d239bbeb6dbffdb788c47133d691',
            jsonb_build_array(jsonb_build_array($prior$    IF proof->>'kind' IS DISTINCT FROM 'binding'
        OR proof->>'purpose' IS DISTINCT FROM 'decision'
        OR proof->>'writer_contract' IS DISTINCT FROM '2'
        OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'$prior$,$next$    IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true
        OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'$next$,1))),
        ('_authority_metadata_binding_target_hold_v1(text,text,integer,integer,integer)','6e58b30823155c7d0cdf5e2eedb7464245a65cca8aa19e959dff04331db4f02f','8f6fdb662129e04dc7e3443b6d066c4e96ecc4d74199c77ae9f2a645fddbe4c2',
            jsonb_build_array(jsonb_build_array($prior$IF proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision'$prior$,$next$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$next$,1),
                jsonb_build_array($prior$    FOREACH column_name IN ARRAY ARRAY['deletion_protection','labels'] LOOP
        IF has_column_privilege(invoker,'kaname.access_bindings',column_name,'UPDATE') IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'binding metadata write privilege missing' USING ERRCODE='42501';
        END IF;
    END LOOP;$prior$,$next$    IF proof->>'writer_contract'='2' THEN
        FOREACH column_name IN ARRAY ARRAY['deletion_protection','labels'] LOOP
            IF has_column_privilege(invoker,'kaname.access_bindings',column_name,'UPDATE') IS DISTINCT FROM true THEN
                RAISE EXCEPTION 'binding metadata write privilege missing' USING ERRCODE='42501';
            END IF;
        END LOOP;
    END IF;$next$,1))),
        ('authority_binding_update_labels_reserve_v1(jsonb,text,text,integer,integer,integer)','2a205970eaa48e82a6529863223b5ebcbb8573d6c425ff4b06e9789e7f0539a6','428d762e3546a3e19d3198ac5cd755580d043dfa8fb558984947f0414e24a23d',
            jsonb_build_array(jsonb_build_array($prior$IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
  OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'$prior$,$next$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$next$,1),
                jsonb_build_array($prior$protected binding update requires the held FULL decision$prior$,$next$protected binding update requires the held decision$next$,1))),
        ('_authority_binding_protected_update_origin_v1(text)','997d19ce45d65ead246f227eaeb2aa8c8f36271b4977553233525a565f946e67','2b02ff8f2416e4c374e4a1b92b756102b66259d353dd4b517dbb77c60fbfc84f',
            jsonb_build_array(jsonb_build_array($prior$IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
  OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'$prior$,$next$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$next$,1))),
        ('_authority_binding_gen1_selected_v1(jsonb,jsonb)','aa949c8196680bbb2eb404f913f95148960080a8754b0cb06014bcff7cc44f57','3a4a9b0a120556e25d3d2e97990b8e7e47a3d68df1dbc5710b6dd16184693332',
            jsonb_build_array(jsonb_build_array($prior$    RETURN coalesce(program->>'family'='binding' AND frozen->>'kind'='binding.metadata.gen1'
        AND frozen->>'mode'='binding.gen1.executing' AND frozen->'seat'=seat
        AND (frozen->>'approved_at')::timestamptz=(proof->>'decision_at')::timestamptz
        AND frozen->>'binding'=p_old->>'id' AND p_new=frozen->'result'
        AND proof->>'invoker_oid'=seat->>'invoker_oid'$prior$,$next$    RETURN coalesce(program->>'family'='binding'
        AND proof->>'invoker_oid'=seat->>'invoker_oid'
        AND (
          (frozen->>'kind'='binding.metadata.gen1' AND frozen->>'mode'='binding.gen1.executing' AND frozen->'seat'=seat
           AND (frozen->>'approved_at')::timestamptz=(proof->>'decision_at')::timestamptz
           AND frozen->>'binding'=p_old->>'id' AND p_new=frozen->'result')
          OR (kaname._authority_binding_protected_update_admitted_v1(proof)
           AND proof->>'writer_contract'='1' AND proof->>'consumer_finalized'='true'
           AND NOT (p_old->'access_labels' IS NOT DISTINCT FROM p_new->'access_labels')
           AND frozen->>'kind'='binding.decision' AND frozen->>'mode'='metadata_access_labels'
           AND frozen->>'id'=p_old->>'id' AND p_new=p_old||(frozen->'patch')
           AND (frozen->>'gen1_reconcile_id')::bigint>0
           AND (frozen->>'access_label_approved_at')::timestamptz=(proof->>'decision_at')::timestamptz
           AND frozen->>'access_label_freshness_installed'=program->>'nonce'
           AND program->>'decision_at'=proof->>'decision_at')
        )$next$,1))),
        ('authority_binding_gen1_metadata_install_v1()','08d6326c65010fdc861401bcefe60266648e8eb2fe219430bf8110f8ddb99ec8','640d97775d063d542bf25fbbbc7f157a16eeb0992d72a6ecb2a6c7d0f528d69e',
            jsonb_build_array(jsonb_build_array($prior$        'kaname._authority_binding_gen1_selected_v1(jsonb,jsonb)'::regprocedure] LOOP$prior$,$next$        'kaname.authority_binding_gen1_protected_prepare_v1(text,text,text,jsonb,jsonb,text,text,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)'::regprocedure,
        'kaname.authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)'::regprocedure,
        'kaname._authority_binding_gen1_selected_v1(jsonb,jsonb)'::regprocedure] LOOP$next$,1),
                jsonb_build_array($prior$          AND NOT has_column_privilege(r.oid,'kaname.access_bindings','deletion_protection','UPDATE');$prior$,$next$          AND NOT has_column_privilege(r.oid,'kaname.access_bindings','deletion_protection','UPDATE')
          AND NOT has_column_privilege(r.oid,'kaname.access_bindings','access_labels','UPDATE');$next$,1))),
        ('_authority_same_pair_exec_acl_v1(oid,oid,oid[])','ca7e519a9538cd3f5ad41a1dabe95cbb972d4179a2a7c365d525e775b28f83b7','9af3a8e0cf6991f0d546043398d6f20272dc1bc53782644b8860788d9dc9bd2b',
            jsonb_build_array(jsonb_build_array($prior$        'kaname.authority_binding_gen1_metadata_execute_v1(jsonb,timestamptz)',$prior$,$next$        'kaname.authority_binding_gen1_metadata_execute_v1(jsonb,timestamptz)',
        'kaname.authority_binding_gen1_protected_prepare_v1(text,text,text,jsonb,jsonb,text,text,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)',
        'kaname.authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)',$next$,1))),
        ('_authority_crud_storage_v3()','250b9b74a31dbb4a55146362d34387a015ee466ddaa7719d2a94079e4779adc5','55024b5570e07d552e2e178127608ddcf4fba7fdd8b0b42dc08265c9fa474cc9',
            jsonb_build_array(jsonb_build_array($prior$ ('_authority_binding_protected_update_origin_v1(text)','997d19ce45d65ead246f227eaeb2aa8c8f36271b4977553233525a565f946e67',false,'v',true,'private'),$prior$,$next$ ('_authority_binding_protected_update_origin_v1(text)','997d19ce45d65ead246f227eaeb2aa8c8f36271b4977553233525a565f946e67',false,'v',true,'private'),
 ('_authority_binding_protected_update_admitted_v1(jsonb)','31ffd1d0c4ea6727b743aad7fbecdc0e89ce6461079cdce49b910e18d4a50893',false,'s',true,'private'),
 ('authority_binding_gen1_protected_prepare_v1(text,text,text,jsonb,jsonb,text,text,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)','26a83f4084196b51841b1aba9206b7916bb6a567b63a26e78a537bc16265e99c',true,'v',true,'role_login'),
 ('authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)','73b789fa79f71f69c2a3e9473a7b3344600a9d00035322f450858cee9890a3b4',true,'v',true,'role_login'),$next$,1),
                jsonb_build_array($prior$556f1b0d73ff24437493ff7809f5fe253d25155e90ecac5368b44eb02a746b74$prior$,$next$aaa16449d46a86db066f9a78f762da4d5ca7bdf8b34d52e318b87c5b6508ef00$next$,1),
                jsonb_build_array($prior$dc2c13d2bd01282453fe004ccb5fbd130f824da0561e6c058ebf3b5ef98282c7$prior$,$next$b0ad41e0ee970462beaf2576b3d4705abcf15b20425aa2f6c33a8ef740082e0a$next$,1),
                jsonb_build_array($prior$7570cc693dcbcfac4860bf784ca63a299507fb1546200d86f543028b452a26e2$prior$,$next$edccee02ba7a37ec1b07ce0a708327c34aeb8fed5cd4d1457ab66df8fc19d9d4$next$,1),
                jsonb_build_array($prior$4035c4e32fba7537a93b9048b181f8a755bccf4442af36fbd3a237431c70d932$prior$,$next$e8db9bc985bcc34549eba3e5dfd71b4bca7e24115f6eb171a3dd4b050cde461e$next$,1),
                jsonb_build_array($prior$4f3ed4bad536418b5f04ec2274b755a53137666c45ab34f7a11c90686e432511$prior$,$next$0f9a547d935dfb66bb2635f2d2dba4658b5449bc6047363d8ce1affda34e3e49$next$,1),
                jsonb_build_array($prior$e3e955bbd09d55c48c0d808309f83f8c10c11ae9d2b921c140c13de04e72aff7$prior$,$next$5fbb0da97c12f2f19a8e13914320379b657346761f928acfaaa6b615b3e0f31c$next$,1),
                jsonb_build_array($prior$ab26d08df1593d28a8697573334b96d1f7dfcb583e22c571eded63ace46b43c3$prior$,$next$6a748190c9f1e707b48c33314173f9b177ebf1860b553bf404bd73ee1b161a46$next$,1),
                jsonb_build_array($prior$4d1d4d81056cde69553d7e9d30f5ab4b65b78506b3b30443d109dce2b451dbd9$prior$,$next$3061f680c67876b17712c76f5be52c34a9b9d239bbeb6dbffdb788c47133d691$next$,1),
                jsonb_build_array($prior$6e58b30823155c7d0cdf5e2eedb7464245a65cca8aa19e959dff04331db4f02f$prior$,$next$8f6fdb662129e04dc7e3443b6d066c4e96ecc4d74199c77ae9f2a645fddbe4c2$next$,1),
                jsonb_build_array($prior$2a205970eaa48e82a6529863223b5ebcbb8573d6c425ff4b06e9789e7f0539a6$prior$,$next$428d762e3546a3e19d3198ac5cd755580d043dfa8fb558984947f0414e24a23d$next$,1),
                jsonb_build_array($prior$997d19ce45d65ead246f227eaeb2aa8c8f36271b4977553233525a565f946e67$prior$,$next$2b02ff8f2416e4c374e4a1b92b756102b66259d353dd4b517dbb77c60fbfc84f$next$,1),
                jsonb_build_array($prior$ca7e519a9538cd3f5ad41a1dabe95cbb972d4179a2a7c365d525e775b28f83b7$prior$,$next$9af3a8e0cf6991f0d546043398d6f20272dc1bc53782644b8860788d9dc9bd2b$next$,1))),
        ('_authority_full_contract_storage_v3()','82f4a76fcb4c0412dca374ff3be4db1abb914fb3f503e5084a5feda9172ee830','d96e1fb3913e0b6f8da3e74500ff635aae21d566ba6872d240ce228dc5003be0',
            jsonb_build_array(jsonb_build_array($prior$250b9b74a31dbb4a55146362d34387a015ee466ddaa7719d2a94079e4779adc5$prior$,$next$55024b5570e07d552e2e178127608ddcf4fba7fdd8b0b42dc08265c9fa474cc9$next$,1))),
        ('authority_metadata_service_account_access_label_ready_v1()','06c68a04e3d47496093128d3c633a1f55e18df516184a39bddd00eeb3c389eea','d2fc73dab44368e9bdad0f60767ff47ddefcda8699395b2a0b44054edf5b6f00',
            jsonb_build_array(jsonb_build_array($prior$250b9b74a31dbb4a55146362d34387a015ee466ddaa7719d2a94079e4779adc5$prior$,$next$55024b5570e07d552e2e178127608ddcf4fba7fdd8b0b42dc08265c9fa474cc9$next$,1),
                jsonb_build_array($prior$82f4a76fcb4c0412dca374ff3be4db1abb914fb3f503e5084a5feda9172ee830$prior$,$next$d96e1fb3913e0b6f8da3e74500ff635aae21d566ba6872d240ce228dc5003be0$next$,1))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','af358706fae3328645b44d5630bf2abd7966e7eaebf03b9c130d6c6abadb070b','cc18831b3551e2f6ab6ce611a86c8f4fab2d91b47d421b802151d30f0c00f5db',
            jsonb_build_array(jsonb_build_array($prior$82f4a76fcb4c0412dca374ff3be4db1abb914fb3f503e5084a5feda9172ee830$prior$,$next$d96e1fb3913e0b6f8da3e74500ff635aae21d566ba6872d240ce228dc5003be0$next$,1))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','4a546041f3861a7e851df33f173586b3b40e6d8e9b94475200780c429f21f399','64ae34499663c5bed99534d8e7c837c428057c65d5fd970238639fe33b1c85b0',
            jsonb_build_array(jsonb_build_array($prior$af358706fae3328645b44d5630bf2abd7966e7eaebf03b9c130d6c6abadb070b$prior$,$next$cc18831b3551e2f6ab6ce611a86c8f4fab2d91b47d421b802151d30f0c00f5db$next$,1)))
    ) AS patch(signature,before_hash,after_hash,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding scope predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.body_edits) LOOP
            needle:=edit->>0;expected:=(edit->>2)::integer;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>expected*octet_length(needle) THEN
                RAISE EXCEPTION 'binding scope input differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding scope result differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,body);
    END LOOP;
END;
$binding_gen1_protected$;
-- +goose StatementEnd
SELECT kaname.authority_binding_gen1_metadata_install_v1();

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $binding_gen1_protected$
DECLARE item record; edit jsonb; fn regprocedure; original text; body text; definition text; needle text; expected integer;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','64ae34499663c5bed99534d8e7c837c428057c65d5fd970238639fe33b1c85b0','4a546041f3861a7e851df33f173586b3b40e6d8e9b94475200780c429f21f399',
            jsonb_build_array(jsonb_build_array($prior$cc18831b3551e2f6ab6ce611a86c8f4fab2d91b47d421b802151d30f0c00f5db$prior$,$next$af358706fae3328645b44d5630bf2abd7966e7eaebf03b9c130d6c6abadb070b$next$,1))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','cc18831b3551e2f6ab6ce611a86c8f4fab2d91b47d421b802151d30f0c00f5db','af358706fae3328645b44d5630bf2abd7966e7eaebf03b9c130d6c6abadb070b',
            jsonb_build_array(jsonb_build_array($prior$d96e1fb3913e0b6f8da3e74500ff635aae21d566ba6872d240ce228dc5003be0$prior$,$next$82f4a76fcb4c0412dca374ff3be4db1abb914fb3f503e5084a5feda9172ee830$next$,1))),
        ('authority_metadata_service_account_access_label_ready_v1()','d2fc73dab44368e9bdad0f60767ff47ddefcda8699395b2a0b44054edf5b6f00','06c68a04e3d47496093128d3c633a1f55e18df516184a39bddd00eeb3c389eea',
            jsonb_build_array(jsonb_build_array($prior$d96e1fb3913e0b6f8da3e74500ff635aae21d566ba6872d240ce228dc5003be0$prior$,$next$82f4a76fcb4c0412dca374ff3be4db1abb914fb3f503e5084a5feda9172ee830$next$,1),
                jsonb_build_array($prior$55024b5570e07d552e2e178127608ddcf4fba7fdd8b0b42dc08265c9fa474cc9$prior$,$next$250b9b74a31dbb4a55146362d34387a015ee466ddaa7719d2a94079e4779adc5$next$,1))),
        ('_authority_full_contract_storage_v3()','d96e1fb3913e0b6f8da3e74500ff635aae21d566ba6872d240ce228dc5003be0','82f4a76fcb4c0412dca374ff3be4db1abb914fb3f503e5084a5feda9172ee830',
            jsonb_build_array(jsonb_build_array($prior$55024b5570e07d552e2e178127608ddcf4fba7fdd8b0b42dc08265c9fa474cc9$prior$,$next$250b9b74a31dbb4a55146362d34387a015ee466ddaa7719d2a94079e4779adc5$next$,1))),
        ('_authority_crud_storage_v3()','55024b5570e07d552e2e178127608ddcf4fba7fdd8b0b42dc08265c9fa474cc9','250b9b74a31dbb4a55146362d34387a015ee466ddaa7719d2a94079e4779adc5',
            jsonb_build_array(jsonb_build_array($prior$9af3a8e0cf6991f0d546043398d6f20272dc1bc53782644b8860788d9dc9bd2b$prior$,$next$ca7e519a9538cd3f5ad41a1dabe95cbb972d4179a2a7c365d525e775b28f83b7$next$,1),
                jsonb_build_array($prior$2b02ff8f2416e4c374e4a1b92b756102b66259d353dd4b517dbb77c60fbfc84f$prior$,$next$997d19ce45d65ead246f227eaeb2aa8c8f36271b4977553233525a565f946e67$next$,1),
                jsonb_build_array($prior$428d762e3546a3e19d3198ac5cd755580d043dfa8fb558984947f0414e24a23d$prior$,$next$2a205970eaa48e82a6529863223b5ebcbb8573d6c425ff4b06e9789e7f0539a6$next$,1),
                jsonb_build_array($prior$8f6fdb662129e04dc7e3443b6d066c4e96ecc4d74199c77ae9f2a645fddbe4c2$prior$,$next$6e58b30823155c7d0cdf5e2eedb7464245a65cca8aa19e959dff04331db4f02f$next$,1),
                jsonb_build_array($prior$3061f680c67876b17712c76f5be52c34a9b9d239bbeb6dbffdb788c47133d691$prior$,$next$4d1d4d81056cde69553d7e9d30f5ab4b65b78506b3b30443d109dce2b451dbd9$next$,1),
                jsonb_build_array($prior$6a748190c9f1e707b48c33314173f9b177ebf1860b553bf404bd73ee1b161a46$prior$,$next$ab26d08df1593d28a8697573334b96d1f7dfcb583e22c571eded63ace46b43c3$next$,1),
                jsonb_build_array($prior$5fbb0da97c12f2f19a8e13914320379b657346761f928acfaaa6b615b3e0f31c$prior$,$next$e3e955bbd09d55c48c0d808309f83f8c10c11ae9d2b921c140c13de04e72aff7$next$,1),
                jsonb_build_array($prior$0f9a547d935dfb66bb2635f2d2dba4658b5449bc6047363d8ce1affda34e3e49$prior$,$next$4f3ed4bad536418b5f04ec2274b755a53137666c45ab34f7a11c90686e432511$next$,1),
                jsonb_build_array($prior$e8db9bc985bcc34549eba3e5dfd71b4bca7e24115f6eb171a3dd4b050cde461e$prior$,$next$4035c4e32fba7537a93b9048b181f8a755bccf4442af36fbd3a237431c70d932$next$,1),
                jsonb_build_array($prior$edccee02ba7a37ec1b07ce0a708327c34aeb8fed5cd4d1457ab66df8fc19d9d4$prior$,$next$7570cc693dcbcfac4860bf784ca63a299507fb1546200d86f543028b452a26e2$next$,1),
                jsonb_build_array($prior$b0ad41e0ee970462beaf2576b3d4705abcf15b20425aa2f6c33a8ef740082e0a$prior$,$next$dc2c13d2bd01282453fe004ccb5fbd130f824da0561e6c058ebf3b5ef98282c7$next$,1),
                jsonb_build_array($prior$aaa16449d46a86db066f9a78f762da4d5ca7bdf8b34d52e318b87c5b6508ef00$prior$,$next$556f1b0d73ff24437493ff7809f5fe253d25155e90ecac5368b44eb02a746b74$next$,1),
                jsonb_build_array($prior$ ('_authority_binding_protected_update_origin_v1(text)','997d19ce45d65ead246f227eaeb2aa8c8f36271b4977553233525a565f946e67',false,'v',true,'private'),
 ('_authority_binding_protected_update_admitted_v1(jsonb)','31ffd1d0c4ea6727b743aad7fbecdc0e89ce6461079cdce49b910e18d4a50893',false,'s',true,'private'),
 ('authority_binding_gen1_protected_prepare_v1(text,text,text,jsonb,jsonb,text,text,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)','26a83f4084196b51841b1aba9206b7916bb6a567b63a26e78a537bc16265e99c',true,'v',true,'role_login'),
 ('authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)','73b789fa79f71f69c2a3e9473a7b3344600a9d00035322f450858cee9890a3b4',true,'v',true,'role_login'),$prior$,$next$ ('_authority_binding_protected_update_origin_v1(text)','997d19ce45d65ead246f227eaeb2aa8c8f36271b4977553233525a565f946e67',false,'v',true,'private'),$next$,1))),
        ('_authority_same_pair_exec_acl_v1(oid,oid,oid[])','9af3a8e0cf6991f0d546043398d6f20272dc1bc53782644b8860788d9dc9bd2b','ca7e519a9538cd3f5ad41a1dabe95cbb972d4179a2a7c365d525e775b28f83b7',
            jsonb_build_array(jsonb_build_array($prior$        'kaname.authority_binding_gen1_metadata_execute_v1(jsonb,timestamptz)',
        'kaname.authority_binding_gen1_protected_prepare_v1(text,text,text,jsonb,jsonb,text,text,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)',
        'kaname.authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)',$prior$,$next$        'kaname.authority_binding_gen1_metadata_execute_v1(jsonb,timestamptz)',$next$,1))),
        ('authority_binding_gen1_metadata_install_v1()','640d97775d063d542bf25fbbbc7f157a16eeb0992d72a6ecb2a6c7d0f528d69e','08d6326c65010fdc861401bcefe60266648e8eb2fe219430bf8110f8ddb99ec8',
            jsonb_build_array(jsonb_build_array($prior$          AND NOT has_column_privilege(r.oid,'kaname.access_bindings','deletion_protection','UPDATE')
          AND NOT has_column_privilege(r.oid,'kaname.access_bindings','access_labels','UPDATE');$prior$,$next$          AND NOT has_column_privilege(r.oid,'kaname.access_bindings','deletion_protection','UPDATE');$next$,1),
                jsonb_build_array($prior$        'kaname.authority_binding_gen1_protected_prepare_v1(text,text,text,jsonb,jsonb,text,text,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer)'::regprocedure,
        'kaname.authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)'::regprocedure,
        'kaname._authority_binding_gen1_selected_v1(jsonb,jsonb)'::regprocedure] LOOP$prior$,$next$        'kaname._authority_binding_gen1_selected_v1(jsonb,jsonb)'::regprocedure] LOOP$next$,1))),
        ('_authority_binding_gen1_selected_v1(jsonb,jsonb)','3a4a9b0a120556e25d3d2e97990b8e7e47a3d68df1dbc5710b6dd16184693332','aa949c8196680bbb2eb404f913f95148960080a8754b0cb06014bcff7cc44f57',
            jsonb_build_array(jsonb_build_array($prior$    RETURN coalesce(program->>'family'='binding'
        AND proof->>'invoker_oid'=seat->>'invoker_oid'
        AND (
          (frozen->>'kind'='binding.metadata.gen1' AND frozen->>'mode'='binding.gen1.executing' AND frozen->'seat'=seat
           AND (frozen->>'approved_at')::timestamptz=(proof->>'decision_at')::timestamptz
           AND frozen->>'binding'=p_old->>'id' AND p_new=frozen->'result')
          OR (kaname._authority_binding_protected_update_admitted_v1(proof)
           AND proof->>'writer_contract'='1' AND proof->>'consumer_finalized'='true'
           AND NOT (p_old->'access_labels' IS NOT DISTINCT FROM p_new->'access_labels')
           AND frozen->>'kind'='binding.decision' AND frozen->>'mode'='metadata_access_labels'
           AND frozen->>'id'=p_old->>'id' AND p_new=p_old||(frozen->'patch')
           AND (frozen->>'gen1_reconcile_id')::bigint>0
           AND (frozen->>'access_label_approved_at')::timestamptz=(proof->>'decision_at')::timestamptz
           AND frozen->>'access_label_freshness_installed'=program->>'nonce'
           AND program->>'decision_at'=proof->>'decision_at')
        )$prior$,$next$    RETURN coalesce(program->>'family'='binding' AND frozen->>'kind'='binding.metadata.gen1'
        AND frozen->>'mode'='binding.gen1.executing' AND frozen->'seat'=seat
        AND (frozen->>'approved_at')::timestamptz=(proof->>'decision_at')::timestamptz
        AND frozen->>'binding'=p_old->>'id' AND p_new=frozen->'result'
        AND proof->>'invoker_oid'=seat->>'invoker_oid'$next$,1))),
        ('_authority_binding_protected_update_origin_v1(text)','2b02ff8f2416e4c374e4a1b92b756102b66259d353dd4b517dbb77c60fbfc84f','997d19ce45d65ead246f227eaeb2aa8c8f36271b4977553233525a565f946e67',
            jsonb_build_array(jsonb_build_array($prior$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$prior$,$next$IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
  OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'$next$,1))),
        ('authority_binding_update_labels_reserve_v1(jsonb,text,text,integer,integer,integer)','428d762e3546a3e19d3198ac5cd755580d043dfa8fb558984947f0414e24a23d','2a205970eaa48e82a6529863223b5ebcbb8573d6c425ff4b06e9789e7f0539a6',
            jsonb_build_array(jsonb_build_array($prior$protected binding update requires the held decision$prior$,$next$protected binding update requires the held FULL decision$next$,1),
                jsonb_build_array($prior$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$prior$,$next$IF proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
  OR proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'$next$,1))),
        ('_authority_metadata_binding_target_hold_v1(text,text,integer,integer,integer)','8f6fdb662129e04dc7e3443b6d066c4e96ecc4d74199c77ae9f2a645fddbe4c2','6e58b30823155c7d0cdf5e2eedb7464245a65cca8aa19e959dff04331db4f02f',
            jsonb_build_array(jsonb_build_array($prior$    IF proof->>'writer_contract'='2' THEN
        FOREACH column_name IN ARRAY ARRAY['deletion_protection','labels'] LOOP
            IF has_column_privilege(invoker,'kaname.access_bindings',column_name,'UPDATE') IS DISTINCT FROM true THEN
                RAISE EXCEPTION 'binding metadata write privilege missing' USING ERRCODE='42501';
            END IF;
        END LOOP;
    END IF;$prior$,$next$    FOREACH column_name IN ARRAY ARRAY['deletion_protection','labels'] LOOP
        IF has_column_privilege(invoker,'kaname.access_bindings',column_name,'UPDATE') IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'binding metadata write privilege missing' USING ERRCODE='42501';
        END IF;
    END LOOP;$next$,1),
                jsonb_build_array($prior$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$prior$,$next$IF proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision'$next$,1))),
        ('_authority_metadata_binding_target_v1(text,text,text,jsonb,text,text,integer,integer)','3061f680c67876b17712c76f5be52c34a9b9d239bbeb6dbffdb788c47133d691','4d1d4d81056cde69553d7e9d30f5ab4b65b78506b3b30443d109dce2b451dbd9',
            jsonb_build_array(jsonb_build_array($prior$    IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true
        OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'$prior$,$next$    IF proof->>'kind' IS DISTINCT FROM 'binding'
        OR proof->>'purpose' IS DISTINCT FROM 'decision'
        OR proof->>'writer_contract' IS DISTINCT FROM '2'
        OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'$next$,1))),
        ('_authority_metadata_binding_held_replay_v1(integer,integer,integer)','6a748190c9f1e707b48c33314173f9b177ebf1860b553bf404bd73ee1b161a46','ab26d08df1593d28a8697573334b96d1f7dfcb583e22c571eded63ace46b43c3',
            jsonb_build_array(jsonb_build_array($prior$ IF root_type IS DISTINCT FROM 'iam.accessBinding' THEN$prior$,$next$ IF root_type IS DISTINCT FROM 'iam.accessBinding' OR proof->>'purpose' IS DISTINCT FROM 'decision'
    OR proof->>'writer_contract' IS DISTINCT FROM '2' THEN$next$,1),
                jsonb_build_array($prior$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$prior$,$next$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$next$,1))),
        ('_authority_metadata_binding_stashed_v1()','5fbb0da97c12f2f19a8e13914320379b657346761f928acfaaa6b615b3e0f31c','e3e955bbd09d55c48c0d808309f83f8c10c11ae9d2b921c140c13de04e72aff7',
            jsonb_build_array(jsonb_build_array($prior$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$prior$,$next$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$next$,1))),
        ('_authority_metadata_binding_stash_v1(jsonb)','0f9a547d935dfb66bb2635f2d2dba4658b5449bc6047363d8ce1affda34e3e49','4f3ed4bad536418b5f04ec2274b755a53137666c45ab34f7a11c90686e432511',
            jsonb_build_array(jsonb_build_array($prior$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$prior$,$next$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$next$,1))),
        ('_authority_metadata_binding_source_locks_v1(jsonb,jsonb,jsonb,integer,boolean)','e8db9bc985bcc34549eba3e5dfd71b4bca7e24115f6eb171a3dd4b050cde461e','4035c4e32fba7537a93b9048b181f8a755bccf4442af36fbd3a237431c70d932',
            jsonb_build_array(jsonb_build_array($prior$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$prior$,$next$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$next$,1))),
        ('_authority_metadata_binding_discovery_fence_v1(jsonb)','edccee02ba7a37ec1b07ce0a708327c34aeb8fed5cd4d1457ab66df8fc19d9d4','7570cc693dcbcfac4860bf784ca63a299507fb1546200d86f543028b452a26e2',
            jsonb_build_array(jsonb_build_array($prior$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$prior$,$next$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$next$,1))),
        ('_authority_metadata_binding_held_source_v1(integer,text,text,integer,integer)','b0ad41e0ee970462beaf2576b3d4705abcf15b20425aa2f6c33a8ef740082e0a','dc2c13d2bd01282453fe004ccb5fbd130f824da0561e6c058ebf3b5ef98282c7',
            jsonb_build_array(jsonb_build_array($prior$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$prior$,$next$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$next$,1))),
        ('_authority_metadata_binding_early_source_v1(integer,text,text,integer,integer)','aaa16449d46a86db066f9a78f762da4d5ca7bdf8b34d52e318b87c5b6508ef00','556f1b0d73ff24437493ff7809f5fe253d25155e90ecac5368b44eb02a746b74',
            jsonb_build_array(jsonb_build_array($prior$IF kaname._authority_binding_protected_update_admitted_v1(proof) IS DISTINCT FROM true$prior$,$next$IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'binding' OR proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'mode' IS DISTINCT FROM 'global'$next$,1)))
    ) AS patch(signature,before_hash,after_hash,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding scope predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.body_edits) LOOP
            needle:=edit->>0;expected:=(edit->>2)::integer;
            IF octet_length(body)-octet_length(replace(body,needle,''))<>expected*octet_length(needle) THEN
                RAISE EXCEPTION 'binding scope input differs for %',fn USING ERRCODE='55000';
            END IF;
            body:=replace(body,needle,edit->>1);
        END LOOP;
        IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
            RAISE EXCEPTION 'binding scope result differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,body);
    END LOOP;
END;
$binding_gen1_protected$;
-- +goose StatementEnd
DROP FUNCTION kaname.authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer);
DROP FUNCTION kaname.authority_binding_gen1_protected_prepare_v1(text,text,text,jsonb,jsonb,text,text,text,text,text,jsonb,jsonb,oid,text,integer,integer,integer);
DROP FUNCTION kaname._authority_binding_protected_update_admitted_v1(jsonb);
