-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- These predicates are evaluated by the owner after acquiring the native
-- Role program and holding the full input tables. The executor supplies
-- proposed desired members only after this capture has been frozen.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_retention_capture_v1(p_kind integer,p_type text,p_id text,p_rows integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $capture$
DECLARE table_name text; predicate text; statement text; states jsonb; row_count integer;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF p_rows IS NULL OR p_rows NOT BETWEEN 0 AND 100000 OR coalesce(p_type,'')='' OR coalesce(p_id,'')='' THEN
        RAISE EXCEPTION 'invalid role retention capture' USING ERRCODE='42501';
    END IF;
    CASE p_kind
        WHEN 1 THEN table_name:='projects'; predicate:='r.id=$2';
        WHEN 6 THEN table_name:='relation_fact'; predicate:='r.object_type=$1 AND r.object_id=$2';
        WHEN 8 THEN table_name:='access_bindings'; predicate:='r.id=$2';
        WHEN 9 THEN table_name:='access_binding_subjects'; predicate:='r.binding_id=$2';
        WHEN 10 THEN table_name:='access_binding_target_members'; predicate:='r.binding_id=$2';
        WHEN 11 THEN table_name:='access_binding_emitted_tuples'; predicate:='r.binding_id=$2';
        WHEN 12,30 THEN table_name:='roles'; predicate:='r.id=$2';
        WHEN 13 THEN table_name:='role_rule_selectors'; predicate:='r.role_id=$2';
        WHEN 21 THEN table_name:='access_binding_target_members'; predicate:='r.object_type=$1 AND r.object_id=$2';
        WHEN 22 THEN table_name:='access_binding_emitted_tuples'; predicate:='r.member_object_type=$1 AND r.member_object_id=$2';
        WHEN 23 THEN table_name:='accounts'; predicate:='r.id=$2';
        WHEN 25 THEN table_name:='resource_registration_pointer'; predicate:='r.object_type=$1 AND r.object_id=$2';
        WHEN 26 THEN table_name:='producer_source_receipt'; predicate:='r.object_type=$1 AND r.object_id=$2';
        WHEN 27 THEN table_name:='public_read_publication'; predicate:='r.object_type=$1 AND r.object_id=$2';
        WHEN 28 THEN table_name:='resource_registration_retirement'; predicate:='r.object_type=$1 AND r.object_id=$2';
        WHEN 35 THEN table_name:='access_binding_emitted_tuples'; predicate:='r.object=$1::text||'':''||$2::text';
        ELSE RAISE EXCEPTION 'unknown role retention source' USING ERRCODE='42501';
    END CASE;
    statement:=format('WITH bounded AS MATERIALIZED (
      SELECT jsonb_build_array(r.xmin::text,r.ctid::text,to_jsonb(r)) AS state
        FROM ONLY kaname.%I r WHERE $1::text IS NOT NULL AND (%s) LIMIT $3
    ), counted AS (SELECT count(*)::integer AS n FROM bounded)
    SELECT (SELECT n FROM counted),coalesce(jsonb_agg(state ORDER BY state::text COLLATE "C"),''[]''::jsonb)
      FROM bounded WHERE (SELECT n FROM counted)<$3',table_name,predicate);
    EXECUTE statement INTO row_count,states USING p_type,p_id,p_rows+1;
    IF row_count>p_rows THEN RAISE EXCEPTION 'role retention source row budget exhausted' USING ERRCODE='54000'; END IF;
    RETURN jsonb_build_object('source',jsonb_build_object('kind',p_kind,'type',p_type,'id',p_id,'projection',''),'states',states);
END;
$capture$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_retention_phase_v1(p_program jsonb,p_proof jsonb)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $phase$
DECLARE cmd jsonb:=p_program->'frozen'; gen1 boolean:=p_proof->>'writer_contract'='1';
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed'
       OR p_proof->>'kind' IS DISTINCT FROM 'role' OR p_proof->>'mode' IS DISTINCT FROM 'global'
       OR coalesce(p_proof->>'writer_contract','') NOT IN ('1','2')
       OR p_proof->>'purpose' IS DISTINCT FROM (CASE WHEN gen1 THEN 'participant' ELSE 'decision' END)
       OR p_proof->>'consumer_profile' IS DISTINCT FROM 'full'
       OR p_proof->>'invoker_oid' IS DISTINCT FROM session_user::regrole::oid::text
       OR kaname._authority_role_actor_login_current_v1()->>'invoker_oid' IS DISTINCT FROM p_proof->>'invoker_oid'
       OR p_program->>'family' IS DISTINCT FROM 'role' OR p_program->>'nonce' IS DISTINCT FROM p_proof->>'nonce'
       OR p_program->>'staged_decision_at' IS NULL OR p_program->>'decision_at' IS NOT NULL
       OR cmd->>'kind' IS DISTINCT FROM (CASE WHEN gen1 THEN 'role.gen1.mutation' ELSE 'role.mutation' END)
       OR (gen1 AND cmd->>'mode' IS DISTINCT FROM 'authorize')
       OR cmd ? 'selector_move' OR cmd->'create' IS DISTINCT FROM 'false'::jsonb
       OR (cmd#>'{request,mask}' ? 'access_labels') IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role retention requires its exact pending writer' USING ERRCODE='42501';
    END IF;
    RETURN cmd;
END;
$phase$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_role_own_retention_prepare_v1(p_rows integer,p_reads integer,p_work integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE
    proof jsonb:=kaname.authority_protocol_attestation();
    program jsonb:=kaname._authority_sequence_store_v3();
    cmd jsonb:=kaname._authority_role_retention_phase_v1(program,proof);
    expected jsonb; previous jsonb; state jsonb; scope jsonb; sid text:=cmd->>'id';
    account_id text; project_id text; bundle record; catalog jsonb;
    source_index jsonb:='{}'; packet jsonb; graph jsonb; plan jsonb; inputs jsonb;
    source jsonb; data jsonb; k jsonb; kind integer; members jsonb; output_ledger jsonb;
    todo jsonb[]; item integer:=1; holder_id text; coordinate text;
    coordinates jsonb:='{}'; needed jsonb; protected_facts jsonb; ledger_keys jsonb;
    prior_generation uuid; prior_labels jsonb; prior_facts jsonb; fact_count integer;
    used_rows integer:=22; used_reads integer:=6; work integer;
BEGIN
    IF cmd ? 'own_label_retention_input' OR cmd ? 'own_label_generation' THEN
        RAISE EXCEPTION 'role retention input already reserved' USING ERRCODE='42501';
    END IF;
    IF cmd#>'{own_label_retention,safe}'='true'::jsonb OR jsonb_typeof(cmd->'own_label_receipt') IS DISTINCT FROM 'object' THEN
        RETURN NULL;
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN used_rows AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN used_reads AND 4096
       OR p_work IS NULL OR p_work NOT BETWEEN 1 AND 400000 THEN
        RAISE EXCEPTION 'role retention prepare budget exhausted' USING ERRCODE='54000';
    END IF;
    IF coalesce(sid,'') COLLATE "C" !~ '^rol[a-zA-Z0-9_-]{1,61}$' THEN
        RAISE EXCEPTION 'role retention coordinate differs' USING ERRCODE='42501';
    END IF;
    SELECT to_jsonb(r) INTO previous FROM ONLY kaname.roles r WHERE r.id=sid FOR UPDATE OF r NOWAIT;
    IF proof->>'writer_contract'='1' THEN
        expected:=kaname._authority_role_gen1_row_image_v1(cmd->'request',previous,(cmd->>'stamp')::timestamptz);
    ELSE
        expected:=cmd#>'{own_label_rows,new}';
        IF previous IS DISTINCT FROM cmd#>'{own_label_rows,old}' THEN
            RAISE EXCEPTION 'role retention OLD changed after reservation' USING ERRCODE='40001';
        END IF;
    END IF;
    IF previous->'access_labels' IS DISTINCT FROM cmd#>'{own_label_receipt,old_labels}'
       OR expected->'access_labels' IS DISTINCT FROM cmd#>'{own_label_receipt,new_labels}'
       OR previous->'access_labels' IS NOT DISTINCT FROM expected->'access_labels'
       OR previous->'rules' IS DISTINCT FROM expected->'rules' THEN
        RETURN NULL;
    END IF;
    scope:=kaname._authority_role_gen1_scope_v1(previous,true);
    account_id:=scope#>>'{account,2,id}';project_id:=scope#>>'{project,2,id}';
    LOCK TABLE ONLY kaname.roles,ONLY kaname.projects,ONLY kaname.accounts,ONLY kaname.catalog_resource,
        ONLY kaname.resource_parent_edge,ONLY kaname.relation_fact,ONLY kaname.access_bindings,ONLY kaname.access_binding_subjects,
        ONLY kaname.access_binding_target_members,ONLY kaname.access_binding_emitted_tuples,ONLY kaname.role_rule_selectors,
        ONLY kaname.resource_registration_pointer,ONLY kaname.producer_source_receipt,ONLY kaname.public_read_publication,
        ONLY kaname.resource_registration_retirement IN SHARE MODE NOWAIT;
    LOCK TABLE ONLY kaname.authority_access_label_dirty_root,ONLY kaname.authority_access_label_dirty_fact IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    IF EXISTS(SELECT FROM ONLY kaname.resource_parent_edge WHERE parent_type IN ('iam_role','iam.role') AND parent_id=sid) THEN
        RETURN NULL;
    END IF;
    SELECT * INTO STRICT bundle FROM kaname.authority_protocol_read_bundle();
    IF (NOT has_function_privilege((proof->>'invoker_oid')::oid,'kaname.authority_protocol_read_bundle()','EXECUTE'))
       OR bundle.catalog_id IS DISTINCT FROM proof->>'catalog_id'
       OR octet_length(bundle.catalog_json) NOT BETWEEN 1 AND 8388608
       OR encode(sha256(bundle.catalog_json),'hex') IS DISTINCT FROM bundle.catalog_id THEN
        RAISE EXCEPTION 'role retention catalog differs' USING ERRCODE='42501';
    END IF;
    catalog:=convert_from(bundle.catalog_json,'UTF8')::jsonb;
    IF (SELECT count(*) FROM jsonb_array_elements(catalog#>'{Live,Resources}') r
        WHERE (r->>'Module',r->>'Resource',r->>'ObjectType')=('iam','role','iam_role'))<>1
       OR NOT EXISTS(SELECT FROM ONLY kaname.catalog_resource c
          WHERE c.module='iam' AND c.resource='role' AND c.dotted='iam.role' AND c.object_type='iam_role' AND c.live) THEN
        RAISE EXCEPTION 'role retention model identity differs' USING ERRCODE='42501';
    END IF;

    todo:=ARRAY[
        jsonb_build_array(30,'iam.role',sid,''),jsonb_build_array(23,'account',account_id,''),
        jsonb_build_array(6,'iam_role',sid,''),jsonb_build_array(25,'iam_role',sid,''),jsonb_build_array(26,'iam_role',sid,''),
        jsonb_build_array(27,'iam_role',sid,''),jsonb_build_array(28,'iam_role',sid,''),
        jsonb_build_array(21,'iam.role',sid,''),jsonb_build_array(22,'iam.role',sid,''),jsonb_build_array(35,'iam_role',sid,'')];
    IF project_id IS NOT NULL THEN todo:=array_append(todo,jsonb_build_array(1,'project',project_id,'')); END IF;
    WHILE item<=cardinality(todo) LOOP
        k:=todo[item];item:=item+1;kind:=(k->>0)::integer;
        IF source_index ? k::text THEN CONTINUE; END IF;
        IF cardinality(todo)>4096 OR used_rows>p_rows OR used_reads>=p_reads THEN
            RAISE EXCEPTION 'role retention capture budget exhausted' USING ERRCODE='54000';
        END IF;
        source:=kaname._authority_role_retention_capture_v1(kind,k->>1,k->>2,p_rows-used_rows);
        source_index:=source_index||jsonb_build_object(k::text,source);
        used_rows:=used_rows+jsonb_array_length(source->'states');used_reads:=used_reads+1;
        IF kind IN (21,22,35) THEN
            FOR state IN SELECT value FROM jsonb_array_elements(source->'states') LOOP
                holder_id:=state->2->>'binding_id';
                IF coalesce(holder_id,'')='' THEN RAISE EXCEPTION 'role retention holder absent' USING ERRCODE='42501'; END IF;
                k:=jsonb_build_array(8,'binding',holder_id,'');
                IF NOT source_index ? k::text AND NOT k=ANY(todo) THEN todo:=array_append(todo,k); END IF;
            END LOOP;
        ELSIF kind=8 THEN
            IF jsonb_array_length(source->'states')<>1 THEN RAISE EXCEPTION 'role retention binding changed' USING ERRCODE='40001'; END IF;
            FOR kind IN 9..11 LOOP todo:=array_append(todo,jsonb_build_array(kind,'binding',k->>2,'')); END LOOP;
            IF nullif(source#>>'{states,0,2,role_id}','') IS NOT NULL THEN
                data:=source#>'{states,0,2,role_id}';
                todo:=todo||ARRAY[jsonb_build_array(12,'role',data,''),jsonb_build_array(13,'role',data,'')];
            END IF;
        END IF;
        IF octet_length(source_index::text)>33554432 THEN
            RAISE EXCEPTION 'role retention source byte budget exhausted' USING ERRCODE='54000';
        END IF;
    END LOOP;
    IF source_index#>ARRAY[jsonb_build_array(30,'iam.role',sid,'')::text,'states','0','2'] IS DISTINCT FROM previous THEN
        RAISE EXCEPTION 'role retention physical role changed' USING ERRCODE='40001';
    END IF;
    members:=kaname._authority_resource_require_capture_v2(source_index,22,'iam.role',sid)->'states';
    output_ledger:=kaname._authority_resource_require_capture_v2(source_index,35,'iam_role',sid)->'states';
    IF members IS DISTINCT FROM output_ledger OR EXISTS(SELECT FROM jsonb_array_elements(members) l WHERE
        l#>>'{2,source}' IS DISTINCT FROM 'member' OR l#>>'{2,object}' IS DISTINCT FROM 'iam_role:'||sid
        OR l#>>'{2,member_object_type}' IS DISTINCT FROM 'iam.role' OR l#>>'{2,member_object_id}' IS DISTINCT FROM sid) THEN
        RETURN NULL;
    END IF;
    SELECT coalesce(jsonb_object_agg(jsonb_build_array(l#>>'{2,relation}',CASE WHEN l#>>'{2,fga_user}'='user:*'
        THEN 'system_class:authenticated' ELSE l#>>'{2,fga_user}' END)::text,true),'{}')
      INTO ledger_keys FROM jsonb_array_elements(members) l;
    source:=kaname._authority_resource_require_capture_v2(source_index,6,'iam_role',sid);
    IF EXISTS(SELECT FROM jsonb_array_elements(source->'states') s WHERE
       (s#>>'{2,relation}',s#>>'{2,subject}') IS DISTINCT FROM ('account','account:'||(previous->>'account_id'))
       AND NOT ledger_keys ? jsonb_build_array(s#>>'{2,relation}',s#>>'{2,subject}')::text) THEN
        RETURN NULL;
    END IF;
    SELECT coalesce(jsonb_agg(jsonb_build_object('object_type','iam_role','object_id',sid,'relation',s#>>'{2,relation}',
        'subject',s#>>'{2,subject}') ORDER BY (s#>>'{2,relation}') COLLATE "C",(s#>>'{2,subject}') COLLATE "C"),'[]')
      INTO protected_facts FROM jsonb_array_elements(source->'states') s
      WHERE ledger_keys ? jsonb_build_array(s#>>'{2,relation}',s#>>'{2,subject}')::text
        AND (s#>>'{2,relation}',s#>>'{2,subject}') IS DISTINCT FROM ('account','account:'||(previous->>'account_id'));

    graph:=kaname._authority_resource_object_graph_v2(source_index,'iam.role','iam_role',sid);
    source:=kaname._authority_resource_projection_v2(source_index,'iam.role',sid);
    IF source->'present' IS DISTINCT FROM 'true'::jsonb OR source->'projection' IS DISTINCT FROM previous THEN
        RAISE EXCEPTION 'role retention projection differs' USING ERRCODE='42501';
    END IF;
    needed:=(graph->'required')||(source->'required');
    source:=jsonb_set(source,'{projection}',expected)||jsonb_build_object('ancestors','[]'::jsonb);
    FOR holder_id IN SELECT DISTINCT l#>>'{2,binding_id}' FROM jsonb_array_elements(members) l LOOP
        coordinate:=jsonb_build_array(holder_id,'iam.role',sid)::text;
        coordinates:=coordinates||jsonb_build_object(coordinate,source);
    END LOOP;
    plan:=jsonb_build_object('required',needed,'bindings',graph->'bindings','coordinates',coordinates,
        'graphs',jsonb_build_object(jsonb_build_array('iam_role',sid)::text,
            graph||jsonb_build_object('object_type','iam.role','model_type','iam_role','object_id',sid)));

    IF used_reads+2>p_reads OR used_rows>=p_rows THEN RAISE EXCEPTION 'role retention carry budget exhausted' USING ERRCODE='54000'; END IF;
    SELECT generation,new_labels INTO prior_generation,prior_labels FROM ONLY kaname.authority_access_label_dirty_root
      WHERE root_type='iam.role' AND root_id=sid;
    IF prior_generation IS NOT NULL AND prior_labels IS DISTINCT FROM previous->'access_labels' THEN
        RAISE EXCEPTION 'prior role generation differs from held OLD' USING ERRCODE='40001';
    END IF;
    SELECT count(*)::integer,coalesce(jsonb_agg(to_jsonb(f) ORDER BY f.relation COLLATE "C",f.subject COLLATE "C"),'[]')
      INTO fact_count,prior_facts FROM (SELECT object_type,object_id,relation,subject FROM ONLY kaname.authority_access_label_dirty_fact
        WHERE root_type='iam.role' AND root_id=sid AND generation=prior_generation LIMIT p_rows-used_rows) f;
    IF fact_count>=p_rows-used_rows THEN RAISE EXCEPTION 'role retention carry budget exhausted' USING ERRCODE='54000'; END IF;
    IF EXISTS(SELECT FROM jsonb_array_elements(prior_facts) f WHERE (f->>'object_type',f->>'object_id') IS DISTINCT FROM ('iam_role',sid)) THEN
        RETURN NULL;
    END IF;
    used_rows:=used_rows+1+fact_count;used_reads:=used_reads+2;
    work:=used_rows+used_reads+jsonb_array_length(protected_facts)+fact_count;
    IF work>p_work THEN RAISE EXCEPTION 'role retention input work exhausted' USING ERRCODE='54000'; END IF;
    inputs:=kaname._authority_metadata_access_label_retention_inputs_v1(source_index,plan,p_work-work);
    work:=work+(inputs->>'work')::integer;
    packet:=jsonb_build_object('index',source_index,'catalog',catalog,'plan',plan,
        'old',previous,'new',expected,'candidate_facts',protected_facts,'prior_generation',prior_generation,'prior_facts',prior_facts);
    IF octet_length(packet::text)+octet_length(cmd::text)>67108608 THEN
        RAISE EXCEPTION 'role retention private packet too large' USING ERRCODE='54000';
    END IF;
    UPDATE ONLY pg_temp.kaname_authority_sequence_program p SET frozen=cmd||jsonb_build_object('own_label_retention_input',packet)
      WHERE p.singleton AND p.nonce=(program->>'nonce')::uuid AND p.frozen=cmd AND p.decision_at IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'role retention input custody changed' USING ERRCODE='40001'; END IF;
    RETURN inputs||jsonb_build_object('rows',used_rows,'reads',used_reads,'work',work);
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'role retention sources are busy' USING ERRCODE='40001';
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_role_own_retention_verify_v1(p_desired jsonb,p_work integer)
RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $verify$
DECLARE proof jsonb:=kaname.authority_protocol_attestation(); program jsonb:=kaname._authority_sequence_store_v3();
    cmd jsonb:=kaname._authority_role_retention_phase_v1(program,proof);
    packet jsonb:=cmd->'own_label_retention_input'; certificate jsonb; sources jsonb; generation jsonb; work integer;
BEGIN
    IF jsonb_typeof(packet) IS DISTINCT FROM 'object' OR cmd ? 'own_label_generation'
       OR p_work IS NULL OR p_work NOT BETWEEN 1 AND 400000 THEN
        RAISE EXCEPTION 'role retention needs its held verifier input' USING ERRCODE='42501';
    END IF;
    certificate:=kaname._authority_metadata_access_label_retention_certify_v1(
        packet->'index',packet->'catalog',packet->'plan',p_desired,p_work);
    sources:=kaname._authority_resource_object_physical_sources_v2(packet->'index',certificate->'required');
    work:=(certificate->>'work')::integer+(sources->>'work')::integer;
    IF work IS NULL OR work>=p_work THEN RAISE EXCEPTION 'role retention certificate budget exhausted' USING ERRCODE='54000'; END IF;
    generation:=jsonb_build_object('old',packet->'old','new',packet->'new','prior_generation',packet->'prior_generation',
        'candidate_facts',packet->'candidate_facts','prior_facts',packet->'prior_facts','work',p_work-work,
        'retention',jsonb_build_object('certificate',certificate,'sources',sources,
            'physical',jsonb_build_object('members',sources->'members','ledger',sources->'ledger'),
            'folded',jsonb_build_object('facts',sources->'facts')));
    IF octet_length(generation::text)+octet_length((cmd-'own_label_retention_input')::text)>67108608 THEN
        RAISE EXCEPTION 'role retention generation too large' USING ERRCODE='54000';
    END IF;
    UPDATE ONLY pg_temp.kaname_authority_sequence_program p
      SET frozen=(cmd-'own_label_retention_input')||jsonb_build_object('own_label_generation',generation,
          'own_label_retention',(cmd->'own_label_retention')||jsonb_build_object('safe',true))
      WHERE p.singleton AND p.nonce=(program->>'nonce')::uuid AND p.frozen=cmd AND p.decision_at IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'role retention certificate custody changed' USING ERRCODE='40001'; END IF;
    RETURN work;
END;
$verify$;
-- +goose StatementEnd

-- This owner-only apply follows the exact row readback in both Role writers.
-- The worker sees the new Role and only the unsupported facts from the same
-- transaction, while independent active holders keep authorization.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_role_retention_publish_v1(p_program jsonb,p_old jsonb,p_new jsonb,p_at timestamptz)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $publish$
DECLARE proof jsonb:=kaname.authority_protocol_attestation(); cmd jsonb:=p_program->'frozen';
    generation jsonb:=cmd->'own_label_generation'; sid text:=p_new->>'id'; nonce uuid;
    previous_generation uuid; previous_labels jsonb; facts jsonb; affected integer;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF generation IS NULL THEN RETURN; END IF;
    IF p_program->>'nonce' IS DISTINCT FROM proof->>'nonce' OR p_program->>'family' IS DISTINCT FROM 'role'
       OR proof->>'kind' IS DISTINCT FROM 'role' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'full' OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM p_at OR (p_program->>'decision_at')::timestamptz IS DISTINCT FROM p_at
       OR jsonb_typeof(generation) IS DISTINCT FROM 'object' OR cmd#>'{own_label_retention,safe}' IS DISTINCT FROM 'true'::jsonb
       OR generation->'old' IS DISTINCT FROM p_old OR generation->'new' IS DISTINCT FROM p_new
       OR p_old->'access_labels' IS NOT DISTINCT FROM p_new->'access_labels'
       OR NOT EXISTS(SELECT FROM ONLY kaname.roles r WHERE r.id=sid AND to_jsonb(r)=p_new) THEN
        RAISE EXCEPTION 'role retention final receipt differs' USING ERRCODE='42501';
    END IF;
    nonce:=(proof->>'nonce')::uuid;
    SELECT d.generation,d.new_labels INTO previous_generation,previous_labels FROM ONLY kaname.authority_access_label_dirty_root d
      WHERE d.root_type='iam.role' AND d.root_id=sid;
    IF previous_generation IS DISTINCT FROM (generation->>'prior_generation')::uuid
       OR (previous_generation IS NOT NULL AND previous_labels IS DISTINCT FROM p_old->'access_labels') THEN
        RAISE EXCEPTION 'prior role generation changed during write' USING ERRCODE='40001';
    END IF;
    facts:=kaname._authority_metadata_access_label_retained_select_v1(generation,p_at,(generation->>'work')::integer)->'facts';
    IF jsonb_typeof(facts) IS DISTINCT FROM 'array' OR EXISTS(SELECT FROM jsonb_array_elements(facts) f
       WHERE (f->>'object_type',f->>'object_id') IS DISTINCT FROM ('iam_role',sid)) THEN
        RAISE EXCEPTION 'role generation output differs' USING ERRCODE='42501';
    END IF;
    IF previous_generation IS NOT NULL THEN
        DELETE FROM ONLY kaname.authority_access_label_dirty_root d
          WHERE d.root_type='iam.role' AND d.root_id=sid AND d.generation=previous_generation;
        IF NOT FOUND THEN RAISE EXCEPTION 'prior role generation disappeared' USING ERRCODE='40001'; END IF;
    END IF;
    IF facts<>'[]'::jsonb THEN
        INSERT INTO kaname.authority_access_label_dirty_root(root_type,root_id,generation,new_labels)
          VALUES('iam.role',sid,nonce,p_new->'access_labels');
        INSERT INTO kaname.authority_access_label_dirty_fact(root_type,root_id,generation,object_type,object_id,relation,subject)
          SELECT 'iam.role',sid,nonce,f.object_type,f.object_id,f.relation,f.subject
          FROM jsonb_to_recordset(facts) f(object_type text,object_id text,relation text,subject text);
        GET DIAGNOSTICS affected=ROW_COUNT;
        IF affected<>jsonb_array_length(facts) THEN RAISE EXCEPTION 'role dirty fact write incomplete' USING ERRCODE='40001'; END IF;
    END IF;
END;
$publish$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure;grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_role_retention_capture_v1(integer,text,text,integer)'::regprocedure,
        'kaname._authority_role_retention_phase_v1(jsonb,jsonb)'::regprocedure,
        'kaname._authority_role_retention_publish_v1(jsonb,jsonb,jsonb,timestamptz)'::regprocedure,
        'kaname.authority_role_own_retention_prepare_v1(integer,integer,integer)'::regprocedure,
        'kaname.authority_role_own_retention_verify_v1(jsonb,integer)'::regprocedure
    ] LOOP
        FOR grantee IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
            WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
                CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
END;
$private$;
-- +goose StatementEnd

-- These facades require a sealed, finite Role writer for the active session.
GRANT EXECUTE ON FUNCTION kaname.authority_role_own_retention_prepare_v1(integer,integer,integer),
    kaname.authority_role_own_retention_verify_v1(jsonb,integer) TO PUBLIC;

-- +goose StatementBegin
DO $role_storage$
DECLARE item record; fn regprocedure; original text; body text; definition text; marker text; pair jsonb;
BEGIN
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_role_own_label_retention_hold_v1(jsonb,jsonb,integer,integer)','93d8b3c8d2bd8c81af7ee9717af243c0b8f15e92eecf5a9bc94ff65112211002','cfb121c380360d64789d9305ae5feebfa04b60112aa35a71dce0d2b7b58174db',jsonb_build_array(
jsonb_build_array($previous$    IF (p_old->'access_labels'=p_new->'access_labels' AND p_old->'labels'=p_new->'labels')
       OR (p_new->'access_labels' @> (p_old->'access_labels') AND p_new->'labels' @> (p_old->'labels')
           AND p_old->'rules'=p_new->'rules') THEN
        RETURN jsonb_build_object('safe',true,'rows',0,'reads',0);
    END IF;
$previous$,$changed$    IF p_old->'access_labels'=p_new->'access_labels' AND p_old->'labels'=p_new->'labels' THEN
        RETURN jsonb_build_object('safe',true,'rows',0,'reads',0);
    END IF;
    IF p_new->'access_labels' @> (p_old->'access_labels') AND p_new->'labels' @> (p_old->'labels')
       AND p_old->'rules'=p_new->'rules' THEN
        IF p_rows IS NULL OR p_rows NOT BETWEEN 1 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 1 AND 4096 THEN
            RAISE EXCEPTION 'role access label retention budget exhausted' USING ERRCODE='54000';
        END IF;
        IF NOT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.role' AND root_id=sid) THEN
            RETURN jsonb_build_object('safe',true,'rows',1,'reads',1);
        END IF;
    END IF;
$changed$)
)),
        ('_authority_role_own_label_full_update_v1(jsonb,jsonb)','56662ba1337ceda189bd29d1ed556137474b893c8e7e2734523882bb6ca2497a','356f8675c1178649bcfa79d36511ebffeedf8356e32bb413b72bab2530fa9fbd',jsonb_build_array(
jsonb_build_array($previous$    IF actual IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'protected FULL role UPDATE differs from held NEW' USING ERRCODE='40001';
    END IF;
$previous$,$changed$    IF actual IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'protected FULL role UPDATE differs from held NEW' USING ERRCODE='40001';
    END IF;
    PERFORM kaname._authority_role_retention_publish_v1(p_program,previous,actual,at_time);
$changed$)
)),
        ('_authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)','0bc9ef3ec93076437aef60fb74ca94884cb13ceaf89a2e57f4c9f22e612e17de','19e98419896032e7945df5e78380a3c8a0898d1112c5e956345b11626d65dd74',jsonb_build_array(
jsonb_build_array($previous$    IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Gen1 role application differs from reserved root' USING ERRCODE='40001'; END IF;
$previous$,$changed$    IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Gen1 role application differs from reserved root' USING ERRCODE='40001'; END IF;
    IF sealed ? 'own_label_generation' THEN
        PERFORM kaname._authority_role_retention_publish_v1(kaname._authority_sequence_store_v3(),previous,actual,p_at);
    END IF;
$changed$)
)),
        ('authority_access_label_storage_valid_v1()','48f44cd8eadf1007eae45239697420115bec4d556aa17692f3c246459799b28b','16aa3deb3beac2153f40f9b242a5884ef4738fb3cfe0d8a846ace7fb3b7e23c4',jsonb_build_array(
jsonb_build_array($previous$ ('_authority_role_own_label_retention_hold_v1(jsonb,jsonb,integer,integer)','93d8b3c8d2bd8c81af7ee9717af243c0b8f15e92eecf5a9bc94ff65112211002',false,'v'),$previous$,$changed$ ('_authority_role_own_label_retention_hold_v1(jsonb,jsonb,integer,integer)','cfb121c380360d64789d9305ae5feebfa04b60112aa35a71dce0d2b7b58174db',false,'v'),
 ('_authority_role_retention_capture_v1(integer,text,text,integer)','73c2b1820d89c75c8c1dcea5578bff47d588f33acae77fafb9f4d1e38b97e931',false,'v'),
 ('_authority_role_retention_phase_v1(jsonb,jsonb)','590e9e22ce875804be6641d6fe5a183bc7f7d9859f5a432e5c83010d4ae9ab66',false,'v'),
 ('_authority_role_retention_publish_v1(jsonb,jsonb,jsonb,timestamptz)','05692a912b37fa7dd551b756465cbf47a6ab08a589623ab06b8b22aa91eea150',false,'v'),
 ('authority_role_own_retention_prepare_v1(integer,integer,integer)','06cb822a10bc9d0609adda0ad4fbc0a862a7f32826a6f17b98c249310868e293',true,'v'),
 ('authority_role_own_retention_verify_v1(jsonb,integer)','4b2ee6b5679c75062ece27a387f2999f7bdbd528e75aef9ea6c4476689ad4db5',true,'v'),$changed$),
jsonb_build_array($previous$expected.signature='access_labels_valid_v1(jsonb)'$previous$,$changed$expected.signature IN ('access_labels_valid_v1(jsonb)', 'authority_role_own_retention_prepare_v1(integer,integer,integer)', 'authority_role_own_retention_verify_v1(jsonb,integer)')$changed$),
jsonb_build_array($previous$   AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
$previous$,$changed$   AND (expected.signature NOT IN ('authority_role_own_retention_prepare_v1(integer,integer,integer)', 'authority_role_own_retention_verify_v1(jsonb,integer)') OR EXISTS(SELECT FROM aclexplode(p.proacl) a
      WHERE a.grantee=0 AND a.grantor=owner_oid AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
   AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
$changed$),
jsonb_build_array($previous$56662ba1337ceda189bd29d1ed556137474b893c8e7e2734523882bb6ca2497a$previous$,$changed$356f8675c1178649bcfa79d36511ebffeedf8356e32bb413b72bab2530fa9fbd$changed$)
)),
        ('_authority_metadata_user_exports_v1(oid,boolean)','9a0dbb7cc11715ad6c05ee499847f652ede948bb88ed1cc0f367076d6999c536','9709ce90cc251c6b1f4937183af4b442fe87684378074defb8cf4404d12b9010',$edits$[
 [
  "48f44cd8eadf1007eae45239697420115bec4d556aa17692f3c246459799b28b",
  "16aa3deb3beac2153f40f9b242a5884ef4738fb3cfe0d8a846ace7fb3b7e23c4"
 ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','1cb0f2e6f82399fcc2aa4d294f16f11d3dd0a6fb3732d8365ae378ba56570b70','9aebda29a2c2348af52decce151a4df0a9b33abff28751cf304e9ef7ad4ffbe6',$edits$[
 [
  "48f44cd8eadf1007eae45239697420115bec4d556aa17692f3c246459799b28b",
  "16aa3deb3beac2153f40f9b242a5884ef4738fb3cfe0d8a846ace7fb3b7e23c4"
 ]
]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','2c29848ecad3724a4bcfb48e8c643cf2bdd3c63810c471d4998c42f87a4cf53f','1110985bf8517c278cacc780ece159b8c6c1c6e2dd7fa3a935458129db0e03f8',$edits$[
 [
  "9a0dbb7cc11715ad6c05ee499847f652ede948bb88ed1cc0f367076d6999c536",
  "9709ce90cc251c6b1f4937183af4b442fe87684378074defb8cf4404d12b9010"
 ]
]$edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'role access label predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR pair IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,pair->>0,''))<>octet_length(pair->>0) THEN
                RAISE EXCEPTION 'role access label replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,pair->>0,pair->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'role access label body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'role access label installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$role_storage$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $role_storage$
DECLARE item record; fn regprocedure; original text; body text; definition text; marker text; pair jsonb;
BEGIN
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','1110985bf8517c278cacc780ece159b8c6c1c6e2dd7fa3a935458129db0e03f8','2c29848ecad3724a4bcfb48e8c643cf2bdd3c63810c471d4998c42f87a4cf53f',$edits$[
 [
  "9709ce90cc251c6b1f4937183af4b442fe87684378074defb8cf4404d12b9010",
  "9a0dbb7cc11715ad6c05ee499847f652ede948bb88ed1cc0f367076d6999c536"
 ]
]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','9aebda29a2c2348af52decce151a4df0a9b33abff28751cf304e9ef7ad4ffbe6','1cb0f2e6f82399fcc2aa4d294f16f11d3dd0a6fb3732d8365ae378ba56570b70',$edits$[
 [
  "16aa3deb3beac2153f40f9b242a5884ef4738fb3cfe0d8a846ace7fb3b7e23c4",
  "48f44cd8eadf1007eae45239697420115bec4d556aa17692f3c246459799b28b"
 ]
]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','9709ce90cc251c6b1f4937183af4b442fe87684378074defb8cf4404d12b9010','9a0dbb7cc11715ad6c05ee499847f652ede948bb88ed1cc0f367076d6999c536',$edits$[
 [
  "16aa3deb3beac2153f40f9b242a5884ef4738fb3cfe0d8a846ace7fb3b7e23c4",
  "48f44cd8eadf1007eae45239697420115bec4d556aa17692f3c246459799b28b"
 ]
]$edits$::jsonb),
        ('authority_access_label_storage_valid_v1()','16aa3deb3beac2153f40f9b242a5884ef4738fb3cfe0d8a846ace7fb3b7e23c4','48f44cd8eadf1007eae45239697420115bec4d556aa17692f3c246459799b28b',jsonb_build_array(
jsonb_build_array($previous$356f8675c1178649bcfa79d36511ebffeedf8356e32bb413b72bab2530fa9fbd$previous$,$changed$56662ba1337ceda189bd29d1ed556137474b893c8e7e2734523882bb6ca2497a$changed$),
jsonb_build_array($previous$   AND (expected.signature NOT IN ('authority_role_own_retention_prepare_v1(integer,integer,integer)', 'authority_role_own_retention_verify_v1(jsonb,integer)') OR EXISTS(SELECT FROM aclexplode(p.proacl) a
      WHERE a.grantee=0 AND a.grantor=owner_oid AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
   AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
$previous$,$changed$   AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
$changed$),
jsonb_build_array($previous$expected.signature IN ('access_labels_valid_v1(jsonb)', 'authority_role_own_retention_prepare_v1(integer,integer,integer)', 'authority_role_own_retention_verify_v1(jsonb,integer)')$previous$,$changed$expected.signature='access_labels_valid_v1(jsonb)'$changed$),
jsonb_build_array($previous$ ('_authority_role_own_label_retention_hold_v1(jsonb,jsonb,integer,integer)','cfb121c380360d64789d9305ae5feebfa04b60112aa35a71dce0d2b7b58174db',false,'v'),
 ('_authority_role_retention_capture_v1(integer,text,text,integer)','73c2b1820d89c75c8c1dcea5578bff47d588f33acae77fafb9f4d1e38b97e931',false,'v'),
 ('_authority_role_retention_phase_v1(jsonb,jsonb)','590e9e22ce875804be6641d6fe5a183bc7f7d9859f5a432e5c83010d4ae9ab66',false,'v'),
 ('_authority_role_retention_publish_v1(jsonb,jsonb,jsonb,timestamptz)','05692a912b37fa7dd551b756465cbf47a6ab08a589623ab06b8b22aa91eea150',false,'v'),
 ('authority_role_own_retention_prepare_v1(integer,integer,integer)','06cb822a10bc9d0609adda0ad4fbc0a862a7f32826a6f17b98c249310868e293',true,'v'),
 ('authority_role_own_retention_verify_v1(jsonb,integer)','4b2ee6b5679c75062ece27a387f2999f7bdbd528e75aef9ea6c4476689ad4db5',true,'v'),$previous$,$changed$ ('_authority_role_own_label_retention_hold_v1(jsonb,jsonb,integer,integer)','93d8b3c8d2bd8c81af7ee9717af243c0b8f15e92eecf5a9bc94ff65112211002',false,'v'),$changed$)
)),
        ('_authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)','19e98419896032e7945df5e78380a3c8a0898d1112c5e956345b11626d65dd74','0bc9ef3ec93076437aef60fb74ca94884cb13ceaf89a2e57f4c9f22e612e17de',jsonb_build_array(
jsonb_build_array($previous$    IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Gen1 role application differs from reserved root' USING ERRCODE='40001'; END IF;
    IF sealed ? 'own_label_generation' THEN
        PERFORM kaname._authority_role_retention_publish_v1(kaname._authority_sequence_store_v3(),previous,actual,p_at);
    END IF;
$previous$,$changed$    IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Gen1 role application differs from reserved root' USING ERRCODE='40001'; END IF;
$changed$)
)),
        ('_authority_role_own_label_full_update_v1(jsonb,jsonb)','356f8675c1178649bcfa79d36511ebffeedf8356e32bb413b72bab2530fa9fbd','56662ba1337ceda189bd29d1ed556137474b893c8e7e2734523882bb6ca2497a',jsonb_build_array(
jsonb_build_array($previous$    IF actual IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'protected FULL role UPDATE differs from held NEW' USING ERRCODE='40001';
    END IF;
    PERFORM kaname._authority_role_retention_publish_v1(p_program,previous,actual,at_time);
$previous$,$changed$    IF actual IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'protected FULL role UPDATE differs from held NEW' USING ERRCODE='40001';
    END IF;
$changed$)
)),
        ('_authority_role_own_label_retention_hold_v1(jsonb,jsonb,integer,integer)','cfb121c380360d64789d9305ae5feebfa04b60112aa35a71dce0d2b7b58174db','93d8b3c8d2bd8c81af7ee9717af243c0b8f15e92eecf5a9bc94ff65112211002',jsonb_build_array(
jsonb_build_array($previous$    IF p_old->'access_labels'=p_new->'access_labels' AND p_old->'labels'=p_new->'labels' THEN
        RETURN jsonb_build_object('safe',true,'rows',0,'reads',0);
    END IF;
    IF p_new->'access_labels' @> (p_old->'access_labels') AND p_new->'labels' @> (p_old->'labels')
       AND p_old->'rules'=p_new->'rules' THEN
        IF p_rows IS NULL OR p_rows NOT BETWEEN 1 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 1 AND 4096 THEN
            RAISE EXCEPTION 'role access label retention budget exhausted' USING ERRCODE='54000';
        END IF;
        IF NOT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.role' AND root_id=sid) THEN
            RETURN jsonb_build_object('safe',true,'rows',1,'reads',1);
        END IF;
    END IF;
$previous$,$changed$    IF (p_old->'access_labels'=p_new->'access_labels' AND p_old->'labels'=p_new->'labels')
       OR (p_new->'access_labels' @> (p_old->'access_labels') AND p_new->'labels' @> (p_old->'labels')
           AND p_old->'rules'=p_new->'rules') THEN
        RETURN jsonb_build_object('safe',true,'rows',0,'reads',0);
    END IF;
$changed$)
))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'role access label predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR pair IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,pair->>0,''))<>octet_length(pair->>0) THEN
                RAISE EXCEPTION 'role access label replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,pair->>0,pair->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'role access label body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'role access label installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'role access label installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$role_storage$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_role_own_retention_verify_v1(jsonb,integer);
DROP FUNCTION kaname.authority_role_own_retention_prepare_v1(integer,integer,integer);
DROP FUNCTION kaname._authority_role_retention_publish_v1(jsonb,jsonb,jsonb,timestamptz);
DROP FUNCTION kaname._authority_role_retention_phase_v1(jsonb,jsonb);
DROP FUNCTION kaname._authority_role_retention_capture_v1(integer,text,text,integer);
