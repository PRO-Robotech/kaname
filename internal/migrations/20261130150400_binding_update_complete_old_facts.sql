-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_metadata_binding_old_plan_v1(
 p_index jsonb,p_catalog jsonb,p_bindings text[],p_partition jsonb,p_work integer
) RETURNS jsonb LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $old_plan$
DECLARE
 binding_id text; carrier jsonb; source jsonb; member jsonb; coordinate text;
 graph jsonb; ancestry jsonb; entry record; work integer:=0;
 bindings jsonb:='{}'; coordinates jsonb:='{}'; members jsonb:='{}'; required jsonb:='{}';
BEGIN
 IF jsonb_typeof(p_partition->'affected') IS DISTINCT FROM 'object'
  OR p_bindings IS NULL OR cardinality(p_bindings)>4096
  OR p_work IS NULL OR p_work NOT BETWEEN 0 AND 400000 THEN
  RAISE EXCEPTION 'binding retention OLD member plan incomplete' USING ERRCODE='42501';
 END IF;
 -- The full held member predicate belongs to the carrier, even when its
 -- emitted ledger is empty. Seed OLD coordinates from ACTIVE members.
 FOREACH binding_id IN ARRAY p_bindings LOOP
  carrier:=kaname._authority_resource_require_capture_v2(p_index,8,'binding',binding_id);
  source:=kaname._authority_resource_require_capture_v2(p_index,10,'binding',binding_id);
  work:=work+1+jsonb_array_length(source->'states');
  IF work>p_work THEN
   RAISE EXCEPTION 'binding retention OLD member work exhausted' USING ERRCODE='54000';
  END IF;
  FOR member IN SELECT value->2 FROM jsonb_array_elements(source->'states')
   WHERE value#>>'{2,verification_status}'='ACTIVE'
  LOOP
   graph:=p_partition->'affected'->(jsonb_build_array(member->>'object_type',member->>'object_id')::text)->'graph';
   IF graph IS NULL THEN CONTINUE; END IF;
   IF member->>'binding_id' IS DISTINCT FROM binding_id
    OR member->>'role_id' IS DISTINCT FROM carrier#>>'{states,0,2,role_id}'
    OR coalesce(member->>'role_id','')='' OR coalesce(member->>'rule_fp','')=''
    OR graph->>'object_type' IS DISTINCT FROM member->>'object_type'
    OR graph->>'object_id' IS DISTINCT FROM member->>'object_id'
    OR graph->'present' IS DISTINCT FROM 'true'::jsonb THEN
    RAISE EXCEPTION 'binding retention OLD member identity differs' USING ERRCODE='42501';
   END IF;
   coordinate:=jsonb_build_array(binding_id,member->>'object_type',member->>'object_id')::text;
   bindings:=bindings||jsonb_build_object(binding_id,true);
   coordinates:=coordinates||jsonb_build_object(coordinate,graph);
   members:=members||jsonb_build_object(jsonb_build_array(
    binding_id,member->>'object_type',member->>'object_id',member->>'rule_fp')::text,true);
  END LOOP;
 END LOOP;
 IF (SELECT count(*) FROM jsonb_object_keys(coordinates))>4096 THEN
  RAISE EXCEPTION 'binding retention OLD coordinates exhausted' USING ERRCODE='54000';
 END IF;
 FOR entry IN SELECT key,value FROM jsonb_each(coordinates) LOOP
  ancestry:=kaname._authority_resource_ancestor_graph_v2(p_index,p_catalog,entry.value);
  required:=required||(entry.value->'required')||(ancestry->'required');
  coordinates:=jsonb_set(coordinates,ARRAY[entry.key],entry.value||jsonb_build_object('ancestors',ancestry->'ancestors'));
  work:=work+1+jsonb_array_length(ancestry->'ancestors');
  IF work>p_work THEN
   RAISE EXCEPTION 'binding retention OLD projection work exhausted' USING ERRCODE='54000';
  END IF;
 END LOOP;
 RETURN jsonb_build_object('required',required,'graphs','{}'::jsonb,'bindings',bindings,
  'coordinates',coordinates,'members',members,'work',work);
END;
$old_plan$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_metadata_binding_fold_old_v1(
 p_index jsonb,p_members jsonb,p_verified jsonb,p_ledger_outputs jsonb,p_work integer
) RETURNS jsonb LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $fold_old$
DECLARE
 carrier record; output record; member jsonb; tuple_row jsonb; ref text; typ text; identifier text;
 object_key text; subject text; rel text; source jsonb; fact jsonb; fact_key text;
 objects jsonb:='{}'; candidates jsonb:='{}'; actual jsonb:='{}'; ledger_facts jsonb:='{}';
 work integer:=0; all_objects jsonb; all_facts jsonb; uncovered jsonb;
BEGIN
 IF jsonb_typeof(p_members) IS DISTINCT FROM 'object'
  OR jsonb_typeof(p_verified->'bindings') IS DISTINCT FROM 'object'
  OR jsonb_typeof(p_ledger_outputs->'objects') IS DISTINCT FROM 'array'
  OR jsonb_typeof(p_ledger_outputs->'facts') IS DISTINCT FROM 'array'
  OR p_work IS NULL OR p_work NOT BETWEEN 0 AND 400000 THEN
  RAISE EXCEPTION 'binding retention OLD folded input incomplete' USING ERRCODE='42501';
 END IF;
 FOR carrier IN SELECT key,value FROM jsonb_each(p_verified->'bindings') LOOP
  work:=work+1;
  FOR member IN SELECT value FROM jsonb_array_elements(carrier.value->'desired') LOOP
   work:=work+1;
   IF work>p_work THEN
    RAISE EXCEPTION 'binding retention OLD member fold exhausted' USING ERRCODE='54000';
   END IF;
   IF member->>'Status' IS DISTINCT FROM 'ACTIVE' OR NOT p_members ? jsonb_build_array(
    carrier.key,member->>'ObjectType',member->>'ObjectID',member->>'RuleFP')::text THEN CONTINUE; END IF;
   FOR tuple_row IN SELECT value FROM jsonb_array_elements(member->'Tuples') LOOP
    work:=work+1;
    IF work>p_work THEN
     RAISE EXCEPTION 'binding retention OLD tuple fold exhausted' USING ERRCODE='54000';
    END IF;
    ref:=tuple_row->>'Object';
    typ:=split_part(ref,':',1);identifier:=split_part(ref,':',2);
    subject:=tuple_row->>'User';rel:=tuple_row->>'Relation';
    IF coalesce(typ,'')='' OR typ LIKE '%.%' OR coalesce(identifier,'')=''
     OR ref IS DISTINCT FROM typ||':'||identifier OR coalesce(subject,'')='' OR coalesce(rel,'')='' THEN
     RAISE EXCEPTION 'binding retention OLD tuple coordinate invalid' USING ERRCODE='42501';
    END IF;
    object_key:=jsonb_build_array(typ,identifier)::text;
    objects:=objects||jsonb_build_object(object_key,jsonb_build_array(typ,identifier));
    candidates:=candidates||jsonb_build_object(jsonb_build_array(typ,identifier,rel,subject)::text,true);
    IF subject='user:*' THEN
     candidates:=candidates||jsonb_build_object(jsonb_build_array(typ,identifier,rel,'system_class:authenticated')::text,true);
    END IF;
   END LOOP;
  END LOOP;
 END LOOP;
 IF (SELECT count(*) FROM jsonb_object_keys(objects))>4096 THEN
  RAISE EXCEPTION 'binding retention OLD tuple objects exhausted' USING ERRCODE='54000';
 END IF;
 -- Read the complete held fact predicate of each actual Tuple.Object.
 -- A secondary output without a held predicate cannot establish absence.
 FOR output IN SELECT o.key,o.value FROM jsonb_each(objects) o LOOP
  typ:=output.value->>0;identifier:=output.value->>1;
  source:=kaname._authority_resource_require_capture_v2(p_index,6,typ,identifier);
  work:=work+1+jsonb_array_length(source->'states');
  IF work>p_work THEN
   RAISE EXCEPTION 'binding retention OLD fact fold exhausted' USING ERRCODE='54000';
  END IF;
  FOR fact IN SELECT value->2 FROM jsonb_array_elements(source->'states') LOOP
   subject:=fact->>'subject';rel:=fact->>'relation';
   IF fact->>'object_type' IS DISTINCT FROM typ OR fact->>'object_id' IS DISTINCT FROM identifier
    OR coalesce(subject,'')='' OR coalesce(rel,'')='' THEN
    RAISE EXCEPTION 'binding retention OLD fact predicate differs' USING ERRCODE='42501';
   END IF;
   fact_key:=jsonb_build_array(typ,identifier,rel,subject)::text;
   IF candidates ? fact_key THEN
    IF actual ? fact_key THEN RAISE EXCEPTION 'binding retention OLD fact repeated' USING ERRCODE='42501'; END IF;
    actual:=actual||jsonb_build_object(fact_key,jsonb_build_object(
     'object_type',typ,'object_id',identifier,'relation',rel,'subject',subject));
   END IF;
  END LOOP;
 END LOOP;
 SELECT coalesce(jsonb_object_agg(jsonb_build_array(f->>'object_type',f->>'object_id',f->>'relation',f->>'subject')::text,f),'{}')
 INTO ledger_facts FROM jsonb_array_elements(p_ledger_outputs->'facts') f;
 SELECT
  coalesce(jsonb_agg(f.value ORDER BY f.key COLLATE "C"),'[]'),
  coalesce(jsonb_agg(f.value ORDER BY f.key COLLATE "C") FILTER (WHERE NOT ledger_facts ? f.key),'[]')
 INTO all_facts,uncovered FROM jsonb_each(actual||ledger_facts) f;
 SELECT coalesce(jsonb_agg(o ORDER BY o::text COLLATE "C"),'[]') INTO all_objects FROM (
  SELECT value AS o FROM jsonb_array_elements(p_ledger_outputs->'objects')
  UNION SELECT jsonb_build_object('object_type',value->>'object_type','object_id',value->>'object_id')
   FROM jsonb_each(actual)
 ) q;
 work:=work+jsonb_array_length(all_facts)+jsonb_array_length(all_objects)
  +jsonb_array_length(p_ledger_outputs->'objects')+jsonb_array_length(p_ledger_outputs->'facts');
 IF work>p_work OR jsonb_array_length(all_objects)>4096 THEN
  RAISE EXCEPTION 'binding retention OLD folded union exhausted' USING ERRCODE='54000';
 END IF;
 RETURN p_ledger_outputs||jsonb_build_object('objects',all_objects,'facts',all_facts,'uncovered',uncovered,'fold_work',work);
END;
$fold_old$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_metadata_binding_old_coverage_v1(
 p_uncovered jsonb,p_affected jsonb,p_carriers jsonb,p_certificate jsonb,p_sources jsonb,
 p_at timestamptz,p_work integer
) RETURNS integer LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $old_coverage$
DECLARE
 entry record; binding jsonb; desired jsonb; independent jsonb:='{}'; proof jsonb; work integer:=0;
BEGIN
 IF jsonb_typeof(p_uncovered) IS DISTINCT FROM 'array'
  OR jsonb_typeof(p_affected) IS DISTINCT FROM 'object'
  OR jsonb_typeof(p_carriers) IS DISTINCT FROM 'object'
  OR p_work IS NULL OR p_work NOT BETWEEN 0 AND 400000 THEN
  RAISE EXCEPTION 'binding retention OLD coverage input incomplete' USING ERRCODE='42501';
 END IF;
 IF p_uncovered='[]'::jsonb THEN RETURN 0; END IF;
 -- A fact missing from the affected ledger may stand on its own only with
 -- a held source outside the change. The existing verifier requires an
 -- active physical member plus the exact ledger row for binding holders.
 FOR entry IN SELECT key,value FROM jsonb_each(p_certificate->'bindings') LOOP
  binding:=entry.value;
  work:=work+1+jsonb_array_length(binding->'desired');
  IF work>p_work THEN
   RAISE EXCEPTION 'binding retention OLD independent holder work exhausted' USING ERRCODE='54000';
  END IF;
  IF p_carriers ? entry.key THEN
   SELECT coalesce(jsonb_agg(d),'[]'::jsonb) INTO desired
   FROM jsonb_array_elements(binding->'desired') d
   WHERE NOT p_affected ? jsonb_build_array(d->>'ObjectType',d->>'ObjectID')::text;
   binding:=jsonb_set(binding,'{desired}',desired);
  END IF;
  independent:=independent||jsonb_build_object(entry.key,binding);
 END LOOP;
 proof:=kaname._authority_access_label_retained_facts_v1(
  p_uncovered,jsonb_set(p_certificate,'{bindings}',independent),p_sources,
  jsonb_build_object('members',p_sources->'members','ledger',p_sources->'ledger'),
  jsonb_build_object('facts',p_sources->'facts'),p_at,p_work-work);
 IF proof->'pending' IS DISTINCT FROM '[]'::jsonb OR proof->'absent' IS DISTINCT FROM '{}'::jsonb THEN
  RAISE EXCEPTION 'binding retention OLD fact lacks held ledger or independent holder' USING ERRCODE='42501';
 END IF;
 RETURN work+(proof->>'work')::integer;
END;
$old_coverage$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_metadata_binding_retention_next_v1(
 p_session jsonb,p_payload jsonb,p_actor_type text,p_actor_id text,p_work integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $retention_next$
DECLARE
 packet jsonb; certificate jsonb; old_outputs jsonb; plan jsonb; inputs jsonb; work integer:=1;
BEGIN
 packet:=p_session->'retention';
 IF packet->>'stage' IS DISTINCT FROM 'old'
  OR jsonb_typeof(p_payload) IS DISTINCT FROM 'object'
  OR p_payload-'old_desired'<>'{}'::jsonb OR jsonb_typeof(p_payload->'old_desired') IS DISTINCT FROM 'object'
  OR packet->'update_question' IS DISTINCT FROM jsonb_build_object(
   'subject',p_actor_type||':'||p_actor_id,'relation','v_update','object_type','iam_access_binding','object_id',packet->>'root_id') THEN
  RAISE EXCEPTION 'binding retention OLD proposal or owner stage differs' USING ERRCODE='42501';
 END IF;
 certificate:=kaname._authority_metadata_access_label_retention_certify_v1(
  packet->'source_index',packet->'catalog',packet->'old_plan',p_payload->'old_desired',p_work-work);
 work:=work+(certificate->>'work')::integer;
 old_outputs:=kaname._authority_metadata_binding_fold_old_v1(
  packet->'source_index',packet#>'{old_plan,members}',certificate,packet->'old_outputs',p_work-work);
 work:=work+(old_outputs->>'fold_work')::integer;
 plan:=kaname._authority_metadata_binding_retention_plan_v1(
  packet->'source_index',packet->'catalog',p_session#>'{discovery,outputs}',old_outputs,
  packet->>'root_type',packet->'old_row',packet->'new_row',p_work-work);
 work:=work+(plan->>'work')::integer;
 inputs:=kaname._authority_metadata_access_label_retention_inputs_v1(packet->'source_index',plan,p_work-work);
 work:=work+(inputs->>'work')::integer;
 IF work IS NULL OR work NOT BETWEEN 1 AND p_work THEN
  RAISE EXCEPTION 'binding retention NEW input work exhausted' USING ERRCODE='54000';
 END IF;
 packet:=(packet-ARRAY['old_plan','old_outputs'])||jsonb_build_object(
  'stage','new','plan',plan,'candidate_facts',old_outputs->'facts','uncovered',old_outputs->'uncovered');
 IF octet_length(packet::text)>67108864 THEN
  RAISE EXCEPTION 'binding retention private packet too large' USING ERRCODE='54000';
 END IF;
 UPDATE ONLY pg_temp.kaname_authority_binding_metadata_discovery d
 SET prepared=jsonb_set(d.prepared,'{retention}',packet)
 WHERE d.singleton AND d.prepared=p_session;
 IF NOT FOUND THEN RAISE EXCEPTION 'binding retention owner custody changed' USING ERRCODE='42501'; END IF;
 RETURN inputs||jsonb_build_object('rows',1,'reads',1,'work',work);
END;
$retention_next$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE fn regprocedure; recipient record;
BEGIN
 FOREACH fn IN ARRAY ARRAY[
  'kaname._authority_metadata_binding_old_plan_v1(jsonb,jsonb,text[],jsonb,integer)'::regprocedure,
  'kaname._authority_metadata_binding_fold_old_v1(jsonb,jsonb,jsonb,jsonb,integer)'::regprocedure,
  'kaname._authority_metadata_binding_old_coverage_v1(jsonb,jsonb,jsonb,jsonb,jsonb,timestamptz,integer)'::regprocedure,
  'kaname._authority_metadata_binding_retention_next_v1(jsonb,jsonb,text,text,integer)'::regprocedure
 ] LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',fn);
  FOR recipient IN SELECT r.rolname FROM pg_catalog.pg_proc p
   CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a
   JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
   WHERE p.oid=fn AND a.grantee<>p.proowner
  LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',fn,recipient.rolname);
  END LOOP;
 END LOOP;
END;
$private$;
-- +goose StatementEnd

-- Signed predecessor transitions follow below.
-- +goose StatementBegin
DO $binding_old_facts_catalog$
DECLARE item record; fn regprocedure; original text; definition text; body text; edit jsonb; needle text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('_authority_metadata_binding_retention_prepare_v1(jsonb,boolean,text,text,integer,integer,integer)','4a37bfc783202b2c57361b0065e4e965c2188a1ebd1d1f47dd01a20092974ed6','1118cf8d29aea40c34e6b1dccab3ee48fb2cf3bfc6fd9486d5344a41de93597c',jsonb_build_array(
  jsonb_build_array($previous$    IF session_state ? 'retention' OR session_state#>>'{root,root_coordinate,0}' IS DISTINCT FROM 'iam.accessBinding' THEN
        RAISE EXCEPTION 'binding retention is already prepared or root differs' USING ERRCODE='42501';
    END IF;$previous$,$changed$    IF session_state#>>'{root,root_coordinate,0}' IS DISTINCT FROM 'iam.accessBinding' THEN
        RAISE EXCEPTION 'binding retention root differs' USING ERRCODE='42501';
    END IF;
    IF session_state ? 'retention' THEN
        RETURN kaname._authority_metadata_binding_retention_next_v1(
            session_state,p_patch,p_actor_type,p_actor_id,p_work);
    END IF;$changed$),
  jsonb_build_array($previous$    plan:=kaname._authority_metadata_binding_retention_plan_v1(
        source_index,catalog,session_state#>'{discovery,outputs}',old_outputs,'iam.accessBinding',old_row,new_row,p_work-used_work);$previous$,$changed$    plan:=kaname._authority_metadata_binding_old_plan_v1(
        source_index,catalog,holders,old_outputs->'partition',p_work-used_work);$changed$),
  jsonb_build_array($previous$        'source_index',source_index,'catalog',catalog,'plan',plan,
        'partition_required',old_outputs#>'{partition,required}','candidate_facts',old_outputs->'facts',$previous$,$changed$        'source_index',source_index,'catalog',catalog,'stage','old','old_plan',plan,
        'old_outputs',old_outputs-ARRAY['old_root','partition','old_fact_states','old_ledger_states'],
        'partition_required',old_outputs#>'{partition,required}',
        'affected',(SELECT coalesce(jsonb_object_agg(key,true),'{}') FROM jsonb_object_keys(old_outputs#>'{partition,affected}') key),
        'carriers',(SELECT coalesce(jsonb_object_agg(id,true),'{}') FROM unnest(holders) id),$changed$))),
 ('_authority_metadata_binding_retention_compile_v1(jsonb,integer)','a0e06f8293409eba482f7beab4f94d58c9e2ee5c7261727a78e18ab40a83037a','db39575320729b2f277905534f602480bbd11af25270000e352eedaed6aed41e',jsonb_build_array(
  jsonb_build_array($previous$    IF jsonb_typeof(packet) IS DISTINCT FROM 'object'
        OR session_state$previous$,$changed$    IF jsonb_typeof(packet) IS DISTINCT FROM 'object' OR packet->>'stage' IS DISTINCT FROM 'new'
        OR jsonb_typeof(packet->'uncovered') IS DISTINCT FROM 'array'
        OR session_state$changed$),
  jsonb_build_array($previous$    RETURN jsonb_build_object(
        'receipt',$previous$,$changed$    used_work:=used_work+kaname._authority_metadata_binding_old_coverage_v1(
        packet->'uncovered',packet->'affected',packet->'carriers',
        certificate,physical_sources,statement_timestamp(),p_work-used_work);
    RETURN jsonb_build_object(
        'receipt',$changed$))),
 ('authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)','73b789fa79f71f69c2a3e9473a7b3344600a9d00035322f450858cee9890a3b4','aa1dfbdc12b5f49e02510254a0a33e6f0bd38187c277286803fec811024bbd08',jsonb_build_array(
  jsonb_build_array($previous$        PERFORM kaname.authority_grant_mutation_preflight('binding');
        PERFORM pg_advisory_xact_lock(hashtext(binding_id));$previous$,$changed$        IF NOT (prepared ? 'retention') THEN
            PERFORM kaname.authority_grant_mutation_preflight('binding');
            PERFORM pg_advisory_xact_lock(hashtext(binding_id));
        END IF;$changed$),
  jsonb_build_array($previous$        reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        IF EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox o WHERE o.id=reconcile_id) THEN
            RAISE EXCEPTION 'protected binding reconcile slot occupied' USING ERRCODE='40001';
        END IF;
        result:=kaname.authority_binding_update_labels_reserve_v1(p_payload,p_actor_type,p_actor_id,p_rows-5,p_reads-7,p_work-4);$previous$,$changed$        result:=kaname.authority_binding_update_labels_reserve_v1(p_payload,p_actor_type,p_actor_id,p_rows-5,p_reads-7,p_work-4);
        reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        IF EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox o WHERE o.id=reconcile_id) THEN
            RAISE EXCEPTION 'protected binding reconcile slot occupied' USING ERRCODE='40001';
        END IF;$changed$))),
 ('_authority_crud_storage_v3()','55024b5570e07d552e2e178127608ddcf4fba7fdd8b0b42dc08265c9fa474cc9','ce9b3104605a8080c139c0e941008bd2da7a0c68aa4227b4ac7b1402409764f7',jsonb_build_array(
  jsonb_build_array($previous$ ('_authority_metadata_binding_retention_prepare_v1(jsonb,boolean,text,text,integer,integer,integer)','4a37bfc783202b2c57361b0065e4e965c2188a1ebd1d1f47dd01a20092974ed6',false,'v',true,'private'),$previous$,$changed$ ('_authority_metadata_binding_retention_prepare_v1(jsonb,boolean,text,text,integer,integer,integer)','1118cf8d29aea40c34e6b1dccab3ee48fb2cf3bfc6fd9486d5344a41de93597c',false,'v',true,'private'),$changed$),
  jsonb_build_array($previous$ ('_authority_metadata_binding_retention_compile_v1(jsonb,integer)','a0e06f8293409eba482f7beab4f94d58c9e2ee5c7261727a78e18ab40a83037a',false,'v',true,'private'),$previous$,$changed$ ('_authority_metadata_binding_retention_compile_v1(jsonb,integer)','db39575320729b2f277905534f602480bbd11af25270000e352eedaed6aed41e',false,'v',true,'private'),$changed$),
  jsonb_build_array($previous$ ('authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)','73b789fa79f71f69c2a3e9473a7b3344600a9d00035322f450858cee9890a3b4',true,'v',true,'role_login'),$previous$,$changed$ ('authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)','aa1dfbdc12b5f49e02510254a0a33e6f0bd38187c277286803fec811024bbd08',true,'v',true,'role_login'),
 ('_authority_metadata_binding_old_plan_v1(jsonb,jsonb,text[],jsonb,integer)','832ed5fb141578f27509074e2adbbc3959ed9767435c77c69084ba3b029d7c5a',false,'i',true,'private'),
 ('_authority_metadata_binding_fold_old_v1(jsonb,jsonb,jsonb,jsonb,integer)','921c698c37fd17d1352793068207d8bc6760f5f5f87d1036e7952ec192e3e85b',false,'i',true,'private'),
 ('_authority_metadata_binding_old_coverage_v1(jsonb,jsonb,jsonb,jsonb,jsonb,timestamptz,integer)','958e9d8eb89183040bb1bdde19f205687559d13cb0e409b38761681745fa47bb',false,'i',true,'private'),
 ('_authority_metadata_binding_retention_next_v1(jsonb,jsonb,text,text,integer)','01ba7df7e6d588edece8518aa4d83eaf1f0e7417bda086725b0f07e702c781e2',false,'v',true,'private'),$changed$))),
 ('_authority_full_contract_storage_v3()','d96e1fb3913e0b6f8da3e74500ff635aae21d566ba6872d240ce228dc5003be0','1f8a14f5b5ef00055838d1e5c9317efab0175a18acc199f4f9f423016c4de62a',jsonb_build_array(
  jsonb_build_array($previous$55024b5570e07d552e2e178127608ddcf4fba7fdd8b0b42dc08265c9fa474cc9$previous$,$changed$ce9b3104605a8080c139c0e941008bd2da7a0c68aa4227b4ac7b1402409764f7$changed$))),
 ('authority_metadata_service_account_access_label_ready_v1()','87a4a3cfc0e8808974f01c188b0de99fcb9fcb53f46c7336f55bee0f73e0595e','ac0cf6f6fccfad0addafff2fe32c04b5ab42c798218e1ba3919d23ad6a6c59df',jsonb_build_array(
  jsonb_build_array($previous$55024b5570e07d552e2e178127608ddcf4fba7fdd8b0b42dc08265c9fa474cc9$previous$,$changed$ce9b3104605a8080c139c0e941008bd2da7a0c68aa4227b4ac7b1402409764f7$changed$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)','e10ccf8fd1003e191b239dd422039badec6d983ea54a6f4288ff363b2394841d','94b75fb86fc5e088e779d90438a3d36fde6cd54d7443d63267d554cc2f3011fa',jsonb_build_array(
  jsonb_build_array($previous$d96e1fb3913e0b6f8da3e74500ff635aae21d566ba6872d240ce228dc5003be0$previous$,$changed$1f8a14f5b5ef00055838d1e5c9317efab0175a18acc199f4f9f423016c4de62a$changed$))),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)','e1f668547c9de9bb392bdaeb5118d4df8ce0120064b68605c479b21ca3fb199c','2d4492e369f8aef79a04fcf529041b8d6944e9a1abd71e0e4d64b24ffef0de2e',jsonb_build_array(
  jsonb_build_array($previous$e10ccf8fd1003e191b239dd422039badec6d983ea54a6f4288ff363b2394841d$previous$,$changed$94b75fb86fc5e088e779d90438a3d36fde6cd54d7443d63267d554cc2f3011fa$changed$)))
 ) AS patches(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'binding OLD coverage predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'binding OLD coverage patch differs for %',fn USING ERRCODE='55000';
   END IF;
   body:=replace(body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'binding OLD coverage body differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,original,body);
 END LOOP;
END;
$binding_old_facts_catalog$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $binding_old_facts_catalog$
DECLARE item record; fn regprocedure; original text; definition text; body text; edit jsonb; needle text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)','2d4492e369f8aef79a04fcf529041b8d6944e9a1abd71e0e4d64b24ffef0de2e','e1f668547c9de9bb392bdaeb5118d4df8ce0120064b68605c479b21ca3fb199c',jsonb_build_array(
  jsonb_build_array($previous$94b75fb86fc5e088e779d90438a3d36fde6cd54d7443d63267d554cc2f3011fa$previous$,$changed$e10ccf8fd1003e191b239dd422039badec6d983ea54a6f4288ff363b2394841d$changed$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)','94b75fb86fc5e088e779d90438a3d36fde6cd54d7443d63267d554cc2f3011fa','e10ccf8fd1003e191b239dd422039badec6d983ea54a6f4288ff363b2394841d',jsonb_build_array(
  jsonb_build_array($previous$1f8a14f5b5ef00055838d1e5c9317efab0175a18acc199f4f9f423016c4de62a$previous$,$changed$d96e1fb3913e0b6f8da3e74500ff635aae21d566ba6872d240ce228dc5003be0$changed$))),
 ('authority_metadata_service_account_access_label_ready_v1()','ac0cf6f6fccfad0addafff2fe32c04b5ab42c798218e1ba3919d23ad6a6c59df','87a4a3cfc0e8808974f01c188b0de99fcb9fcb53f46c7336f55bee0f73e0595e',jsonb_build_array(
  jsonb_build_array($previous$ce9b3104605a8080c139c0e941008bd2da7a0c68aa4227b4ac7b1402409764f7$previous$,$changed$55024b5570e07d552e2e178127608ddcf4fba7fdd8b0b42dc08265c9fa474cc9$changed$))),
 ('_authority_full_contract_storage_v3()','1f8a14f5b5ef00055838d1e5c9317efab0175a18acc199f4f9f423016c4de62a','d96e1fb3913e0b6f8da3e74500ff635aae21d566ba6872d240ce228dc5003be0',jsonb_build_array(
  jsonb_build_array($previous$ce9b3104605a8080c139c0e941008bd2da7a0c68aa4227b4ac7b1402409764f7$previous$,$changed$55024b5570e07d552e2e178127608ddcf4fba7fdd8b0b42dc08265c9fa474cc9$changed$))),
 ('_authority_crud_storage_v3()','ce9b3104605a8080c139c0e941008bd2da7a0c68aa4227b4ac7b1402409764f7','55024b5570e07d552e2e178127608ddcf4fba7fdd8b0b42dc08265c9fa474cc9',jsonb_build_array(
  jsonb_build_array($previous$ ('authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)','aa1dfbdc12b5f49e02510254a0a33e6f0bd38187c277286803fec811024bbd08',true,'v',true,'role_login'),
 ('_authority_metadata_binding_old_plan_v1(jsonb,jsonb,text[],jsonb,integer)','832ed5fb141578f27509074e2adbbc3959ed9767435c77c69084ba3b029d7c5a',false,'i',true,'private'),
 ('_authority_metadata_binding_fold_old_v1(jsonb,jsonb,jsonb,jsonb,integer)','921c698c37fd17d1352793068207d8bc6760f5f5f87d1036e7952ec192e3e85b',false,'i',true,'private'),
 ('_authority_metadata_binding_old_coverage_v1(jsonb,jsonb,jsonb,jsonb,jsonb,timestamptz,integer)','958e9d8eb89183040bb1bdde19f205687559d13cb0e409b38761681745fa47bb',false,'i',true,'private'),
 ('_authority_metadata_binding_retention_next_v1(jsonb,jsonb,text,text,integer)','01ba7df7e6d588edece8518aa4d83eaf1f0e7417bda086725b0f07e702c781e2',false,'v',true,'private'),$previous$,$changed$ ('authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)','73b789fa79f71f69c2a3e9473a7b3344600a9d00035322f450858cee9890a3b4',true,'v',true,'role_login'),$changed$),
  jsonb_build_array($previous$ ('_authority_metadata_binding_retention_compile_v1(jsonb,integer)','db39575320729b2f277905534f602480bbd11af25270000e352eedaed6aed41e',false,'v',true,'private'),$previous$,$changed$ ('_authority_metadata_binding_retention_compile_v1(jsonb,integer)','a0e06f8293409eba482f7beab4f94d58c9e2ee5c7261727a78e18ab40a83037a',false,'v',true,'private'),$changed$),
  jsonb_build_array($previous$ ('_authority_metadata_binding_retention_prepare_v1(jsonb,boolean,text,text,integer,integer,integer)','1118cf8d29aea40c34e6b1dccab3ee48fb2cf3bfc6fd9486d5344a41de93597c',false,'v',true,'private'),$previous$,$changed$ ('_authority_metadata_binding_retention_prepare_v1(jsonb,boolean,text,text,integer,integer,integer)','4a37bfc783202b2c57361b0065e4e965c2188a1ebd1d1f47dd01a20092974ed6',false,'v',true,'private'),$changed$))),
 ('authority_binding_gen1_protected_phase_v1(text,jsonb,text,text,integer,integer,integer)','aa1dfbdc12b5f49e02510254a0a33e6f0bd38187c277286803fec811024bbd08','73b789fa79f71f69c2a3e9473a7b3344600a9d00035322f450858cee9890a3b4',jsonb_build_array(
  jsonb_build_array($previous$        result:=kaname.authority_binding_update_labels_reserve_v1(p_payload,p_actor_type,p_actor_id,p_rows-5,p_reads-7,p_work-4);
        reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        IF EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox o WHERE o.id=reconcile_id) THEN
            RAISE EXCEPTION 'protected binding reconcile slot occupied' USING ERRCODE='40001';
        END IF;$previous$,$changed$        reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        IF EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox o WHERE o.id=reconcile_id) THEN
            RAISE EXCEPTION 'protected binding reconcile slot occupied' USING ERRCODE='40001';
        END IF;
        result:=kaname.authority_binding_update_labels_reserve_v1(p_payload,p_actor_type,p_actor_id,p_rows-5,p_reads-7,p_work-4);$changed$),
  jsonb_build_array($previous$        IF NOT (prepared ? 'retention') THEN
            PERFORM kaname.authority_grant_mutation_preflight('binding');
            PERFORM pg_advisory_xact_lock(hashtext(binding_id));
        END IF;$previous$,$changed$        PERFORM kaname.authority_grant_mutation_preflight('binding');
        PERFORM pg_advisory_xact_lock(hashtext(binding_id));$changed$))),
 ('_authority_metadata_binding_retention_compile_v1(jsonb,integer)','db39575320729b2f277905534f602480bbd11af25270000e352eedaed6aed41e','a0e06f8293409eba482f7beab4f94d58c9e2ee5c7261727a78e18ab40a83037a',jsonb_build_array(
  jsonb_build_array($previous$    used_work:=used_work+kaname._authority_metadata_binding_old_coverage_v1(
        packet->'uncovered',packet->'affected',packet->'carriers',
        certificate,physical_sources,statement_timestamp(),p_work-used_work);
    RETURN jsonb_build_object(
        'receipt',$previous$,$changed$    RETURN jsonb_build_object(
        'receipt',$changed$),
  jsonb_build_array($previous$    IF jsonb_typeof(packet) IS DISTINCT FROM 'object' OR packet->>'stage' IS DISTINCT FROM 'new'
        OR jsonb_typeof(packet->'uncovered') IS DISTINCT FROM 'array'
        OR session_state$previous$,$changed$    IF jsonb_typeof(packet) IS DISTINCT FROM 'object'
        OR session_state$changed$))),
 ('_authority_metadata_binding_retention_prepare_v1(jsonb,boolean,text,text,integer,integer,integer)','1118cf8d29aea40c34e6b1dccab3ee48fb2cf3bfc6fd9486d5344a41de93597c','4a37bfc783202b2c57361b0065e4e965c2188a1ebd1d1f47dd01a20092974ed6',jsonb_build_array(
  jsonb_build_array($previous$        'source_index',source_index,'catalog',catalog,'stage','old','old_plan',plan,
        'old_outputs',old_outputs-ARRAY['old_root','partition','old_fact_states','old_ledger_states'],
        'partition_required',old_outputs#>'{partition,required}',
        'affected',(SELECT coalesce(jsonb_object_agg(key,true),'{}') FROM jsonb_object_keys(old_outputs#>'{partition,affected}') key),
        'carriers',(SELECT coalesce(jsonb_object_agg(id,true),'{}') FROM unnest(holders) id),$previous$,$changed$        'source_index',source_index,'catalog',catalog,'plan',plan,
        'partition_required',old_outputs#>'{partition,required}','candidate_facts',old_outputs->'facts',$changed$),
  jsonb_build_array($previous$    plan:=kaname._authority_metadata_binding_old_plan_v1(
        source_index,catalog,holders,old_outputs->'partition',p_work-used_work);$previous$,$changed$    plan:=kaname._authority_metadata_binding_retention_plan_v1(
        source_index,catalog,session_state#>'{discovery,outputs}',old_outputs,'iam.accessBinding',old_row,new_row,p_work-used_work);$changed$),
  jsonb_build_array($previous$    IF session_state#>>'{root,root_coordinate,0}' IS DISTINCT FROM 'iam.accessBinding' THEN
        RAISE EXCEPTION 'binding retention root differs' USING ERRCODE='42501';
    END IF;
    IF session_state ? 'retention' THEN
        RETURN kaname._authority_metadata_binding_retention_next_v1(
            session_state,p_patch,p_actor_type,p_actor_id,p_work);
    END IF;$previous$,$changed$    IF session_state ? 'retention' OR session_state#>>'{root,root_coordinate,0}' IS DISTINCT FROM 'iam.accessBinding' THEN
        RAISE EXCEPTION 'binding retention is already prepared or root differs' USING ERRCODE='42501';
    END IF;$changed$)))
 ) AS patches(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'binding OLD coverage predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'binding OLD coverage patch differs for %',fn USING ERRCODE='55000';
   END IF;
   body:=replace(body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'binding OLD coverage body differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,original,body);
 END LOOP;
END;
$binding_old_facts_catalog$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_metadata_binding_retention_next_v1(jsonb,jsonb,text,text,integer);
DROP FUNCTION kaname._authority_metadata_binding_old_coverage_v1(jsonb,jsonb,jsonb,jsonb,jsonb,timestamptz,integer);
DROP FUNCTION kaname._authority_metadata_binding_fold_old_v1(jsonb,jsonb,jsonb,jsonb,integer);
DROP FUNCTION kaname._authority_metadata_binding_old_plan_v1(jsonb,jsonb,text[],jsonb,integer);
