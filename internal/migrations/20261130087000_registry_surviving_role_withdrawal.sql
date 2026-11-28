-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
-- Verify both semantic images of every held surviving Registry coordinate.
-- The only NEW sources allowed here are the verified withdrawal's roles,
-- persisted selector rows and narrowed binding targets. The same live object
-- and ancestor capture is used on both sides.
CREATE FUNCTION kaname._authority_withdrawal_registry_certificate_v1(
 p_index jsonb,p_catalog jsonb,p_census jsonb,p_keys jsonb,p_roles jsonb,p_bindings jsonb,p_steps jsonb,p_proposals jsonb
) RETURNS jsonb LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $certificate$
DECLARE
 proposals jsonb:='{}'; final_selectors jsonb:='{}'; selector_cache jsonb:='{}';
 graphs jsonb:='{}';required jsonb:='{}';
 write_sources jsonb:='{}';claims jsonb:='[]';members jsonb:='[]';
 proposal jsonb;step jsonb;change jsonb;entry record;held record;
 old_binding jsonb;new_binding jsonb;new_role jsonb;graph jsonb;ancestors jsonb;
 old_desired jsonb;new_desired jsonb;new_index jsonb;capture jsonb;selector_states jsonb;physical jsonb;
 member_delta jsonb;claim_delta jsonb;
 binding_id text;role_id text;coordinate text;proposal_key text;capture_key text;work bigint:=0;
BEGIN
 IF jsonb_typeof(p_proposals) IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION 'Registry withdrawal proposal must enumerate held coordinates' USING ERRCODE='42501';END IF;
 IF jsonb_array_length(p_proposals)>4096 OR octet_length(p_proposals::text)>8388608 THEN
  RAISE EXCEPTION 'Registry withdrawal proposal exceeds budget' USING ERRCODE='54000';END IF;
 FOR proposal IN SELECT value FROM jsonb_array_elements(p_proposals) LOOP
  proposal_key:=jsonb_build_array(proposal->>'binding',proposal->>'type',proposal->>'id')::text;
  IF jsonb_typeof(proposal) IS DISTINCT FROM 'object'
  OR NOT proposal ?& ARRAY['binding','type','id','before','after']
  OR proposal-ARRAY['binding','type','id','before','after']<>'{}'::jsonb
  OR proposals ? proposal_key THEN
   RAISE EXCEPTION 'invalid or duplicate Registry withdrawal proposal' USING ERRCODE='42501';END IF;
  proposals:=proposals||jsonb_build_object(proposal_key,proposal);
 END LOOP;
 FOR step IN SELECT value FROM jsonb_array_elements(p_steps) LOOP
  FOR change IN SELECT value FROM jsonb_array_elements(step->'Roles') LOOP
   final_selectors:=final_selectors||jsonb_build_object(change->>'ID',coalesce(nullif(change->'Selectors','null'::jsonb),'[]'::jsonb));
  END LOOP;
 END LOOP;
 FOR entry IN SELECT key,value FROM jsonb_each(p_census->'bindings') ORDER BY key COLLATE "C" LOOP
  binding_id:=entry.key;old_binding:=entry.value;role_id:=old_binding->>'role_id';
  new_binding:=p_bindings->binding_id;
  IF NOT final_selectors ? coalesce(role_id,'')
  OR old_binding->>'status' IS DISTINCT FROM 'ACTIVE' OR old_binding->'revoked_at' IS DISTINCT FROM 'null'::jsonb
  OR new_binding->>'status' IS DISTINCT FROM 'ACTIVE' OR new_binding->'revoked_at' IS DISTINCT FROM 'null'::jsonb THEN CONTINUE;END IF;
  new_index:=NULL;

  FOR held IN
   WITH rows AS (
    SELECT m->>'object_type' AS typ,m->>'object_id' AS id,m AS member,NULL::jsonb AS claim
    FROM jsonb_array_elements(p_census->'members'->binding_id) m WHERE m->>'verification_status'='ACTIVE'
    UNION ALL
    SELECT l->>'member_object_type',l->>'member_object_id',NULL,l
    FROM jsonb_array_elements(p_census->'ledger'->binding_id) l WHERE l->>'source'='member'
   )
   SELECT typ,id,coalesce(jsonb_agg(member) FILTER(WHERE member IS NOT NULL),'[]') AS active_members,
                 coalesce(jsonb_agg(claim) FILTER(WHERE claim IS NOT NULL),'[]') AS member_claims
   FROM rows WHERE typ IN ('registry.registries','registry.repositories')
   AND NOT p_keys @> jsonb_build_array(jsonb_build_object('Type',typ,'ID',id))
   GROUP BY typ,id ORDER BY typ COLLATE "C",id COLLATE "C"
  LOOP
   work:=work+1+jsonb_array_length(held.active_members)+jsonb_array_length(held.member_claims);
   IF work>100000 THEN RAISE EXCEPTION 'Registry withdrawal census exceeds budget' USING ERRCODE='54000';END IF;
   coordinate:=jsonb_build_array(held.typ,held.id)::text;
   graph:=graphs->coordinate;
   IF graph IS NULL THEN
    graph:=kaname._authority_resource_projection_v2(p_index,held.typ,held.id);
    ancestors:=kaname._authority_resource_ancestor_graph_v2(p_index,p_catalog,graph);
    required:=required||(graph->'required')||(ancestors->'required');
    graph:=graph||jsonb_build_object('ancestors',ancestors->'ancestors');
    graphs:=graphs||jsonb_build_object(coordinate,graph);
   END IF;
   IF graph->'present' IS DISTINCT FROM 'true'::jsonb OR EXISTS (
    SELECT 1 FROM jsonb_array_elements(graph->'ancestors') a
    WHERE p_keys @> jsonb_build_array(jsonb_build_object('Type',a->>'object_type','ID',a->>'object_id'))
   ) THEN CONTINUE;END IF;
   proposal_key:=jsonb_build_array(binding_id,held.typ,held.id)::text;
   proposal:=proposals->proposal_key;
   IF proposal IS NULL THEN RAISE EXCEPTION 'held Registry withdrawal coordinate omitted' USING ERRCODE='42501';END IF;
   proposals:=proposals-proposal_key;
   IF new_index IS NULL THEN
    new_role:=p_roles->role_id;new_index:=p_index;
    capture_key:=jsonb_build_array(12,'role',role_id,'')::text;
    new_index:=jsonb_set(new_index,ARRAY[capture_key,'states','0','2'],new_role);
    capture_key:=jsonb_build_array(13,'role',role_id,'')::text;
    capture:=kaname._authority_resource_require_capture_v2(p_index,13,'role',role_id);
    selector_states:=selector_cache->role_id;
    IF selector_states IS NULL THEN
     -- The physical compiler replaces the selector family from an empty
     -- post-DELETE set. Reuse its final persisted rows for the semantic view.
     -- The captured role timestamp fills the synthetic clock columns, which
     -- the coordinate certificate does not consume.
     physical:=kaname._authority_resource_withdrawal_role_images_v2(
      new_role,new_role->'rules',
      jsonb_build_object('permissions','[]'::jsonb,'selectors',final_selectors->role_id,
       'verbs','[]'::jsonb,'refs','[]'::jsonb,'work',0),
      'null'::jsonb,'{"selectors":[],"verbs":[],"refs":[],"create_rules":[],"bind_rules":[],"pending":[]}'::jsonb,
      p_catalog,(new_role->>'updated_at')::timestamptz,(new_role->>'updated_at')::timestamptz);
     SELECT coalesce(jsonb_agg(jsonb_build_array('0','(0,0)',r) ORDER BY (r->>'rule_fp') COLLATE "C"),'[]')
      INTO selector_states FROM jsonb_array_elements(physical#>'{projections,selectors}') r;
     selector_cache:=selector_cache||jsonb_build_object(role_id,selector_states);
     work:=work+(physical->>'work')::bigint;
     IF work>100000 THEN RAISE EXCEPTION 'Registry withdrawal selector projection exceeds budget' USING ERRCODE='54000';END IF;
    END IF;
    new_index:=jsonb_set(new_index,ARRAY[capture_key],capture||jsonb_build_object('states',selector_states));
    IF new_binding->'target' IS DISTINCT FROM old_binding->'target' THEN
     capture_key:=jsonb_build_array(8,'binding',binding_id,'')::text;
     new_index:=jsonb_set(new_index,ARRAY[capture_key,'states','0','2','target'],new_binding->'target');
    END IF;
   END IF;
   old_desired:=kaname._authority_resource_coordinate_certificate_v2(p_index,p_catalog,binding_id,graph,proposal->'before');
   new_desired:=kaname._authority_resource_coordinate_certificate_v2(new_index,p_catalog,binding_id,graph,proposal->'after');
   work:=work+(old_desired->>'work')::integer+(new_desired->>'work')::integer;
   IF work>100000 THEN RAISE EXCEPTION 'Registry withdrawal certificate exceeds budget' USING ERRCODE='54000';END IF;
   old_desired:=old_desired->'desired';new_desired:=new_desired->'desired';

   -- Member visibility is coordinate-wide. Retain existing rows (including
   -- the API MaterializedAt timestamp) while any NEW active contribution survives.
   IF old_desired @> '[{"Status":"ACTIVE"}]'::jsonb AND NOT new_desired @> '[{"Status":"ACTIVE"}]'::jsonb THEN
    IF EXISTS (SELECT 1 FROM jsonb_array_elements(held.active_members) m WHERE m->>'role_id' IS DISTINCT FROM role_id) THEN
     RAISE EXCEPTION 'Registry withdrawal active member role mismatch' USING ERRCODE='42501';END IF;
    member_delta:=held.active_members;
   ELSE member_delta:='[]';END IF;
   WITH active_tuples AS MATERIALIZED (
    SELECT version,
     t->>'User' AS subject,t->>'Relation' AS relation,t->>'Object' AS object_ref
    FROM (VALUES ('old',old_desired),('new',new_desired)) AS images(version,members)
    CROSS JOIN LATERAL jsonb_array_elements(images.members) m
    CROSS JOIN LATERAL jsonb_array_elements(coalesce(nullif(m->'Tuples','null'::jsonb),'[]'::jsonb)) t
    WHERE m->>'Status'='ACTIVE'
   ), removed_tuples AS (
    SELECT subject,relation,object_ref FROM active_tuples WHERE version='old'
    EXCEPT
    SELECT subject,relation,object_ref FROM active_tuples WHERE version='new'
   )
   SELECT coalesce(jsonb_agg(l ORDER BY r.subject COLLATE "C",r.relation COLLATE "C",r.object_ref COLLATE "C"),'[]')
   INTO claim_delta FROM jsonb_array_elements(held.member_claims) l
   JOIN removed_tuples r ON (r.subject,r.relation,r.object_ref)=(l->>'fga_user',l->>'relation',l->>'object');
   IF member_delta<>'[]'::jsonb THEN
    members:=members||member_delta;
    write_sources:=write_sources||jsonb_build_object(jsonb_build_array(10,'binding',binding_id,'')::text,true);
   END IF;
   IF claim_delta<>'[]'::jsonb THEN
    claims:=claims||claim_delta;
    write_sources:=write_sources||jsonb_build_object(jsonb_build_array(11,'binding',binding_id,'')::text,true);
   END IF;
  END LOOP;
 END LOOP;
 IF proposals<>'{}'::jsonb THEN RAISE EXCEPTION 'extra Registry withdrawal coordinate' USING ERRCODE='42501';END IF;
 RETURN jsonb_build_object('required',required,'write_sources',write_sources,'members',members,'claims',claims,'work',work);
END;
$certificate$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Run after all Role blocks. The ledger image left for the fold already
-- excludes every dropped claim. Standing alternate claims are considered
-- together, including other coordinates, other bindings and structural rows.
CREATE FUNCTION kaname._authority_withdrawal_registry_steps_v1(p_delta jsonb,p_state jsonb,p_at timestamptz)
RETURNS jsonb LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $steps$
DECLARE
 steps jsonb:='[]';images jsonb;journals jsonb:='[]';journal_images jsonb:='[]';
 ledger jsonb;entry record;payload jsonb;row_value jsonb;work bigint:=0;
BEGIN
 IF p_delta->'members'<>'[]'::jsonb THEN
  SELECT jsonb_agg(jsonb_build_object('table','access_binding_target_members','operation','DELETE',
   'old',m,'new',NULL,'required',true) ORDER BY m) INTO images FROM jsonb_array_elements(p_delta->'members') m;
  steps:=jsonb_build_array(jsonb_build_object('kind','withdrawal_registry_members','images',images,
   'operations','{"access_binding_target_members":["DELETE"]}'::jsonb));
 END IF;
 IF p_delta->'claims'='[]'::jsonb THEN
  RETURN jsonb_build_object('steps',steps,'ledger',p_state->'ledger','work',jsonb_array_length(p_delta->'members'));
 END IF;

 WITH dropped AS MATERIALIZED (SELECT value AS row_value FROM jsonb_array_elements(p_delta->'claims'))
 SELECT coalesce(jsonb_agg(l ORDER BY n),'[]'),count(*) INTO ledger,work
 FROM jsonb_array_elements(p_state->'ledger') WITH ORDINALITY AS held(l,n)
 WHERE NOT EXISTS(SELECT 1 FROM dropped d WHERE d.row_value=l);
 IF jsonb_array_length(p_state->'ledger')-work<>jsonb_array_length(p_delta->'claims') THEN
  RAISE EXCEPTION 'Registry withdrawal exact ledger changed before fold' USING ERRCODE='42501';END IF;
 SELECT jsonb_agg(jsonb_build_object('table','access_binding_emitted_tuples','operation','DELETE',
  'old',l,'new',NULL,'required',true) ORDER BY l) INTO images FROM jsonb_array_elements(p_delta->'claims') l;
 steps:=steps||jsonb_build_array(jsonb_build_object('kind','withdrawal_registry_ledger','images',images,
  'operations','{"access_binding_emitted_tuples":["DELETE"]}'::jsonb));

 FOR entry IN
  WITH retired AS (
   SELECT DISTINCT l->>'object' AS object_ref,l->>'relation' AS relation,l->>'fga_user' AS subject
   FROM jsonb_array_elements(p_delta->'claims') l
   WHERE l->>'relation' NOT IN ('project','parent','owner')
  ), holders AS (
   SELECT l->>'object' AS object_ref,l->>'relation' AS relation,l->>'fga_user' AS subject
   FROM jsonb_array_elements(ledger) l
   CROSS JOIN LATERAL (SELECT p_state->'bindings'->(l->>'binding_id') AS binding) b
   WHERE b.binding->>'status'='ACTIVE' AND b.binding->'revoked_at'='null'::jsonb
   UNION ALL
   SELECT (p->>'object_type')||':'||(p->>'object_id'),p->>'relation',p->>'subject'
   FROM jsonb_array_elements(p_state->'pointers') p WHERE p->>'active'='true'
   UNION ALL
   SELECT (p->>'object_type')||':'||(p->>'object_id'),'v_get','system_class:anonymous'
   FROM jsonb_each(p_state->'publication') publication(k,p) WHERE p->>'published'='true'
  )
  SELECT r.object_ref,r.subject,jsonb_agg(r.relation ORDER BY r.relation COLLATE "C") AS relations
  FROM retired r WHERE NOT EXISTS (
   SELECT 1 FROM holders h WHERE (r.object_ref,r.relation,r.subject)=(h.object_ref,h.relation,h.subject)
  ) GROUP BY r.object_ref,r.subject ORDER BY r.object_ref COLLATE "C",r.subject COLLATE "C"
 LOOP
  payload:=jsonb_build_object('object',entry.object_ref,'user',entry.subject);
  IF jsonb_array_length(entry.relations)=1 THEN payload:=payload||jsonb_build_object('relation',entry.relations->>0);
  ELSE payload:=payload||jsonb_build_object('relations',entry.relations);END IF;
  row_value:=jsonb_build_object('event_type','fga.tuple.delete','payload',payload,'created_at',p_at);
  journals:=journals||jsonb_build_array(row_value);
  journal_images:=journal_images||jsonb_build_array(jsonb_build_object('table','fga_outbox','operation','INSERT',
   'old',NULL,'new',row_value,'required',true,'final_clock_columns','["created_at"]'::jsonb));
 END LOOP;
 IF journals<>'[]'::jsonb THEN
  steps:=steps||jsonb_build_array(jsonb_build_object('kind','withdrawal_journals','journals',journals,'images',journal_images,
   'operations','{"fga_outbox":["INSERT"]}'::jsonb));
 END IF;
 RETURN jsonb_build_object('steps',steps,'ledger',ledger,'work',
  work+jsonb_array_length(p_delta->'claims')+jsonb_array_length(p_delta->'members')+jsonb_array_length(journals));
END;
$steps$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE signature text;fn regprocedure;recipient record;
BEGIN
 FOREACH signature IN ARRAY ARRAY['_authority_withdrawal_registry_certificate_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb)','_authority_withdrawal_registry_steps_v1(jsonb,jsonb,timestamptz)'] LOOP
  fn:=to_regprocedure('kaname.'||signature);
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',fn);
  FOR recipient IN
   SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
   CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
   JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
   WHERE p.oid=fn AND a.grantee<>p.proowner
  LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',fn,recipient.rolname);
  END LOOP;
 END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $repin$
DECLARE item record;edit jsonb;fn regprocedure;before_body text;after_body text;definition text;marker text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Registry withdrawal migration requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('_authority_resource_unregistration_certificate_v2(jsonb,jsonb,jsonb,jsonb,jsonb)',
 '023353817aec9d9ab441c2e5bd8f9ba66b6d2164d7d71f2d82f646b025a4e615',
 'b0cb7d7865eb698958f1b3f1078896b9a196fdbb74b54c9758cc4caf3b3cecd4',$changes$[
 [
  " subject_count bigint:=0;audit_count bigint:=0;",
  " registry jsonb;subject_count bigint:=0;audit_count bigint:=0;"
 ],
 [
  "'retained','withdrawal_audit_ids']",
  "'retained','withdrawal_audit_ids','withdrawal_registry']"
 ],
 [
  " IF work>100000 OR subject_count>100000 OR audit_count>100000",
  " registry:=kaname._authority_withdrawal_registry_certificate_v1(p_index,p_catalog,census,roots->'withdrawal_keys',\n  roles->'roles',bindings->'bindings',steps,coalesce(effect->'withdrawal_registry','[]'::jsonb));\n required:=required||(registry->'required');work:=work+(registry->>'work')::bigint;\n IF work>100000 OR subject_count>100000 OR audit_count>100000"
 ],
 [
  "'retained_final',roles->'retained','changed_bindings'",
  "'retained_final',roles->'retained','registry',registry,'changed_bindings'"
 ]
]$changes$::jsonb),
 ('_authority_resource_unregistration_maximum_v2(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb)',
 '15d8361f789a52deaa920abbf46dddfff367d65bc15668f393e2cd93e61b7009',
 '18be78e1226f3aae92c239261dd10164e993b0b06df3e1e40d397611f4b8627d',$changes$[
 [
  "write_sources:=p_direct->'write_keys';",
  "write_sources:=(p_direct->'write_keys')||(p_verified#>'{registry,write_sources}');"
 ]
]$changes$::jsonb),
 ('_authority_resource_unregistration_operation_maximum_v2(jsonb,jsonb)',
 '79cded719033e41b9a38951033f494bb29e4b48a8c4def81d0126376f333cb45',
 '6b3b5843f48860e9c8179d82ab9073776987df4e35499ea8673f6d1e2c645dfd',$changes$[
 [
  " IF journals THEN operations:=operations||'{\"fga_outbox\":[\"INSERT\"]}'::jsonb;END IF;",
  " IF p_verified#>'{registry,members}'<>'[]'::jsonb THEN\n  operations:=operations||'{\"access_binding_target_members\":[\"DELETE\"]}'::jsonb;\n END IF;\n IF p_verified#>'{registry,claims}'<>'[]'::jsonb THEN\n  operations:=operations||'{\"access_binding_emitted_tuples\":[\"DELETE\"]}'::jsonb;journals:=true;\n  IF EXISTS(SELECT 1 FROM jsonb_array_elements(p_verified#>'{registry,claims}') l WHERE left(l->>'relation',2)<>'v_') THEN\n   fact_delete:=true;\n  END IF;\n END IF;\n IF journals THEN operations:=operations||'{\"fga_outbox\":[\"INSERT\"]}'::jsonb;END IF;"
 ]
]$changes$::jsonb),
 ('_authority_resource_unregistration_withdrawal_program_v2(jsonb,jsonb,jsonb,jsonb,jsonb,timestamptz,timestamptz)',
 'ec2574723c93de9016b0156bb712879eecdafdfa2270f97f8cf4df57c52a4069',
 '88621da067f3478ba77784b134624cb11215bcddae1ebe726e79f29a69a90f93',$changes$[
 [
  "DECLARE physical jsonb;steps jsonb;state_value jsonb;",
  "DECLARE physical jsonb;registry jsonb;steps jsonb;state_value jsonb;"
 ],
 [
  " work:=(p_initial->>'work')::bigint+(physical->>'work')::bigint;\n FOR step IN SELECT value FROM jsonb_array_elements(physical->'steps') LOOP",
  " registry:=kaname._authority_withdrawal_registry_steps_v1(p_verified->'registry',\n  jsonb_set(state_value,'{bindings}',(state_value->'bindings')||(physical->'bindings')),p_at);\n work:=(p_initial->>'work')::bigint+(physical->>'work')::bigint+(registry->>'work')::bigint;\n FOR step IN SELECT value FROM jsonb_array_elements((physical->'steps')||(registry->'steps')) LOOP"
 ],
 [
  "  ELSIF step->>'kind'='withdrawal_journals' THEN\n   batch_outboxes:='[]';",
  "  ELSIF step->>'kind'='withdrawal_registry_ledger' THEN\n   state_value:=jsonb_set(state_value,'{ledger}',registry->'ledger');\n  ELSIF step->>'kind'='withdrawal_journals' THEN\n   batch_outboxes:='[]';"
 ],
 [
  "'withdrawal_subject_change','withdrawal_audit','withdrawal_role','withdrawal_projection_delete','withdrawal_projection_insert')",
  "'withdrawal_subject_change','withdrawal_audit','withdrawal_role','withdrawal_projection_delete','withdrawal_projection_insert','withdrawal_registry_members')"
 ]
]$changes$::jsonb),
 ('_authority_resource_unregistration_physical_v2(jsonb)',
 'c78c70847fb31b8d1dc082e413a6cc5827f1b79eee9eb067410258408a22221d',
 'df0b53b9307b7ddc99a1081a6aa9074c936c9a3d07008fcbfe94253ddb9bd665',$changes$[
 [
  "'cleanup_publication','cleanup_audit','cleanup_reconcile')",
  "'cleanup_publication','cleanup_audit','cleanup_reconcile','withdrawal_registry_members','withdrawal_registry_ledger')"
 ]
]$changes$::jsonb),
 ('_authority_resource_registration_write_keys_v2(jsonb,jsonb)',
 'b7deaeb5ee01534ffeeaaa6ed468794f039487e293d07cfec08240ddc2db73d3',
 '2e543568aed77454f27c07fd3f5322653450ed552605727223c6eb71dd4a9f21',$changes$[
 [
  "p_image->>'table' IN ('relation_fact','fga_outbox')",
  "p_image->>'table' IN ('relation_fact','fga_outbox','access_binding_target_members','access_binding_emitted_tuples')"
 ]
]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
 '7258426dccf74b54531aeec2a82c35c2134c75fc38891dab73be6c9f2dde6154',
 'e6cd0cecc5c4a56e842baedc9c25db8e7ec5ddc22da845bbd175a028a2adc459',$changes$[
 [
  "023353817aec9d9ab441c2e5bd8f9ba66b6d2164d7d71f2d82f646b025a4e615",
  "b0cb7d7865eb698958f1b3f1078896b9a196fdbb74b54c9758cc4caf3b3cecd4"
 ],
 [
  "15d8361f789a52deaa920abbf46dddfff367d65bc15668f393e2cd93e61b7009",
  "18be78e1226f3aae92c239261dd10164e993b0b06df3e1e40d397611f4b8627d"
 ],
 [
  "79cded719033e41b9a38951033f494bb29e4b48a8c4def81d0126376f333cb45",
  "6b3b5843f48860e9c8179d82ab9073776987df4e35499ea8673f6d1e2c645dfd"
 ],
 [
  "ec2574723c93de9016b0156bb712879eecdafdfa2270f97f8cf4df57c52a4069",
  "88621da067f3478ba77784b134624cb11215bcddae1ebe726e79f29a69a90f93"
 ],
 [
  "c78c70847fb31b8d1dc082e413a6cc5827f1b79eee9eb067410258408a22221d",
  "df0b53b9307b7ddc99a1081a6aa9074c936c9a3d07008fcbfe94253ddb9bd665"
 ],
 [
  "b7deaeb5ee01534ffeeaaa6ed468794f039487e293d07cfec08240ddc2db73d3",
  "2e543568aed77454f27c07fd3f5322653450ed552605727223c6eb71dd4a9f21"
 ],
 [
  " ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)','b8902a061fb309a5ce5b0f1b0828c63a0ea7e50afc3a983fbf7c61893e93d5ea',true,'i',true,'private'),",
  " ('_authority_withdrawal_registry_certificate_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb)','f9deff58889ab931ab59f82d2f7c026d7c2e7444da78c05e9c8dce3f3ebacf31',false,'i',true,'private'),\n ('_authority_withdrawal_registry_steps_v1(jsonb,jsonb,timestamptz)','dbcfad663c2b7d10dce01c821797a06243d5ff5e44e7fcd3b41674c67f25bdb7',false,'i',true,'private'),\n ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)','b8902a061fb309a5ce5b0f1b0828c63a0ea7e50afc3a983fbf7c61893e93d5ea',true,'i',true,'private'),"
 ],
 [
  "  ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)','jsonb',4,ARRAY['p_index','p_type','p_id','p_effects']),",
  "  ('_authority_withdrawal_registry_certificate_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb)','jsonb',8,ARRAY['p_index','p_catalog','p_census','p_keys','p_roles','p_bindings','p_steps','p_proposals']),\n  ('_authority_withdrawal_registry_steps_v1(jsonb,jsonb,timestamptz)','jsonb',3,ARRAY['p_delta','p_state','p_at']),\n  ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)','jsonb',4,ARRAY['p_index','p_type','p_id','p_effects']),"
 ]
]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
 '776ad6d6df7ccf33dd27056033d55f598dfd87bf239c7b6f2aed9f381ea7bd63',
 '108319313c3c5fa62b232e5d83044f2671a71ce64bf155566cd400cb3942bcf1',$changes$[
 [
  "7258426dccf74b54531aeec2a82c35c2134c75fc38891dab73be6c9f2dde6154",
  "e6cd0cecc5c4a56e842baedc9c25db8e7ec5ddc22da845bbd175a028a2adc459"
 ]
]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
 '39c052c3de4dac5a4e91bb2e2841f893392d712e5356d023b4f441900205a11b',
 '88a17a7e52ed3b63bafc070412e78192a340814f621ff21677ecd769a7fff787',$changes$[
 [
  "7258426dccf74b54531aeec2a82c35c2134c75fc38891dab73be6c9f2dde6154",
  "e6cd0cecc5c4a56e842baedc9c25db8e7ec5ddc22da845bbd175a028a2adc459"
 ],
 [
  "776ad6d6df7ccf33dd27056033d55f598dfd87bf239c7b6f2aed9f381ea7bd63",
  "108319313c3c5fa62b232e5d83044f2671a71ce64bf155566cd400cb3942bcf1"
 ]
]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
 '410aaf1f75b2963e14bf8f1031fd8af1f05bdeb1953e85762584714ae88b776d',
 '31cf2c12205c9936b59651691bb3a83b0cdbc54efef42417f0589a2a8429f160',$changes$[
 [
  "776ad6d6df7ccf33dd27056033d55f598dfd87bf239c7b6f2aed9f381ea7bd63",
  "108319313c3c5fa62b232e5d83044f2671a71ce64bf155566cd400cb3942bcf1"
 ]
]$changes$::jsonb),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
 '61499666575af8c2bf4304313e6641c9612c5f434c60633579cd63b6b1912008',
 '486316fb20702a6bd83af723f415d4c158bd52d4c198f13f0c0d3ff0faf80294',$changes$[
 [
  "410aaf1f75b2963e14bf8f1031fd8af1f05bdeb1953e85762584714ae88b776d",
  "31cf2c12205c9936b59651691bb3a83b0cdbc54efef42417f0589a2a8429f160"
 ]
]$changes$::jsonb)
 ) AS expected(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
  OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'Registry withdrawal predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(after_body)-octet_length(replace(after_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'Registry withdrawal replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||before_body||marker)=0
  OR encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'Registry withdrawal body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
     IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'Registry withdrawal installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Registry withdrawal FULL storage seal failed' USING ERRCODE='55000';
 END IF;
END;
$repin$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE item record;edit jsonb;fn regprocedure;before_body text;after_body text;definition text;marker text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Registry withdrawal migration requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
 '486316fb20702a6bd83af723f415d4c158bd52d4c198f13f0c0d3ff0faf80294',
 '61499666575af8c2bf4304313e6641c9612c5f434c60633579cd63b6b1912008',$changes$[
 [
  "31cf2c12205c9936b59651691bb3a83b0cdbc54efef42417f0589a2a8429f160",
  "410aaf1f75b2963e14bf8f1031fd8af1f05bdeb1953e85762584714ae88b776d"
 ]
]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
 '31cf2c12205c9936b59651691bb3a83b0cdbc54efef42417f0589a2a8429f160',
 '410aaf1f75b2963e14bf8f1031fd8af1f05bdeb1953e85762584714ae88b776d',$changes$[
 [
  "108319313c3c5fa62b232e5d83044f2671a71ce64bf155566cd400cb3942bcf1",
  "776ad6d6df7ccf33dd27056033d55f598dfd87bf239c7b6f2aed9f381ea7bd63"
 ]
]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
 '88a17a7e52ed3b63bafc070412e78192a340814f621ff21677ecd769a7fff787',
 '39c052c3de4dac5a4e91bb2e2841f893392d712e5356d023b4f441900205a11b',$changes$[
 [
  "108319313c3c5fa62b232e5d83044f2671a71ce64bf155566cd400cb3942bcf1",
  "776ad6d6df7ccf33dd27056033d55f598dfd87bf239c7b6f2aed9f381ea7bd63"
 ],
 [
  "e6cd0cecc5c4a56e842baedc9c25db8e7ec5ddc22da845bbd175a028a2adc459",
  "7258426dccf74b54531aeec2a82c35c2134c75fc38891dab73be6c9f2dde6154"
 ]
]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
 '108319313c3c5fa62b232e5d83044f2671a71ce64bf155566cd400cb3942bcf1',
 '776ad6d6df7ccf33dd27056033d55f598dfd87bf239c7b6f2aed9f381ea7bd63',$changes$[
 [
  "e6cd0cecc5c4a56e842baedc9c25db8e7ec5ddc22da845bbd175a028a2adc459",
  "7258426dccf74b54531aeec2a82c35c2134c75fc38891dab73be6c9f2dde6154"
 ]
]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
 'e6cd0cecc5c4a56e842baedc9c25db8e7ec5ddc22da845bbd175a028a2adc459',
 '7258426dccf74b54531aeec2a82c35c2134c75fc38891dab73be6c9f2dde6154',$changes$[
 [
  "  ('_authority_withdrawal_registry_certificate_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb)','jsonb',8,ARRAY['p_index','p_catalog','p_census','p_keys','p_roles','p_bindings','p_steps','p_proposals']),\n  ('_authority_withdrawal_registry_steps_v1(jsonb,jsonb,timestamptz)','jsonb',3,ARRAY['p_delta','p_state','p_at']),\n  ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)','jsonb',4,ARRAY['p_index','p_type','p_id','p_effects']),",
  "  ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)','jsonb',4,ARRAY['p_index','p_type','p_id','p_effects']),"
 ],
 [
  " ('_authority_withdrawal_registry_certificate_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb)','f9deff58889ab931ab59f82d2f7c026d7c2e7444da78c05e9c8dce3f3ebacf31',false,'i',true,'private'),\n ('_authority_withdrawal_registry_steps_v1(jsonb,jsonb,timestamptz)','dbcfad663c2b7d10dce01c821797a06243d5ff5e44e7fcd3b41674c67f25bdb7',false,'i',true,'private'),\n ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)','b8902a061fb309a5ce5b0f1b0828c63a0ea7e50afc3a983fbf7c61893e93d5ea',true,'i',true,'private'),",
  " ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)','b8902a061fb309a5ce5b0f1b0828c63a0ea7e50afc3a983fbf7c61893e93d5ea',true,'i',true,'private'),"
 ],
 [
  "2e543568aed77454f27c07fd3f5322653450ed552605727223c6eb71dd4a9f21",
  "b7deaeb5ee01534ffeeaaa6ed468794f039487e293d07cfec08240ddc2db73d3"
 ],
 [
  "df0b53b9307b7ddc99a1081a6aa9074c936c9a3d07008fcbfe94253ddb9bd665",
  "c78c70847fb31b8d1dc082e413a6cc5827f1b79eee9eb067410258408a22221d"
 ],
 [
  "88621da067f3478ba77784b134624cb11215bcddae1ebe726e79f29a69a90f93",
  "ec2574723c93de9016b0156bb712879eecdafdfa2270f97f8cf4df57c52a4069"
 ],
 [
  "6b3b5843f48860e9c8179d82ab9073776987df4e35499ea8673f6d1e2c645dfd",
  "79cded719033e41b9a38951033f494bb29e4b48a8c4def81d0126376f333cb45"
 ],
 [
  "18be78e1226f3aae92c239261dd10164e993b0b06df3e1e40d397611f4b8627d",
  "15d8361f789a52deaa920abbf46dddfff367d65bc15668f393e2cd93e61b7009"
 ],
 [
  "b0cb7d7865eb698958f1b3f1078896b9a196fdbb74b54c9758cc4caf3b3cecd4",
  "023353817aec9d9ab441c2e5bd8f9ba66b6d2164d7d71f2d82f646b025a4e615"
 ]
]$changes$::jsonb),
 ('_authority_resource_registration_write_keys_v2(jsonb,jsonb)',
 '2e543568aed77454f27c07fd3f5322653450ed552605727223c6eb71dd4a9f21',
 'b7deaeb5ee01534ffeeaaa6ed468794f039487e293d07cfec08240ddc2db73d3',$changes$[
 [
  "p_image->>'table' IN ('relation_fact','fga_outbox','access_binding_target_members','access_binding_emitted_tuples')",
  "p_image->>'table' IN ('relation_fact','fga_outbox')"
 ]
]$changes$::jsonb),
 ('_authority_resource_unregistration_physical_v2(jsonb)',
 'df0b53b9307b7ddc99a1081a6aa9074c936c9a3d07008fcbfe94253ddb9bd665',
 'c78c70847fb31b8d1dc082e413a6cc5827f1b79eee9eb067410258408a22221d',$changes$[
 [
  "'cleanup_publication','cleanup_audit','cleanup_reconcile','withdrawal_registry_members','withdrawal_registry_ledger')",
  "'cleanup_publication','cleanup_audit','cleanup_reconcile')"
 ]
]$changes$::jsonb),
 ('_authority_resource_unregistration_withdrawal_program_v2(jsonb,jsonb,jsonb,jsonb,jsonb,timestamptz,timestamptz)',
 '88621da067f3478ba77784b134624cb11215bcddae1ebe726e79f29a69a90f93',
 'ec2574723c93de9016b0156bb712879eecdafdfa2270f97f8cf4df57c52a4069',$changes$[
 [
  "'withdrawal_subject_change','withdrawal_audit','withdrawal_role','withdrawal_projection_delete','withdrawal_projection_insert','withdrawal_registry_members')",
  "'withdrawal_subject_change','withdrawal_audit','withdrawal_role','withdrawal_projection_delete','withdrawal_projection_insert')"
 ],
 [
  "  ELSIF step->>'kind'='withdrawal_registry_ledger' THEN\n   state_value:=jsonb_set(state_value,'{ledger}',registry->'ledger');\n  ELSIF step->>'kind'='withdrawal_journals' THEN\n   batch_outboxes:='[]';",
  "  ELSIF step->>'kind'='withdrawal_journals' THEN\n   batch_outboxes:='[]';"
 ],
 [
  " registry:=kaname._authority_withdrawal_registry_steps_v1(p_verified->'registry',\n  jsonb_set(state_value,'{bindings}',(state_value->'bindings')||(physical->'bindings')),p_at);\n work:=(p_initial->>'work')::bigint+(physical->>'work')::bigint+(registry->>'work')::bigint;\n FOR step IN SELECT value FROM jsonb_array_elements((physical->'steps')||(registry->'steps')) LOOP",
  " work:=(p_initial->>'work')::bigint+(physical->>'work')::bigint;\n FOR step IN SELECT value FROM jsonb_array_elements(physical->'steps') LOOP"
 ],
 [
  "DECLARE physical jsonb;registry jsonb;steps jsonb;state_value jsonb;",
  "DECLARE physical jsonb;steps jsonb;state_value jsonb;"
 ]
]$changes$::jsonb),
 ('_authority_resource_unregistration_operation_maximum_v2(jsonb,jsonb)',
 '6b3b5843f48860e9c8179d82ab9073776987df4e35499ea8673f6d1e2c645dfd',
 '79cded719033e41b9a38951033f494bb29e4b48a8c4def81d0126376f333cb45',$changes$[
 [
  " IF p_verified#>'{registry,members}'<>'[]'::jsonb THEN\n  operations:=operations||'{\"access_binding_target_members\":[\"DELETE\"]}'::jsonb;\n END IF;\n IF p_verified#>'{registry,claims}'<>'[]'::jsonb THEN\n  operations:=operations||'{\"access_binding_emitted_tuples\":[\"DELETE\"]}'::jsonb;journals:=true;\n  IF EXISTS(SELECT 1 FROM jsonb_array_elements(p_verified#>'{registry,claims}') l WHERE left(l->>'relation',2)<>'v_') THEN\n   fact_delete:=true;\n  END IF;\n END IF;\n IF journals THEN operations:=operations||'{\"fga_outbox\":[\"INSERT\"]}'::jsonb;END IF;",
  " IF journals THEN operations:=operations||'{\"fga_outbox\":[\"INSERT\"]}'::jsonb;END IF;"
 ]
]$changes$::jsonb),
 ('_authority_resource_unregistration_maximum_v2(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb)',
 '18be78e1226f3aae92c239261dd10164e993b0b06df3e1e40d397611f4b8627d',
 '15d8361f789a52deaa920abbf46dddfff367d65bc15668f393e2cd93e61b7009',$changes$[
 [
  "write_sources:=(p_direct->'write_keys')||(p_verified#>'{registry,write_sources}');",
  "write_sources:=p_direct->'write_keys';"
 ]
]$changes$::jsonb),
 ('_authority_resource_unregistration_certificate_v2(jsonb,jsonb,jsonb,jsonb,jsonb)',
 'b0cb7d7865eb698958f1b3f1078896b9a196fdbb74b54c9758cc4caf3b3cecd4',
 '023353817aec9d9ab441c2e5bd8f9ba66b6d2164d7d71f2d82f646b025a4e615',$changes$[
 [
  "'retained_final',roles->'retained','registry',registry,'changed_bindings'",
  "'retained_final',roles->'retained','changed_bindings'"
 ],
 [
  " registry:=kaname._authority_withdrawal_registry_certificate_v1(p_index,p_catalog,census,roots->'withdrawal_keys',\n  roles->'roles',bindings->'bindings',steps,coalesce(effect->'withdrawal_registry','[]'::jsonb));\n required:=required||(registry->'required');work:=work+(registry->>'work')::bigint;\n IF work>100000 OR subject_count>100000 OR audit_count>100000",
  " IF work>100000 OR subject_count>100000 OR audit_count>100000"
 ],
 [
  "'retained','withdrawal_audit_ids','withdrawal_registry']",
  "'retained','withdrawal_audit_ids']"
 ],
 [
  " registry jsonb;subject_count bigint:=0;audit_count bigint:=0;",
  " subject_count bigint:=0;audit_count bigint:=0;"
 ]
]$changes$::jsonb)
 ) AS expected(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
  OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'Registry withdrawal predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(after_body)-octet_length(replace(after_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'Registry withdrawal replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||before_body||marker)=0
  OR encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'Registry withdrawal body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
     IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'Registry withdrawal installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Registry withdrawal FULL storage seal failed' USING ERRCODE='55000';
 END IF;
END;
$repin$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_withdrawal_registry_steps_v1(jsonb,jsonb,timestamptz);
DROP FUNCTION kaname._authority_withdrawal_registry_certificate_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb);
