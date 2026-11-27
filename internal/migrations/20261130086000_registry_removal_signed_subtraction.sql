-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
-- Only the signed object compiler calls this verifier. The physical mirror
-- and exact OLD member/ledger predicates are reread by its RC prewait.
CREATE FUNCTION kaname._authority_resource_registry_removal_v2(
 p_index jsonb,p_type text,p_id text,p_effects jsonb
) RETURNS jsonb LANGUAGE plpgsql IMMUTABLE SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $removal$
DECLARE
 mirror jsonb; members jsonb; ledger jsonb; work integer;
 command_base jsonb; member_coord jsonb;
 candidate_ids text[]; identifier text; binding jsonb; item jsonb; commands jsonb;
 carriers jsonb:='{}';proofs jsonb:='{}';expected jsonb:='{}';
 census record;
BEGIN
 IF p_type IS NULL OR p_type NOT IN ('registry.registries','registry.repositories')
 OR coalesce(p_id,'')=''
 OR p_effects->'audit_ids' IS DISTINCT FROM '[]'::jsonb
 OR p_effects->'parents' IS DISTINCT FROM '[]'::jsonb
 OR jsonb_typeof(p_effects->'bindings') IS DISTINCT FROM 'array'
 OR p_effects - ARRAY['audit_ids','parents','bindings'] IS DISTINCT FROM '{}'::jsonb THEN
  RAISE EXCEPTION 'invalid Registry removal certificate' USING ERRCODE='42501';
 END IF;
 mirror:=kaname._authority_resource_require_capture_v2(p_index,2,p_type,p_id)->'states';
 IF jsonb_array_length(mirror)>1 THEN
  RAISE EXCEPTION 'duplicate Registry mirror identity' USING ERRCODE='42501';
 END IF;
 IF jsonb_array_length(mirror)=1 THEN
  IF mirror#>>'{0,2,object_type}' IS DISTINCT FROM p_type OR mirror#>>'{0,2,object_id}' IS DISTINCT FROM p_id
  OR p_effects->'bindings' IS DISTINCT FROM '[]'::jsonb THEN
   RAISE EXCEPTION 'live Registry mirror precludes removal' USING ERRCODE='42501';
  END IF;
  RETURN jsonb_build_object('present',true);
 END IF;

 members:=kaname._authority_resource_require_capture_v2(p_index,21,p_type,p_id)->'states';
 ledger:=kaname._authority_resource_require_capture_v2(p_index,22,p_type,p_id)->'states';
 work:=jsonb_array_length(members)+jsonb_array_length(ledger);
 IF work>100000 OR jsonb_array_length(p_effects->'bindings')>4096 THEN
  RAISE EXCEPTION 'Registry removal census exceeds budget' USING ERRCODE='54000';
 END IF;
 SELECT ARRAY(
  SELECT id FROM (
   SELECT m#>>'{2,binding_id}' AS id FROM jsonb_array_elements(members) m WHERE m#>>'{2,verification_status}'='ACTIVE'
   UNION
   SELECT l#>>'{2,binding_id}' AS id FROM jsonb_array_elements(ledger) l WHERE l#>>'{2,source}'='member'
  ) AS candidates ORDER BY id COLLATE "C"
 ) INTO candidate_ids;
 IF cardinality(candidate_ids)>4096 THEN
  RAISE EXCEPTION 'Registry removal carrier count exceeds budget' USING ERRCODE='54000';
 END IF;
 FOREACH identifier IN ARRAY candidate_ids LOOP
  binding:=kaname._authority_resource_require_capture_v2(p_index,8,'binding',identifier)->'states';
  IF jsonb_array_length(binding)<>1 OR binding#>>'{0,2,id}' IS DISTINCT FROM identifier THEN
   RAISE EXCEPTION 'Registry removal carrier source mismatch' USING ERRCODE='42501';
  END IF;
  binding:=binding->0->2;
  IF binding->>'status'='ACTIVE' AND binding->'revoked_at'='null'::jsonb THEN
   carriers:=carriers||jsonb_build_object(identifier,binding);
  END IF;
 END LOOP;
 member_coord:=jsonb_build_object('ObjectType',p_type,'ObjectID',p_id);
 command_base:=jsonb_build_object('Binding','','Members',NULL,'Refs',NULL,'Rows',NULL,'Tuples',NULL,
  'Member',jsonb_build_object('ObjectType','','ObjectID',''),'RuleFP','','Scope',jsonb_build_object('Type','','ID',''));

 -- The physical existing member DELETE matches four keys and omits role_id.
 -- A conflicting role or non-ACTIVE twin with that same key fails closed.
 FOR census IN
  WITH exact_members AS MATERIALIZED (
   SELECT m#>>'{2,binding_id}' AS id,m#>>'{2,rule_fp}' AS fp,
    m#>>'{2,role_id}' AS role_id,m#>>'{2,verification_status}' AS status
   FROM jsonb_array_elements(members) m
   WHERE carriers ? (m#>>'{2,binding_id}')
  ), member_keys AS (
   SELECT id,fp,count(*)<>1 OR bool_or(role_id IS DISTINCT FROM carriers->id->>'role_id') AS collision
   FROM exact_members GROUP BY id,fp HAVING bool_or(status='ACTIVE')
  ), member_commands AS (
   SELECT id,bool_or(collision) AS collision,
    jsonb_agg(command_base||jsonb_build_object('Kind','member_delete','Binding',id,'Member',member_coord,
      'RuleFP',fp) ORDER BY fp COLLATE "C") AS commands
   FROM member_keys GROUP BY id
  ), exact_claims AS (
   SELECT l#>>'{2,binding_id}' AS id,l#>>'{2,fga_user}' AS subject,l#>>'{2,relation}' AS relation,
    l#>>'{2,object}' AS object_ref
   FROM jsonb_array_elements(ledger) l
   WHERE l#>>'{2,source}'='member' AND carriers ? (l#>>'{2,binding_id}')
  ), tuple_owners AS (
   SELECT *,row_number() OVER(PARTITION BY subject,relation,object_ref ORDER BY id COLLATE "C") AS ordinal,
    jsonb_build_object('User',subject,'Relation',relation,'Object',object_ref) AS tuple_value
   FROM exact_claims
  ), claim_commands AS (
   SELECT id,jsonb_agg(jsonb_build_object('Member',member_coord,'Tuple',tuple_value)
    ORDER BY subject COLLATE "C",relation COLLATE "C",object_ref COLLATE "C") AS claims,
    jsonb_agg(tuple_value ORDER BY subject COLLATE "C",relation COLLATE "C",object_ref COLLATE "C")
    FILTER (WHERE ordinal=1) AS tuples
   FROM tuple_owners GROUP BY id
  )
  SELECT ids.id,m.collision,m.commands,l.claims,l.tuples
  FROM jsonb_object_keys(carriers) AS ids(id)
  LEFT JOIN member_commands m USING (id) LEFT JOIN claim_commands l USING (id)
  ORDER BY ids.id COLLATE "C"
 LOOP
  IF census.collision IS TRUE THEN
   RAISE EXCEPTION 'Registry removal member key has a conflicting OLD row' USING ERRCODE='42501';
  END IF;
  commands:=coalesce(census.commands,'[]'::jsonb);
  IF census.claims IS NOT NULL THEN
   commands:=commands||jsonb_build_array(command_base||jsonb_build_object('Kind','forget',
    'Binding',census.id,'Rows',census.claims));
  END IF;
  IF census.tuples IS NOT NULL THEN
   commands:=commands||jsonb_build_array(command_base||jsonb_build_object('Kind','delete','Tuples',census.tuples));
  END IF;
  IF commands='[]'::jsonb THEN
   RAISE EXCEPTION 'Registry removal carrier has no exact OLD claim' USING ERRCODE='42501';
  END IF;
  expected:=expected||jsonb_build_object(census.id,jsonb_build_object('binding',census.id,
   'active',true,'additive',false,'desired','[]'::jsonb,'live',commands,'expired',commands));
  proofs:=proofs||jsonb_build_object(census.id,jsonb_build_object('whole',false,'desired','[]'::jsonb));
 END LOOP;
 FOR item IN SELECT value FROM jsonb_array_elements(p_effects->'bindings') LOOP
  identifier:=item->>'binding';
  IF identifier IS NULL OR NOT (expected ? identifier) OR NOT (item ? 'expires_at')
  OR item - 'expires_at' IS DISTINCT FROM expected->identifier
  OR (item->>'expires_at')::timestamptz IS DISTINCT FROM (carriers->identifier->>'expires_at')::timestamptz THEN
   RAISE EXCEPTION 'Registry removal exceeds exact OLD claims' USING ERRCODE='42501';
  END IF;
  expected:=expected-identifier;
 END LOOP;
 IF expected<>'{}'::jsonb THEN
  RAISE EXCEPTION 'Registry removal omitted exact OLD claims' USING ERRCODE='42501';
 END IF;
 RETURN jsonb_build_object('present',false,'bindings',proofs,'work',work);
END;
$removal$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE recipient record;
BEGIN
 REVOKE ALL ON FUNCTION kaname._authority_resource_registry_removal_v2(jsonb,text,text,jsonb) FROM PUBLIC;
 FOR recipient IN
  SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
  CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) acl
  JOIN pg_catalog.pg_roles r ON r.oid=acl.grantee
  WHERE p.oid='kaname._authority_resource_registry_removal_v2(jsonb,text,text,jsonb)'::regprocedure
   AND acl.grantee<>p.proowner
 LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION kaname._authority_resource_registry_removal_v2(jsonb,text,text,jsonb) FROM %I',recipient.rolname);
 END LOOP;
END;
$private$;
-- +goose StatementEnd

-- The signed FULL catalog pins both the compiler and the private verifier.

-- +goose StatementBegin
DO $repin$
DECLARE item record;edit jsonb;fn regprocedure;before_body text;after_body text;definition text;marker text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Registry removal migration requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('_authority_resource_object_certificate_v2(jsonb,jsonb,jsonb,jsonb)',
 '2fee3ca4c295f09234e4713d849675d966df8f7492260338c9e41d75f0587a83',
 'e94ff21e709591b2b46250f7accb421a904922397f1f1b1c017ad1200334c300',$changes$[
 [
  " project_graph jsonb; project_graph_sources jsonb:='{}'::jsonb;",
  " registry_removal jsonb;project_graph jsonb; project_graph_sources jsonb:='{}'::jsonb;"
 ],
 [
  "p_intent->>'route' NOT IN ('1','2','3')",
  "coalesce(p_intent->>'route','') NOT IN ('1','2','3','5')"
 ],
 [
  " root_graph:=kaname._authority_resource_object_graph_v2(p_index,root_type,model,root_id);\n candidate:=kaname._authority_resource_object_candidates_v2(p_index,root_graph,root_type,root_id,route);",
  " IF route=5 THEN\n  IF model IS DISTINCT FROM (CASE root_type\n   WHEN 'registry.registries' THEN 'registry_registry' WHEN 'registry.repositories' THEN 'registry_repository' END) THEN\n   RAISE EXCEPTION 'noncanonical Registry removal identity' USING ERRCODE='42501';END IF;\n  registry_removal:=kaname._authority_resource_registry_removal_v2(p_index,root_type,root_id,p_effects);\n  IF registry_removal->'present'='true'::jsonb THEN\n   IF p_intent ? 'generation_fingerprint' THEN\n    RAISE EXCEPTION 'live Registry mirror precludes generation discharge by removal' USING ERRCODE='42501';END IF;\n   required:=jsonb_build_object(jsonb_build_array(2,root_type,root_id,'')::text,true);\n   graphs:=jsonb_build_object(jsonb_build_array(root_type,root_id)::text,\n    jsonb_build_object('object_type',root_type,'object_id',root_id,'model_type',model,'present',true,'required',required));\n   carrier:=kaname._authority_resource_carrier_graph_v2(p_index,ARRAY[]::text[],ARRAY[]::text[],ARRAY[]::text[],ARRAY[]::text[]);\n   carrier_scopes:=kaname._authority_resource_carrier_scopes_v2(p_index,carrier->'bindings');\n   RETURN jsonb_build_object('required',required||(carrier->'required')||(carrier_scopes->'required'),\n    'graphs',graphs,'accounts',accounts,'projects',projects,'project_graph_sources',project_graph_sources,\n    'carriers',carrier,'carrier_scopes',carrier_scopes,'global',true,'bindings',proofs,'selected',seen,'additive',false,'work',0);\n  END IF;\n END IF;\n root_graph:=kaname._authority_resource_object_graph_v2(p_index,root_type,model,root_id);\n IF route=5 THEN\n  proofs:=registry_removal->'bindings';work:=(registry_removal->>'work')::integer;\n  SELECT coalesce(jsonb_object_agg(k,true),'{}'::jsonb) INTO seen FROM jsonb_object_keys(proofs) k;\n  candidate:=jsonb_build_object('required','{}'::jsonb,'selected',seen,'additive',false);\n ELSE\n  candidate:=kaname._authority_resource_object_candidates_v2(p_index,root_graph,root_type,root_id,route);\n END IF;"
 ],
 [
  " carriers:=(root_graph->'bindings')||(candidate->'selected');\n FOR item IN SELECT value FROM jsonb_array_elements(p_effects->'bindings') LOOP",
  " carriers:=(root_graph->'bindings')||(candidate->'selected');\n IF route<>5 THEN\n FOR item IN SELECT value FROM jsonb_array_elements(p_effects->'bindings') LOOP"
 ],
 [
  "  RAISE EXCEPTION 'required object carrier omitted' USING ERRCODE='42501';END IF;\n -- Физические fold targets",
  "  RAISE EXCEPTION 'required object carrier omitted' USING ERRCODE='42501';END IF;\n END IF;\n -- Физические fold targets"
 ],
 [
  "'global',carrier_scopes->'global','bindings',proofs",
  "'global',route=5 OR (carrier_scopes->>'global')::boolean,'bindings',proofs"
 ]
]$changes$::jsonb),
 ('_authority_resource_object_prepare_v2(jsonb,integer,integer)',
 '8c85dff180706093bf3253d7c1a049bd17cb353fe8ed8b1a81dea069cdde6296',
 'c6e357e8e25e4074cff7dc795d480a93cf0ff8b08af931de84008c2b64afa6ea',$changes$[
 [
  " IF p_envelope#>>'{intent,route}'='1' THEN",
  " IF p_envelope#>>'{intent,route}' IN ('1','5') THEN"
 ],
 [
  "  generation_holds:=generation->'held_advisory';\n  certificate:=kaname._authority_access_label_generation_graphs_v1",
  "  generation_holds:=generation->'held_advisory';\n  IF p_envelope#>>'{intent,route}'='5' AND jsonb_array_length(generation#>'{capture,roots}')>0\n   AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(generation#>'{capture,roots}') AS root\n    WHERE root#>>'{state,2,root_type}'=p_envelope#>>'{intent,object_type}'\n    AND root#>>'{state,2,root_id}'=p_envelope#>>'{intent,object_id}') THEN\n   RAISE EXCEPTION 'Registry removal cannot close a foreign pending generation' USING ERRCODE='P1034';END IF;\n  certificate:=kaname._authority_access_label_generation_graphs_v1"
 ]
]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
 'b95ee57cd3d92bf3aa79a30249c0818fabdf3af0b41883f4b3fba99839a9e1d2',
 'b5a59f89a4499e435cdbb15a7666bf0478b0e0a3cc3bb0da35145d6d6772d041',$changes$[
 [
  " ('_authority_resource_object_certificate_v2(jsonb,jsonb,jsonb,jsonb)','2fee3ca4c295f09234e4713d849675d966df8f7492260338c9e41d75f0587a83',true,'i',true,'preserve'),",
  " ('_authority_resource_object_certificate_v2(jsonb,jsonb,jsonb,jsonb)','e94ff21e709591b2b46250f7accb421a904922397f1f1b1c017ad1200334c300',true,'i',true,'preserve'),\n ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)','b8902a061fb309a5ce5b0f1b0828c63a0ea7e50afc3a983fbf7c61893e93d5ea',true,'i',true,'private'),"
 ],
 [
  "8c85dff180706093bf3253d7c1a049bd17cb353fe8ed8b1a81dea069cdde6296",
  "c6e357e8e25e4074cff7dc795d480a93cf0ff8b08af931de84008c2b64afa6ea"
 ],
 [
  "  ('_authority_resource_project_graph_v3(jsonb,jsonb,jsonb)','jsonb',3,ARRAY['p_index','p_catalog','p_native']),",
  "  ('_authority_resource_project_graph_v3(jsonb,jsonb,jsonb)','jsonb',3,ARRAY['p_index','p_catalog','p_native']),\n  ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)','jsonb',4,ARRAY['p_index','p_type','p_id','p_effects']),"
 ]
]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
 'c152d2787ea87e6215aecb6dde4720642b503146beb2b3427f2235732a9ee333',
 '90162347c5000f09e22f34f4848666b0e4715b0e394ab5adef46b2a3b01a242d',$changes$[
 [
  "b95ee57cd3d92bf3aa79a30249c0818fabdf3af0b41883f4b3fba99839a9e1d2",
  "b5a59f89a4499e435cdbb15a7666bf0478b0e0a3cc3bb0da35145d6d6772d041"
 ]
]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
 'a778269ffcf08ed1cf10d0c48a7447966a4a2f64dcf3277d39a39c5f1688ddec',
 'b74caa5484a589c5b7cba031782072e8ed9587fffeedf934bc87ef3df31211f3',$changes$[
 [
  "b95ee57cd3d92bf3aa79a30249c0818fabdf3af0b41883f4b3fba99839a9e1d2",
  "b5a59f89a4499e435cdbb15a7666bf0478b0e0a3cc3bb0da35145d6d6772d041"
 ],
 [
  "c152d2787ea87e6215aecb6dde4720642b503146beb2b3427f2235732a9ee333",
  "90162347c5000f09e22f34f4848666b0e4715b0e394ab5adef46b2a3b01a242d"
 ]
]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
 '753aa2051dfdbc4c9b235ca7ab316b73bfb6f45b2186a20cc8f666d3c90818e2',
 '259d66d36b2e4b309605fe00ecea80c30b6b89f46ef288c9ac93923f92b5beda',$changes$[
 [
  "c152d2787ea87e6215aecb6dde4720642b503146beb2b3427f2235732a9ee333",
  "90162347c5000f09e22f34f4848666b0e4715b0e394ab5adef46b2a3b01a242d"
 ]
]$changes$::jsonb),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
 '120942c233365af869e2e52eefaac4db97d4acc11bde2f980f7f4d1c1469904a',
 '8ae1c76ef8c3ea985cbdeb3fa40dab1c2714d5fe1ad059d897c41307a34b98b3',$changes$[
 [
  "753aa2051dfdbc4c9b235ca7ab316b73bfb6f45b2186a20cc8f666d3c90818e2",
  "259d66d36b2e4b309605fe00ecea80c30b6b89f46ef288c9ac93923f92b5beda"
 ]
]$changes$::jsonb)
 ) AS expected(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
  OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'Registry removal predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(after_body)-octet_length(replace(after_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'Registry removal replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||before_body||marker)=0
  OR encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'Registry removal body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
     IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'Registry removal installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Registry removal FULL storage seal failed' USING ERRCODE='55000';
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
  RAISE EXCEPTION 'Registry removal migration requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
 '8ae1c76ef8c3ea985cbdeb3fa40dab1c2714d5fe1ad059d897c41307a34b98b3',
 '120942c233365af869e2e52eefaac4db97d4acc11bde2f980f7f4d1c1469904a',$changes$[
 [
  "259d66d36b2e4b309605fe00ecea80c30b6b89f46ef288c9ac93923f92b5beda",
  "753aa2051dfdbc4c9b235ca7ab316b73bfb6f45b2186a20cc8f666d3c90818e2"
 ]
]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
 '259d66d36b2e4b309605fe00ecea80c30b6b89f46ef288c9ac93923f92b5beda',
 '753aa2051dfdbc4c9b235ca7ab316b73bfb6f45b2186a20cc8f666d3c90818e2',$changes$[
 [
  "90162347c5000f09e22f34f4848666b0e4715b0e394ab5adef46b2a3b01a242d",
  "c152d2787ea87e6215aecb6dde4720642b503146beb2b3427f2235732a9ee333"
 ]
]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
 'b74caa5484a589c5b7cba031782072e8ed9587fffeedf934bc87ef3df31211f3',
 'a778269ffcf08ed1cf10d0c48a7447966a4a2f64dcf3277d39a39c5f1688ddec',$changes$[
 [
  "90162347c5000f09e22f34f4848666b0e4715b0e394ab5adef46b2a3b01a242d",
  "c152d2787ea87e6215aecb6dde4720642b503146beb2b3427f2235732a9ee333"
 ],
 [
  "b5a59f89a4499e435cdbb15a7666bf0478b0e0a3cc3bb0da35145d6d6772d041",
  "b95ee57cd3d92bf3aa79a30249c0818fabdf3af0b41883f4b3fba99839a9e1d2"
 ]
]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
 '90162347c5000f09e22f34f4848666b0e4715b0e394ab5adef46b2a3b01a242d',
 'c152d2787ea87e6215aecb6dde4720642b503146beb2b3427f2235732a9ee333',$changes$[
 [
  "b5a59f89a4499e435cdbb15a7666bf0478b0e0a3cc3bb0da35145d6d6772d041",
  "b95ee57cd3d92bf3aa79a30249c0818fabdf3af0b41883f4b3fba99839a9e1d2"
 ]
]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
 'b5a59f89a4499e435cdbb15a7666bf0478b0e0a3cc3bb0da35145d6d6772d041',
 'b95ee57cd3d92bf3aa79a30249c0818fabdf3af0b41883f4b3fba99839a9e1d2',$changes$[
 [
  "  ('_authority_resource_project_graph_v3(jsonb,jsonb,jsonb)','jsonb',3,ARRAY['p_index','p_catalog','p_native']),\n  ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)','jsonb',4,ARRAY['p_index','p_type','p_id','p_effects']),",
  "  ('_authority_resource_project_graph_v3(jsonb,jsonb,jsonb)','jsonb',3,ARRAY['p_index','p_catalog','p_native']),"
 ],
 [
  "c6e357e8e25e4074cff7dc795d480a93cf0ff8b08af931de84008c2b64afa6ea",
  "8c85dff180706093bf3253d7c1a049bd17cb353fe8ed8b1a81dea069cdde6296"
 ],
 [
  " ('_authority_resource_object_certificate_v2(jsonb,jsonb,jsonb,jsonb)','e94ff21e709591b2b46250f7accb421a904922397f1f1b1c017ad1200334c300',true,'i',true,'preserve'),\n ('_authority_resource_registry_removal_v2(jsonb,text,text,jsonb)','b8902a061fb309a5ce5b0f1b0828c63a0ea7e50afc3a983fbf7c61893e93d5ea',true,'i',true,'private'),",
  " ('_authority_resource_object_certificate_v2(jsonb,jsonb,jsonb,jsonb)','2fee3ca4c295f09234e4713d849675d966df8f7492260338c9e41d75f0587a83',true,'i',true,'preserve'),"
 ]
]$changes$::jsonb),
 ('_authority_resource_object_prepare_v2(jsonb,integer,integer)',
 'c6e357e8e25e4074cff7dc795d480a93cf0ff8b08af931de84008c2b64afa6ea',
 '8c85dff180706093bf3253d7c1a049bd17cb353fe8ed8b1a81dea069cdde6296',$changes$[
 [
  "  generation_holds:=generation->'held_advisory';\n  IF p_envelope#>>'{intent,route}'='5' AND jsonb_array_length(generation#>'{capture,roots}')>0\n   AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(generation#>'{capture,roots}') AS root\n    WHERE root#>>'{state,2,root_type}'=p_envelope#>>'{intent,object_type}'\n    AND root#>>'{state,2,root_id}'=p_envelope#>>'{intent,object_id}') THEN\n   RAISE EXCEPTION 'Registry removal cannot close a foreign pending generation' USING ERRCODE='P1034';END IF;\n  certificate:=kaname._authority_access_label_generation_graphs_v1",
  "  generation_holds:=generation->'held_advisory';\n  certificate:=kaname._authority_access_label_generation_graphs_v1"
 ],
 [
  " IF p_envelope#>>'{intent,route}' IN ('1','5') THEN",
  " IF p_envelope#>>'{intent,route}'='1' THEN"
 ]
]$changes$::jsonb),
 ('_authority_resource_object_certificate_v2(jsonb,jsonb,jsonb,jsonb)',
 'e94ff21e709591b2b46250f7accb421a904922397f1f1b1c017ad1200334c300',
 '2fee3ca4c295f09234e4713d849675d966df8f7492260338c9e41d75f0587a83',$changes$[
 [
  "'global',route=5 OR (carrier_scopes->>'global')::boolean,'bindings',proofs",
  "'global',carrier_scopes->'global','bindings',proofs"
 ],
 [
  "  RAISE EXCEPTION 'required object carrier omitted' USING ERRCODE='42501';END IF;\n END IF;\n -- Физические fold targets",
  "  RAISE EXCEPTION 'required object carrier omitted' USING ERRCODE='42501';END IF;\n -- Физические fold targets"
 ],
 [
  " carriers:=(root_graph->'bindings')||(candidate->'selected');\n IF route<>5 THEN\n FOR item IN SELECT value FROM jsonb_array_elements(p_effects->'bindings') LOOP",
  " carriers:=(root_graph->'bindings')||(candidate->'selected');\n FOR item IN SELECT value FROM jsonb_array_elements(p_effects->'bindings') LOOP"
 ],
 [
  " IF route=5 THEN\n  IF model IS DISTINCT FROM (CASE root_type\n   WHEN 'registry.registries' THEN 'registry_registry' WHEN 'registry.repositories' THEN 'registry_repository' END) THEN\n   RAISE EXCEPTION 'noncanonical Registry removal identity' USING ERRCODE='42501';END IF;\n  registry_removal:=kaname._authority_resource_registry_removal_v2(p_index,root_type,root_id,p_effects);\n  IF registry_removal->'present'='true'::jsonb THEN\n   IF p_intent ? 'generation_fingerprint' THEN\n    RAISE EXCEPTION 'live Registry mirror precludes generation discharge by removal' USING ERRCODE='42501';END IF;\n   required:=jsonb_build_object(jsonb_build_array(2,root_type,root_id,'')::text,true);\n   graphs:=jsonb_build_object(jsonb_build_array(root_type,root_id)::text,\n    jsonb_build_object('object_type',root_type,'object_id',root_id,'model_type',model,'present',true,'required',required));\n   carrier:=kaname._authority_resource_carrier_graph_v2(p_index,ARRAY[]::text[],ARRAY[]::text[],ARRAY[]::text[],ARRAY[]::text[]);\n   carrier_scopes:=kaname._authority_resource_carrier_scopes_v2(p_index,carrier->'bindings');\n   RETURN jsonb_build_object('required',required||(carrier->'required')||(carrier_scopes->'required'),\n    'graphs',graphs,'accounts',accounts,'projects',projects,'project_graph_sources',project_graph_sources,\n    'carriers',carrier,'carrier_scopes',carrier_scopes,'global',true,'bindings',proofs,'selected',seen,'additive',false,'work',0);\n  END IF;\n END IF;\n root_graph:=kaname._authority_resource_object_graph_v2(p_index,root_type,model,root_id);\n IF route=5 THEN\n  proofs:=registry_removal->'bindings';work:=(registry_removal->>'work')::integer;\n  SELECT coalesce(jsonb_object_agg(k,true),'{}'::jsonb) INTO seen FROM jsonb_object_keys(proofs) k;\n  candidate:=jsonb_build_object('required','{}'::jsonb,'selected',seen,'additive',false);\n ELSE\n  candidate:=kaname._authority_resource_object_candidates_v2(p_index,root_graph,root_type,root_id,route);\n END IF;",
  " root_graph:=kaname._authority_resource_object_graph_v2(p_index,root_type,model,root_id);\n candidate:=kaname._authority_resource_object_candidates_v2(p_index,root_graph,root_type,root_id,route);"
 ],
 [
  "coalesce(p_intent->>'route','') NOT IN ('1','2','3','5')",
  "p_intent->>'route' NOT IN ('1','2','3')"
 ],
 [
  " registry_removal jsonb;project_graph jsonb; project_graph_sources jsonb:='{}'::jsonb;",
  " project_graph jsonb; project_graph_sources jsonb:='{}'::jsonb;"
 ]
]$changes$::jsonb)
 ) AS expected(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
  OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'Registry removal predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(after_body)-octet_length(replace(after_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'Registry removal replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||before_body||marker)=0
  OR encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'Registry removal body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
     IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'Registry removal installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Registry removal FULL storage seal failed' USING ERRCODE='55000';
 END IF;
END;
$repin$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_resource_registry_removal_v2(jsonb,text,text,jsonb);
