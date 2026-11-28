-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- Each comparison runs against the finite predicate also read in RR. Locks
-- on the backing relations protect both existing rows and empty predicates.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_child_grant_source_v1(p_source jsonb,p_invoker oid)
RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $source$
DECLARE
 kind integer:=(p_source->>'kind')::integer; typ text:=p_source->>'type'; identifier text:=p_source->>'id';
 relation_name text; predicate text; required_type text; statement text; row_image text; relation_qualifier text;
 expected jsonb:=p_source->'states'; actual jsonb; wanted integer;
BEGIN
 IF jsonb_typeof(expected) IS DISTINCT FROM 'array' OR p_source->>'projection' IS DISTINCT FROM ''
  OR coalesce(typ,'')='' OR coalesce(identifier,'')='' OR octet_length(typ)+octet_length(identifier)>32768
  OR typ COLLATE "C" ~ '[[:space:][:cntrl:]:#*]' OR identifier COLLATE "C" ~ '[[:space:][:cntrl:]:#*]' THEN
  RAISE EXCEPTION 'child Grant source coordinates invalid' USING ERRCODE='42501';
 END IF;
 wanted:=jsonb_array_length(expected);
 CASE kind
 WHEN 1 THEN relation_name:='projects';predicate:='r.id=$2';required_type:='project';
 WHEN 2 THEN relation_name:='resource_mirror';predicate:='r.object_type=$1 AND r.object_id=$2';
 WHEN 3 THEN relation_name:='resource_parent_edge';predicate:='r.object_type=$1 AND r.object_id=$2';
 WHEN 4 THEN relation_name:='resource_registration_scope';predicate:='r.object_type=$1 AND r.object_id=$2';
 WHEN 5 THEN relation_name:='object_project_binding';predicate:='r.object_type=$1 AND r.object_id=$2';
 WHEN 6 THEN relation_name:='relation_fact';predicate:='r.object_type=$1 AND r.object_id=$2';
 WHEN 7 THEN relation_name:='resource_parent_edge';predicate:='r.parent_type=$1 AND r.parent_id=$2';
 WHEN 8 THEN relation_name:='access_bindings';predicate:='r.id=$2';required_type:='binding';
 WHEN 9 THEN relation_name:='access_binding_subjects';predicate:='r.binding_id=$2';required_type:='binding';
 WHEN 10 THEN relation_name:='access_binding_target_members';predicate:='r.binding_id=$2';required_type:='binding';
 WHEN 11 THEN relation_name:='access_binding_emitted_tuples';predicate:='r.binding_id=$2';required_type:='binding';
 WHEN 12 THEN relation_name:='roles';predicate:='r.id=$2';required_type:='role';
 WHEN 13 THEN relation_name:='role_rule_selectors';predicate:='r.role_id=$2';required_type:='role';
 WHEN 14 THEN relation_name:='role_verb';predicate:='r.role_id=$2';required_type:='role';
 WHEN 15 THEN relation_name:='role_rule_ref';predicate:='r.role_id=$2';required_type:='role';
 WHEN 16 THEN relation_name:='role_create_binding_rule';predicate:='r.role_id=$2';required_type:='role';
 WHEN 17 THEN relation_name:='role_bind_role_rule';predicate:='r.role_id=$2';required_type:='role';
 WHEN 19 THEN relation_name:='access_bindings';predicate:='r.revoked_at IS NULL AND r.target->''resources'' @> jsonb_build_array(jsonb_build_object(''type'',$1::text,''id'',$2::text))';
 WHEN 21 THEN relation_name:='access_binding_target_members';predicate:='r.object_type=$1 AND r.object_id=$2';
 WHEN 22 THEN relation_name:='access_binding_emitted_tuples';predicate:='r.member_object_type=$1 AND r.member_object_id=$2';
 WHEN 25 THEN relation_name:='resource_registration_pointer';predicate:='r.object_type=$1 AND r.object_id=$2';
 WHEN 26 THEN relation_name:='producer_source_receipt';predicate:='r.object_type=$1 AND r.object_id=$2';
 WHEN 27 THEN relation_name:='public_read_publication';predicate:='r.object_type=$1 AND r.object_id=$2';
 WHEN 28 THEN relation_name:='resource_registration_retirement';predicate:='r.object_type=$1 AND r.object_id=$2';
 WHEN 30 THEN
  relation_name:=CASE typ WHEN 'iam.account' THEN 'accounts' WHEN 'iam.project' THEN 'projects'
   WHEN 'iam.role' THEN 'roles' WHEN 'iam.group' THEN 'groups' WHEN 'iam.serviceAccount' THEN 'service_accounts'
   WHEN 'iam.user' THEN 'users' WHEN 'iam.accessBinding' THEN 'access_bindings' END;
  predicate:='r.id=$2';
 WHEN 31 THEN relation_name:='memberships';predicate:='r.user_id=$2';required_type:='iam.user';
 WHEN 35 THEN relation_name:='access_binding_emitted_tuples';predicate:='r.object=$1::text||'':''||$2::text';
 WHEN 36 THEN relation_name:='cluster_admin_grants';predicate:='r.cluster_id=$2';required_type:='cluster';
 WHEN 37 THEN relation_name:='role_selector_verbs_pending';predicate:='r.role_id=$2';required_type:='role';
 WHEN 50 THEN relation_name:='access_bindings';predicate:='r.resource_type=$1 AND r.resource_id IS DISTINCT FROM $2 AND r.role_id IS NOT NULL';required_type:='cluster';
 WHEN 52 THEN relation_name:='clusters';predicate:='r.id=$2';required_type:='cluster';
 WHEN 54 THEN relation_name:='access_bindings';predicate:='r.resource_type=$1 AND r.resource_id IS DISTINCT FROM $2 AND r.role_id IS NULL';required_type:='cluster';
 WHEN 59 THEN relation_name:='resource_scope_edge';predicate:='r.object_type=$1 AND r.object_id=$2';
 WHEN 60 THEN relation_name:='access_bindings';predicate:='r.resource_type=$1 AND r.resource_id=$2';
 ELSE RAISE EXCEPTION 'unknown child Grant source kind' USING ERRCODE='42501';
 END CASE;
 IF relation_name IS NULL OR (required_type IS NOT NULL AND typ<>required_type)
  OR (kind IN (50,52,54) AND identifier<>'cluster_root')
  OR NOT has_table_privilege(p_invoker,to_regclass(format('kaname.%I',relation_name)),'SELECT') THEN
  RAISE EXCEPTION 'child Grant source reader or coordinate invalid' USING ERRCODE='42501';
 END IF;
 row_image:=CASE WHEN kind=59 THEN 'to_jsonb(r)::text'
  ELSE 'jsonb_build_array(r.xmin::text,r.ctid::text,to_jsonb(r))::text' END;
 relation_qualifier:=CASE WHEN kind=59 THEN '' ELSE 'ONLY ' END;
 statement:=format('SELECT coalesce(jsonb_agg(s ORDER BY s COLLATE "C"),''[]''::jsonb) FROM
  (SELECT %s s FROM %skaname.%I r WHERE $1::text IS NOT NULL AND (%s) LIMIT $3) bounded',
  row_image,relation_qualifier,relation_name,predicate);
 EXECUTE statement INTO actual USING typ,identifier,wanted+1;
 IF actual IS DISTINCT FROM expected THEN
  RAISE EXCEPTION 'child Grant source population changed' USING ERRCODE='P1034';
 END IF;
 RETURN wanted;
END
$source$;
-- +goose StatementEnd

-- The original child prewait owns the canonical advisory order and the
-- frozen preparation. Additional relation locks are acquired NOWAIT after
-- prewait so no other admission can induce a reverse wait while they are held.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_child_grant_hold_v1(p_request jsonb)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $hold$
DECLARE
 m jsonb; prepared jsonb; witness jsonb; census jsonb; held jsonb:='[]'; source jsonb; candidate jsonb; scope jsonb;
 seen jsonb:='{}'; key text; item record; relation_oid regclass; receipt jsonb; parent_queue jsonb;
 child_type text; child_model text; child_id text; parent_model text; parent_id text; invoker oid;
 rows_left integer:=(p_request->>'rows')::integer; reads_left integer:=(p_request->>'reads')::integer;
 used_rows integer:=0; used_reads integer:=1; depth integer:=0; frontier jsonb; node jsonb; edge jsonb;
 binding_ids text[]; role_ids text[]; id text; kind integer;
 relations constant text[]:=ARRAY[
  'access_binding_emitted_tuples','access_binding_subjects','access_binding_target_members','access_bindings',
  'accounts','authority_access_label_definition','authority_access_label_dirty_fact','authority_access_label_dirty_root',
  'authority_access_label_value','authority_role_access_label_rule','catalog_module','catalog_resource','catalog_verb',
  'cluster_admin_grants','clusters','group_members','groups','memberships','object_project_binding',
  'producer_source_receipt','projects','public_read_publication','relation_fact','resource_mirror','resource_parent_edge',
  'resource_registration_pointer','resource_registration_retirement','resource_registration_scope',
  'role_bind_role_rule','role_create_binding_rule','role_rule_ref','role_rule_selectors','role_selector_verbs_pending',
  'role_verb','roles','service_accounts','users'];
 relation_name text;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF rows_left IS NULL OR rows_left NOT BETWEEN 1 AND 100000 OR reads_left IS NULL OR reads_left NOT BETWEEN 1 AND 4096
  OR octet_length(p_request::text)>16777216 THEN
  RAISE EXCEPTION 'child Grant hold budget exceeded' USING ERRCODE='54000';
 END IF;
 m:=kaname._authority_resource_manifest_v2();
 prepared:=m#>'{registration_body,prepared}';
 witness:=prepared->'witness';
 census:=p_request->'sources';
 child_type:=m#>>'{intent,resource_type}';child_model:=witness->>'child_model';child_id:=m#>>'{intent,resource_id}';
 parent_model:=witness->>'parent_model';parent_id:=witness->>'parent_id';
 invoker:=(m->>'invoker_oid')::oid;
 IF p_request-ARRAY['intent','sources','epochs','rows','reads']<>'{}'::jsonb
  OR m->>'state' IS DISTINCT FROM 'prepared' OR m->>'decision_at' IS NOT NULL
  OR m->>'mode' IS DISTINCT FROM 'global' OR m->>'consumer_profile' IS DISTINCT FROM 'resource_source_pending'
  OR m#>>'{intent,kind}' IS DISTINCT FROM 'child_registration' OR m->'intent' IS DISTINCT FROM p_request->'intent'
  OR prepared->'intent' IS DISTINCT FROM m->'intent' OR m->>'registration_authority' IS NOT NULL
  OR m->'writes' IS DISTINCT FROM '[]'::jsonb OR witness->>'child_version' IS NOT NULL
  OR child_model IS NULL OR parent_model IS NULL OR parent_id IS NULL
  OR jsonb_typeof(census) IS DISTINCT FROM 'array' OR jsonb_array_length(census) NOT BETWEEN 1 AND 4095
  OR jsonb_typeof(p_request->'epochs') IS DISTINCT FROM 'object'
  OR p_request->'epochs' IS DISTINCT FROM prepared->'native_epochs' OR NOT (p_request->'epochs') ? '*'
  OR NOT (p_request->'epochs') ? ('user:'||(m#>>'{intent,actor}')) THEN
  RAISE EXCEPTION 'child Grant hold requires its matching pending create' USING ERRCODE='42501';
 END IF;
 IF witness->>'closed_at' IS NOT NULL OR (witness->>'live_children')::integer >= (witness#>>'{policy,MaxChildren}')::integer THEN
  RETURN jsonb_build_object('held',false,'rows',0,'reads',1);
 END IF;
 IF jsonb_array_length(m->'held_relations')+cardinality(relations)>256 OR
  cardinality(relations)+jsonb_array_length(census)+jsonb_array_length(m->'held_advisory')+
  (SELECT count(*) FROM jsonb_object_keys(p_request->'epochs'))+used_reads>reads_left THEN
  RAISE EXCEPTION 'child Grant hold relation budget exceeded' USING ERRCODE='54000';
 END IF;
 used_reads:=used_reads+jsonb_array_length(m->'held_advisory');
 FOR key IN SELECT k FROM jsonb_object_keys(p_request->'epochs') k ORDER BY k COLLATE "C" LOOP
  IF NOT (m->'epoch_share_keys' ? key OR m->'epoch_write_keys' ? key)
   OR (m#>'{epoch_lock_witness,policy_before}')->key IS DISTINCT FROM (p_request->'epochs')->key
   OR (m#>'{epoch_lock_witness,policy_after}')->key IS DISTINCT FROM (m->'native_epochs')->key THEN
   RAISE EXCEPTION 'child Grant policy witness differs' USING ERRCODE='42501';
  END IF;
  PERFORM kaname._authority_resource_preheld_key_v2(1262569296,key,m->'epoch_write_keys' ? key);
  used_reads:=used_reads+1;
 END LOOP;
 FOREACH relation_name IN ARRAY relations LOOP
  relation_oid:=to_regclass(format('kaname.%I',relation_name));
  IF NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=relation_oid AND c.relowner=current_user::regrole
   AND c.relkind='r' AND c.relpersistence='p' AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules)
   AND NOT EXISTS(SELECT FROM pg_inherits h WHERE h.inhparent=c.oid OR h.inhrelid=c.oid)) THEN
   RAISE EXCEPTION 'child Grant storage differs' USING ERRCODE='42501';
  END IF;
  EXECUTE format('LOCK TABLE ONLY %s IN SHARE MODE NOWAIT',relation_oid);
  held:=held||jsonb_build_array(jsonb_build_object('oid',relation_oid::oid,'mode','ShareLock'));
  used_reads:=used_reads+1;
 END LOOP;
 FOR source IN SELECT value FROM jsonb_array_elements(census) LOOP
  key:=jsonb_build_array(source->'kind',source->'type',source->'id','')::text;
  IF seen ? key OR source-ARRAY['kind','type','id','projection','states']<>'{}'::jsonb
   OR jsonb_typeof(source->'states') IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'child Grant source key duplicated or invalid' USING ERRCODE='42501';
  END IF;
  used_rows:=used_rows+1+2*jsonb_array_length(source->'states');used_reads:=used_reads+1;
  IF used_rows>rows_left OR used_reads>reads_left THEN
   RAISE EXCEPTION 'child Grant source budget exceeded' USING ERRCODE='54000';
  END IF;
  PERFORM kaname._authority_child_grant_source_v1(source,invoker);
  seen:=seen||jsonb_build_object(key,source->'states');
 END LOOP;
 -- Verify the focal absence and prove the complete serving frontier from
 -- the held rows. Each outgoing edge census includes empty terminal nodes.
 FOR item IN SELECT * FROM (VALUES (2,child_type),(22,child_type),(3,child_model),(4,child_model),
  (6,child_model),(7,child_model),(35,child_model),(59,child_model)) AS required(kind,typ) LOOP
  IF seen->(jsonb_build_array(item.kind,item.typ,child_id,'')::text) IS DISTINCT FROM '[]'::jsonb THEN
   RAISE EXCEPTION 'child Grant focal absence omitted' USING ERRCODE='42501';
  END IF;
 END LOOP;
 IF NOT (seen ?& ARRAY[jsonb_build_array(19,child_type,child_id,'')::text,
  jsonb_build_array(21,child_type,child_id,'')::text,jsonb_build_array(60,child_model,child_id,'')::text,
  '[50, "cluster", "cluster_root", ""]','[54, "cluster", "cluster_root", ""]',
  '[60, "cluster", "cluster_root", ""]']) THEN
  RAISE EXCEPTION 'child Grant focal carrier census omitted' USING ERRCODE='42501';
 END IF;
 FOR item IN SELECT * FROM (VALUES (25,'active'),(26,'active'),(27,'published')) activity(kind,live) LOOP
  source:=seen->(jsonb_build_array(item.kind,child_model,child_id,'')::text);
  IF jsonb_typeof(source) IS DISTINCT FROM 'array' OR EXISTS(
   SELECT FROM jsonb_array_elements(source) v WHERE ((v#>>'{}')::jsonb->2)->(item.live) IS DISTINCT FROM 'false'::jsonb
  ) THEN
   RAISE EXCEPTION 'child Grant focal producer absence omitted' USING ERRCODE='42501';
  END IF;
 END LOOP;
 candidate:=kaname._authority_child_registration_sources_v1(witness,prepared->'source_index',prepared->'catalog',prepared->'catalog_rows')->'certificate';
 SELECT jsonb_agg(jsonb_build_array(split_part(link,':',1),split_part(link,':',2)) ORDER BY ord)
 INTO parent_queue FROM jsonb_array_elements_text(candidate#>'{command,parent_chain}') WITH ORDINALITY edge_link(link,ord);
 IF jsonb_typeof(parent_queue) IS DISTINCT FROM 'array' OR parent_queue->0 IS DISTINCT FROM jsonb_build_array(parent_model,parent_id) THEN
  RAISE EXCEPTION 'child Grant prospective stored chain differs' USING ERRCODE='42501';
 END IF;
 FOR scope IN SELECT value FROM jsonb_array_elements(candidate->'new_scopes') LOOP
  IF NOT seen ? (jsonb_build_array(60,'account',scope->>'AccountID','')::text)
   OR (coalesce(scope->>'ProjectID','')<>'' AND NOT seen ? (jsonb_build_array(60,'project',scope->>'ProjectID','')::text)) THEN
   RAISE EXCEPTION 'child Grant registration scopes omitted' USING ERRCODE='42501';
  END IF;
  used_rows:=used_rows+1;
 END LOOP;
 frontier:='{}';
 WHILE depth<jsonb_array_length(parent_queue) LOOP
  node:=parent_queue->depth;depth:=depth+1;
  used_rows:=used_rows+1;
  IF used_rows>rows_left THEN RAISE EXCEPTION 'child Grant frontier budget exceeded' USING ERRCODE='54000'; END IF;
  IF frontier ? node::text THEN CONTINUE; END IF;
  IF node=jsonb_build_array(child_model,child_id) OR jsonb_array_length(parent_queue)>4096 OR
   NOT (seen ?& ARRAY[(jsonb_build_array(3)||node||jsonb_build_array(''))::text,
    (jsonb_build_array(6)||node||jsonb_build_array(''))::text,
    (jsonb_build_array(35)||node||jsonb_build_array(''))::text,
    (jsonb_build_array(59)||node||jsonb_build_array(''))::text,
    (jsonb_build_array(60)||node||jsonb_build_array(''))::text]) THEN
   RAISE EXCEPTION 'child Grant serving frontier omitted' USING ERRCODE='42501';
  END IF;
  frontier:=frontier||jsonb_build_object(node::text,true);
  FOR edge IN SELECT (value#>>'{}')::jsonb FROM
   jsonb_array_elements(seen->((jsonb_build_array(59)||node||jsonb_build_array(''))::text)) LOOP
   parent_queue:=parent_queue||jsonb_build_array(jsonb_build_array(edge->'parent_type',edge->'parent_id'));
  END LOOP;
 END LOOP;
 -- Carrier IDs come from held rows, including target members and the
 -- independent ledger; callers cannot omit role children by hiding an ID.
 SELECT coalesce(array_agg(DISTINCT row_id),'{}') INTO binding_ids FROM (
  SELECT CASE WHEN (j.k::jsonb->>0)::integer IN (21,35) THEN row_data->>'binding_id'
   ELSE row_data->>'id' END AS row_id
  FROM jsonb_each(seen) j(k,states)
  CROSS JOIN LATERAL jsonb_array_elements(j.states) state
  CROSS JOIN LATERAL (SELECT (state#>>'{}')::jsonb->2 AS row_data) x
  WHERE (j.k::jsonb->>0)::integer IN (19,21,35,50,54,60)
   AND ((j.k::jsonb->>0)::integer IN (21,35) OR row_data->>'status'<>'REVOKED')
 ) carrier_rows;
 IF cardinality(binding_ids)>16384 THEN
  RAISE EXCEPTION 'child Grant carrier count exceeded' USING ERRCODE='54000';
 END IF;
 FOREACH id IN ARRAY binding_ids LOOP
  IF jsonb_array_length(seen->(jsonb_build_array(8,'binding',id,'')::text)) IS DISTINCT FROM 1 OR
   NOT seen ? (jsonb_build_array(9,'binding',id,'')::text) THEN
   RAISE EXCEPTION 'child Grant carrier and subject census omitted' USING ERRCODE='42501';
  END IF;
 END LOOP;
 SELECT coalesce(array_agg(DISTINCT role_id) FILTER (WHERE role_id IS NOT NULL),'{}') INTO role_ids
 FROM (SELECT ((seen#>>ARRAY[jsonb_build_array(8,'binding',b,'')::text,'0'])::jsonb#>>'{2,role_id}') role_id
  FROM unnest(binding_ids) AS b) roles;
 FOREACH id IN ARRAY role_ids LOOP
  IF jsonb_array_length(seen->(jsonb_build_array(12,'role',id,'')::text)) IS DISTINCT FROM 1 THEN
   RAISE EXCEPTION 'child Grant role census omitted' USING ERRCODE='42501';
  END IF;
  FOREACH kind IN ARRAY ARRAY[13,14,15,16,17,37] LOOP
   IF NOT seen ? (jsonb_build_array(kind,'role',id,'')::text) THEN
    RAISE EXCEPTION 'child Grant role projection census omitted' USING ERRCODE='42501';
   END IF;
  END LOOP;
 END LOOP;
 receipt:=jsonb_build_object('nonce',m->'nonce','backend',m->'backend','transaction_id',m->'transaction_id',
  'invoker_oid',m->'invoker_oid','intent',m->'intent','epochs',m->'native_epochs',
  'sources_sha256',encode(sha256(convert_to(census::text,'UTF8')),'hex'));
 UPDATE ONLY pg_temp.kaname_authority_resource_manifest
 SET registration_authority=jsonb_build_object('child_grant',receipt),held_relations=m->'held_relations'||held
 WHERE state='prepared' AND nonce=m->>'nonce' AND registration_body->'prepared'=prepared AND registration_authority IS NULL;
 IF NOT FOUND THEN RAISE EXCEPTION 'child Grant hold escaped preparation' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object('held',true,'rows',used_rows,'reads',used_reads);
EXCEPTION WHEN lock_not_available THEN
 RAISE EXCEPTION 'child Grant source is busy' USING ERRCODE='40001';
END
$hold$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_child_grant_read_v1(p_request jsonb)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $read$
DECLARE result jsonb; m jsonb; selected jsonb; held jsonb;
BEGIN
 IF p_request-ARRAY['intent','rows','reads','bytes']<>'{}'::jsonb THEN
  RAISE EXCEPTION 'child Grant projection arguments invalid' USING ERRCODE='42501';
 END IF;
 result:=kaname._authority_child_registration_grant_projection_v1(p_request->'intent',
  (p_request->>'rows')::integer,(p_request->>'reads')::integer,(p_request->>'bytes')::integer);
 IF result->>'outcome'='create' THEN
  m:=kaname._authority_resource_manifest_v2();
  selected:=m#>'{registration_body,selected}';
  held:=m#>'{registration_authority,child_grant}';
  IF jsonb_typeof(held) IS DISTINCT FROM 'object' OR held ? 'selected'
   OR (held->'nonce',held->'backend',held->'transaction_id',held->'invoker_oid',held->'intent',held->'epochs')
    IS DISTINCT FROM (m->'nonce',m->'backend',m->'transaction_id',m->'invoker_oid',m->'intent',m->'native_epochs') THEN
   RAISE EXCEPTION 'child Grant create projection lacks source custody' USING ERRCODE='42501';
  END IF;
  UPDATE ONLY pg_temp.kaname_authority_resource_manifest
  SET registration_authority=jsonb_set(registration_authority,'{child_grant,selected}',
   jsonb_build_object('decision_at',m->'decision_at','source_version',selected->'source_version',
    'certificate_sha256',encode(sha256(convert_to((selected->'certificate')::text,'UTF8')),'hex')))
  WHERE state='final' AND nonce=m->>'nonce' AND registration_authority->'child_grant'=held;
  IF NOT FOUND THEN RAISE EXCEPTION 'child Grant projection escaped source custody' USING ERRCODE='42501'; END IF;
 END IF;
 RETURN result;
END
$read$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE f regprocedure; entry record;
BEGIN
 FOR f IN SELECT unnest(ARRAY['kaname._authority_child_grant_source_v1(jsonb,oid)'::regprocedure,
  'kaname._authority_child_grant_hold_v1(jsonb)'::regprocedure,'kaname._authority_child_grant_read_v1(jsonb)'::regprocedure]) LOOP
  FOR entry IN SELECT a.grantee,r.rolname FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
   LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE p.oid=f AND a.grantee<>p.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',f,CASE WHEN entry.grantee=0 THEN 'PUBLIC' ELSE quote_ident(entry.rolname) END);
  END LOOP;
 END LOOP;
END
$acl$;
-- +goose StatementEnd



-- Exact body and storage pins. Keep the existing runtime ACL on the public entry.
-- +goose StatementBegin
DO $pins$
DECLARE entry record;oid_value regprocedure;current_body text;new_body text;definition text;marker text;edit text[];
BEGIN
 FOR entry IN SELECT * FROM (VALUES
  ('_authority_child_registration_begin_body_v1(jsonb)','23d1cf16c9baaafb585de00185a2c73dbcb72a6e0b59f6373fed171a838aa578','e49aaf94eebc4971700e25f55b468af57ebebe1f13ba9c3332cfb115c4328298',
   ARRAY[ARRAY[$before$ IF outcome='create' THEN
  packed:=selected->'registration_body';$before$,$after$ IF outcome='create' THEN
  IF (m#>'{registration_authority,child_grant,selected}') IS DISTINCT FROM
   jsonb_build_object('decision_at',m->'decision_at','source_version',selected->'source_version',
    'certificate_sha256',encode(sha256(convert_to((selected->'certificate')::text,'UTF8')),'hex')) THEN
   RAISE EXCEPTION 'child registration create requires its held Grant projection' USING ERRCODE='42501';
  END IF;
  packed:=selected->'registration_body';$after$]]),
  ('authority_child_registration_begin_body_v1(jsonb)','bf7b041190118779c428cbd9bb6a6be6fed8f840f5c571c54f057115343425f9','d5a0b1dc93e9b2e8eeb3e42993a34895767ff4efac80151fc9bd6e58ac420bca',
   ARRAY[ARRAY[$before$ SELECT kaname._authority_child_registration_begin_body_v1(p_intent);$before$,$after$ SELECT CASE
  WHEN p_intent ? 'child_grant_hold' AND p_intent-ARRAY['child_grant_hold']='{}'::jsonb
   THEN kaname._authority_child_grant_hold_v1(p_intent->'child_grant_hold')
  WHEN p_intent ? 'child_grant_projection' AND p_intent-ARRAY['child_grant_projection']='{}'::jsonb
   THEN kaname._authority_child_grant_read_v1(p_intent->'child_grant_projection')
  ELSE kaname._authority_child_registration_begin_body_v1(p_intent)
 END;$after$]]),
  ('_authority_child_runtime_storage_v1()','34e6b08a8a368a89f6c6afe61393a7b526b5ecc0482627c67005fa9db7c4fdf7','9752f3329609cd9b0c6677c1c5a052de6b97824a0bc479065934455b0af30989',
   ARRAY[ARRAY[$before$23d1cf16c9baaafb585de00185a2c73dbcb72a6e0b59f6373fed171a838aa578$before$,$after$e49aaf94eebc4971700e25f55b468af57ebebe1f13ba9c3332cfb115c4328298$after$],
    ARRAY[$before$bf7b041190118779c428cbd9bb6a6be6fed8f840f5c571c54f057115343425f9$before$,$after$d5a0b1dc93e9b2e8eeb3e42993a34895767ff4efac80151fc9bd6e58ac420bca$after$],
    ARRAY[$before$  ('_authority_child_registration_begin_body_v1(jsonb)'$before$,$after$  ('_authority_child_grant_source_v1(jsonb,oid)','e5fa38180f49b814a9b1abcb6492b805c6022ad35f6e657d74b369452e42cff2',false,'v','plpgsql'),
  ('_authority_child_grant_hold_v1(jsonb)','5a4724782f5061b58602b631f1e2601f5c883f0d25ee4a656ca8a850e0759464',false,'v','plpgsql'),
  ('_authority_child_grant_read_v1(jsonb)','29f39811d02a70b24fa2dada6f08fb74e8aa98b9b10d9aabc28c09ad6613ed03',false,'v','plpgsql'),
  ('_authority_child_registration_grant_projection_v1(jsonb,integer,integer,integer)','4314743fdd5cc3464781d6ea813864c32649c3376a65da1119a8c54e9da22f4e',false,'v','plpgsql'),
  ('_authority_child_registration_begin_body_v1(jsonb)'$after$]]),
  ('_authority_full_contract_storage_v3()','9592255d95ac565ceab8f8dfbfffd9251f2bd7304af0da702490f5049e404bc8','3856a9141772b2008f6264be48b5b856d884fcbe9bfaff34b69204f882a5502f',
   ARRAY[ARRAY[$before$34e6b08a8a368a89f6c6afe61393a7b526b5ecc0482627c67005fa9db7c4fdf7$before$,$after$9752f3329609cd9b0c6677c1c5a052de6b97824a0bc479065934455b0af30989$after$]]),
  ('authority_metadata_service_account_access_label_ready_v1()','74e0dd370b8491f3de714295d2f62f4185ed5e4f466f8f4dac83225f97f23525','c1cbccad6b07bc42de0b627ab51c443d6a94030c55c3d00564751a0675a7767b',
   ARRAY[ARRAY[$before$9592255d95ac565ceab8f8dfbfffd9251f2bd7304af0da702490f5049e404bc8$before$,$after$3856a9141772b2008f6264be48b5b856d884fcbe9bfaff34b69204f882a5502f$after$]]),
  ('_authority_metadata_user_exports_v1(oid,boolean)','91e7b113dfb228386ec0710fa1487446a441cd2e1b2d62441af5d12accc0c3bd','48cfd5f761c56df302635d7305cab8ab669c9f488ba3bd1404ff474cbd80cbb6',
   ARRAY[ARRAY[$before$9592255d95ac565ceab8f8dfbfffd9251f2bd7304af0da702490f5049e404bc8$before$,$after$3856a9141772b2008f6264be48b5b856d884fcbe9bfaff34b69204f882a5502f$after$]]),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','436038f1d6cdff2d09372eb2f6b91d59d33b009695281c070f7c1d8f3f26a0ee','2651a5b9e0f020d9682ba630af4a41d6bb695fe9a1888d3dc98352c12d5f3c41',
   ARRAY[ARRAY[$before$91e7b113dfb228386ec0710fa1487446a441cd2e1b2d62441af5d12accc0c3bd$before$,$after$48cfd5f761c56df302635d7305cab8ab669c9f488ba3bd1404ff474cbd80cbb6$after$]])
 ) AS changes(signature,before_sha,after_sha,edits) LOOP
  oid_value:=to_regprocedure('kaname.'||entry.signature);
  SELECT prosrc,pg_get_functiondef(oid) INTO STRICT current_body,definition
   FROM pg_proc WHERE oid=oid_value AND proowner=current_user::regrole;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex')<>entry.before_sha THEN
   RAISE EXCEPTION 'child Grant previous pin differs for %',oid_value;
  END IF;
  new_body:=current_body;
  FOREACH edit SLICE 1 IN ARRAY entry.edits LOOP
   IF (length(new_body)-length(replace(new_body,edit[1],'')))<>length(edit[1]) THEN
    RAISE EXCEPTION 'child Grant body patch differs for %',oid_value;
   END IF;
   new_body:=replace(new_body,edit[1],edit[2]);
  END LOOP;
  IF encode(sha256(convert_to(new_body,'UTF8')),'hex')<>entry.after_sha THEN
   RAISE EXCEPTION 'child Grant target pin differs for %',oid_value;
  END IF;
  marker:=substring(left(definition,strpos(definition,current_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||current_body||marker)=0 THEN
   RAISE EXCEPTION 'child Grant source delimiter differs for %',oid_value USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||current_body||marker,quote_literal(new_body));
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p WHERE p.oid=oid_value)
   IS DISTINCT FROM entry.after_sha THEN
   RAISE EXCEPTION 'child Grant installed pin differs for %',oid_value USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'child Grant full writer closure differs' USING ERRCODE='55000';
 END IF;
END
$pins$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
-- +goose StatementBegin
DO $pins$
DECLARE entry record;oid_value regprocedure;current_body text;new_body text;definition text;marker text;edit text[];
BEGIN
 FOR entry IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','2651a5b9e0f020d9682ba630af4a41d6bb695fe9a1888d3dc98352c12d5f3c41','436038f1d6cdff2d09372eb2f6b91d59d33b009695281c070f7c1d8f3f26a0ee',
   ARRAY[ARRAY[$before$48cfd5f761c56df302635d7305cab8ab669c9f488ba3bd1404ff474cbd80cbb6$before$,$after$91e7b113dfb228386ec0710fa1487446a441cd2e1b2d62441af5d12accc0c3bd$after$]]),
  ('_authority_metadata_user_exports_v1(oid,boolean)','48cfd5f761c56df302635d7305cab8ab669c9f488ba3bd1404ff474cbd80cbb6','91e7b113dfb228386ec0710fa1487446a441cd2e1b2d62441af5d12accc0c3bd',
   ARRAY[ARRAY[$before$3856a9141772b2008f6264be48b5b856d884fcbe9bfaff34b69204f882a5502f$before$,$after$9592255d95ac565ceab8f8dfbfffd9251f2bd7304af0da702490f5049e404bc8$after$]]),
  ('authority_metadata_service_account_access_label_ready_v1()','c1cbccad6b07bc42de0b627ab51c443d6a94030c55c3d00564751a0675a7767b','74e0dd370b8491f3de714295d2f62f4185ed5e4f466f8f4dac83225f97f23525',
   ARRAY[ARRAY[$before$3856a9141772b2008f6264be48b5b856d884fcbe9bfaff34b69204f882a5502f$before$,$after$9592255d95ac565ceab8f8dfbfffd9251f2bd7304af0da702490f5049e404bc8$after$]]),
  ('_authority_full_contract_storage_v3()','3856a9141772b2008f6264be48b5b856d884fcbe9bfaff34b69204f882a5502f','9592255d95ac565ceab8f8dfbfffd9251f2bd7304af0da702490f5049e404bc8',
   ARRAY[ARRAY[$before$9752f3329609cd9b0c6677c1c5a052de6b97824a0bc479065934455b0af30989$before$,$after$34e6b08a8a368a89f6c6afe61393a7b526b5ecc0482627c67005fa9db7c4fdf7$after$]]),
  ('_authority_child_registration_begin_body_v1(jsonb)','e49aaf94eebc4971700e25f55b468af57ebebe1f13ba9c3332cfb115c4328298','23d1cf16c9baaafb585de00185a2c73dbcb72a6e0b59f6373fed171a838aa578',
   ARRAY[ARRAY[$before$ IF outcome='create' THEN
  IF (m#>'{registration_authority,child_grant,selected}') IS DISTINCT FROM
   jsonb_build_object('decision_at',m->'decision_at','source_version',selected->'source_version',
    'certificate_sha256',encode(sha256(convert_to((selected->'certificate')::text,'UTF8')),'hex')) THEN
   RAISE EXCEPTION 'child registration create requires its held Grant projection' USING ERRCODE='42501';
  END IF;
  packed:=selected->'registration_body';$before$,$after$ IF outcome='create' THEN
  packed:=selected->'registration_body';$after$]]),
  ('authority_child_registration_begin_body_v1(jsonb)','d5a0b1dc93e9b2e8eeb3e42993a34895767ff4efac80151fc9bd6e58ac420bca','bf7b041190118779c428cbd9bb6a6be6fed8f840f5c571c54f057115343425f9',
   ARRAY[ARRAY[$before$ SELECT CASE
  WHEN p_intent ? 'child_grant_hold' AND p_intent-ARRAY['child_grant_hold']='{}'::jsonb
   THEN kaname._authority_child_grant_hold_v1(p_intent->'child_grant_hold')
  WHEN p_intent ? 'child_grant_projection' AND p_intent-ARRAY['child_grant_projection']='{}'::jsonb
   THEN kaname._authority_child_grant_read_v1(p_intent->'child_grant_projection')
  ELSE kaname._authority_child_registration_begin_body_v1(p_intent)
 END;$before$,$after$ SELECT kaname._authority_child_registration_begin_body_v1(p_intent);$after$]]),
  ('_authority_child_runtime_storage_v1()','9752f3329609cd9b0c6677c1c5a052de6b97824a0bc479065934455b0af30989','34e6b08a8a368a89f6c6afe61393a7b526b5ecc0482627c67005fa9db7c4fdf7',
   ARRAY[ARRAY[$before$  ('_authority_child_grant_source_v1(jsonb,oid)','e5fa38180f49b814a9b1abcb6492b805c6022ad35f6e657d74b369452e42cff2',false,'v','plpgsql'),
  ('_authority_child_grant_hold_v1(jsonb)','5a4724782f5061b58602b631f1e2601f5c883f0d25ee4a656ca8a850e0759464',false,'v','plpgsql'),
  ('_authority_child_grant_read_v1(jsonb)','29f39811d02a70b24fa2dada6f08fb74e8aa98b9b10d9aabc28c09ad6613ed03',false,'v','plpgsql'),
  ('_authority_child_registration_grant_projection_v1(jsonb,integer,integer,integer)','4314743fdd5cc3464781d6ea813864c32649c3376a65da1119a8c54e9da22f4e',false,'v','plpgsql'),
  ('_authority_child_registration_begin_body_v1(jsonb)'$before$,$after$  ('_authority_child_registration_begin_body_v1(jsonb)'$after$],
    ARRAY[$before$d5a0b1dc93e9b2e8eeb3e42993a34895767ff4efac80151fc9bd6e58ac420bca$before$,$after$bf7b041190118779c428cbd9bb6a6be6fed8f840f5c571c54f057115343425f9$after$],
    ARRAY[$before$e49aaf94eebc4971700e25f55b468af57ebebe1f13ba9c3332cfb115c4328298$before$,$after$23d1cf16c9baaafb585de00185a2c73dbcb72a6e0b59f6373fed171a838aa578$after$]])
 ) AS changes(signature,before_sha,after_sha,edits) LOOP
  oid_value:=to_regprocedure('kaname.'||entry.signature);
  SELECT prosrc,pg_get_functiondef(oid) INTO STRICT current_body,definition
   FROM pg_proc WHERE oid=oid_value AND proowner=current_user::regrole;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex')<>entry.before_sha THEN
   RAISE EXCEPTION 'child Grant previous pin differs for %',oid_value;
  END IF;
  new_body:=current_body;
  FOREACH edit SLICE 1 IN ARRAY entry.edits LOOP
   IF (length(new_body)-length(replace(new_body,edit[1],'')))<>length(edit[1]) THEN
    RAISE EXCEPTION 'child Grant body patch differs for %',oid_value;
   END IF;
   new_body:=replace(new_body,edit[1],edit[2]);
  END LOOP;
  IF encode(sha256(convert_to(new_body,'UTF8')),'hex')<>entry.after_sha THEN
   RAISE EXCEPTION 'child Grant target pin differs for %',oid_value;
  END IF;
  marker:=substring(left(definition,strpos(definition,current_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||current_body||marker)=0 THEN
   RAISE EXCEPTION 'child Grant source delimiter differs for %',oid_value USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||current_body||marker,quote_literal(new_body));
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p WHERE p.oid=oid_value)
   IS DISTINCT FROM entry.after_sha THEN
   RAISE EXCEPTION 'child Grant installed pin differs for %',oid_value USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'child Grant full writer closure differs' USING ERRCODE='55000';
 END IF;
END
$pins$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_child_grant_read_v1(jsonb);
DROP FUNCTION kaname._authority_child_grant_hold_v1(jsonb);
DROP FUNCTION kaname._authority_child_grant_source_v1(jsonb,oid);
