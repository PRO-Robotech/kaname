-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();

-- A production receipt belongs to the runtime half of the enrolled pair and
-- to the signed SOURCE participant. The ordinary compiler independently
-- verifies the exact account set or global classification.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_unregister_role_runtime_v1(p_proof jsonb,p_finalized boolean) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $runtime$
 SELECT coalesce(session_user<>current_user
  AND p_proof->>'writer_contract'='1' AND p_proof->>'mode' IN ('accounts','global')
  AND p_proof->>'kind'='resource' AND p_proof->>'purpose'='participant'
  AND p_proof->>'consumer_abi'='2' AND p_proof->>'consumer_profile'='resource_source_pending'
  AND (p_proof->'consumer_finalized')=to_jsonb(p_finalized)
  AND p_proof->>'invoker_oid'=session_user::regrole::oid::text
  AND kaname.authority_role_gen1_installation_required_v1()
  AND kaname.authority_staged_contract_validate_v3()
  AND EXISTS (
   SELECT FROM ONLY kaname.authority_role_actor_login e
   JOIN pg_catalog.pg_roles seat ON (seat.oid,seat.rolname)=(e.role_oid,e.role_name)
   WHERE e.singleton AND (e.runtime_oid,e.runtime_name)=(session_user::regrole::oid,session_user)
    AND e.role_oid<>e.runtime_oid AND kaname._authority_role_actor_ordinary_login_v1(e.runtime_oid)
    AND kaname._authority_role_actor_ordinary_login_v1(e.role_oid)
    AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=e.role_oid)
  ),false);
$runtime$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_unregister_role_order_storage_v1(p_create boolean) RETURNS oid
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $storage$
DECLARE storage oid; grantee record;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 storage:=to_regclass('pg_temp.kaname_unregister_role_order');
 IF storage IS NULL AND p_create THEN
  CREATE TEMP TABLE pg_temp.kaname_unregister_role_order (
   ordinal integer PRIMARY KEY CHECK (ordinal BETWEEN 1 AND 100000),
   nonce uuid NOT NULL,
   xid xid8 NOT NULL,
   kind text NOT NULL,
   mirror_ordinal integer,
   facts jsonb NOT NULL,
   observed boolean NOT NULL DEFAULT false
  ) ON COMMIT DELETE ROWS;
  storage:='pg_temp.kaname_unregister_role_order'::regclass;
  FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_class c
   CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
   LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE c.oid=storage AND a.grantee<>c.relowner LOOP
   EXECUTE format('REVOKE ALL ON TABLE pg_temp.kaname_unregister_role_order FROM %s',
    CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
  END LOOP;
 END IF;
 IF storage IS NOT NULL AND NOT EXISTS (
  SELECT FROM pg_catalog.pg_class c WHERE c.oid=storage AND c.relnamespace=pg_my_temp_schema()
   AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
   AND NOT EXISTS(SELECT FROM pg_catalog.pg_attribute col CROSS JOIN LATERAL aclexplode(col.attacl) a
    WHERE col.attrelid=c.oid AND a.grantee<>c.relowner)
   AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE c.oid IN (i.inhrelid,i.inhparent))
 ) THEN
  RAISE EXCEPTION 'untrusted Gen1 Resource.Unregister ordered receipt storage' USING ERRCODE='42501';
 END IF;
 RETURN storage;
END;
$storage$;
-- +goose StatementEnd

-- The selector is a concrete projected row. In a names arm, an empty set
-- must never substitute for a nonempty set because it could change the
-- interpretation of the predicate.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_unregister_role_selector_contains_v1(p_old jsonb,p_new jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $contains$
 SELECT coalesce(p_old->>'live'='true' AND p_new->>'live'='true'
  AND p_old-ARRAY['rule_fp','object_types','resource_names','container_resource_names','verbs_by_type','created_at','updated_at']
      =p_new-ARRAY['rule_fp','object_types','resource_names','container_resource_names','verbs_by_type','created_at','updated_at']
  AND (p_old->'object_types') @> (p_new->'object_types')
  AND (p_old->'resource_names') @> (p_new->'resource_names')
  AND ((p_old->'resource_names'='[]'::jsonb)=(p_new->'resource_names'='[]'::jsonb))
  AND (p_old->'container_resource_names') @> (p_new->'container_resource_names')
  AND ((p_old->'container_resource_names'='[]'::jsonb)=(p_new->'container_resource_names'='[]'::jsonb))
  AND (p_old->'verbs_by_type') @> (p_new->'verbs_by_type'),false);
$contains$;
-- +goose StatementEnd

-- Physical keys are local to one already verified role and table.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_unregister_role_projection_key_v1(p_table text,p_row jsonb)
RETURNS text LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $key$
 SELECT (CASE p_table
  WHEN 'role_rule_selectors' THEN jsonb_build_array(p_row->'rule_fp')
  WHEN 'role_selector_verbs_pending' THEN jsonb_build_array(p_row->'role_id')
  WHEN 'role_verb' THEN jsonb_build_array(p_row->'object_type',p_row->'verb')
  WHEN 'role_rule_ref' THEN jsonb_build_array(p_row->'module',p_row->'resource',p_row->'verb')
  WHEN 'role_create_binding_rule' THEN jsonb_build_array(p_row->'rule_fp')
  WHEN 'role_bind_role_rule' THEN jsonb_build_array(p_row->'rule_fp',p_row->'bound_role_id')
 END)::text;
$key$;
-- +goose StatementEnd

-- Replay only mandatory persisted images. BEFORE alternatives stay in the
-- v2 write manifest and cannot become OLD for a later withdrawal.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_unregister_role_projection_step_v1(
 p_role text,p_step jsonb,p_before jsonb,p_current jsonb
) RETURNS jsonb
LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $projection$
DECLARE result jsonb:=p_current; image jsonb; old_row jsonb; new_row jsonb; row_key text;
 table_name text:=p_step->>'table'; op text;
BEGIN
 FOR image IN SELECT value FROM jsonb_array_elements(p_step->'images') WHERE value->'required'='true'::jsonb LOOP
  old_row:=image->'old'; new_row:=image->'new'; op:=image->>'operation';
  row_key:=kaname._authority_unregister_role_projection_key_v1(table_name,CASE op WHEN 'DELETE' THEN old_row ELSE new_row END);
  IF image->>'table' IS DISTINCT FROM table_name OR row_key IS NULL
   OR (CASE WHEN op='INSERT' THEN 'null'::jsonb ELSE result->row_key END) IS DISTINCT FROM old_row
   OR (op='INSERT' AND result ? row_key)
   OR (op='UPDATE' AND kaname._authority_unregister_role_projection_key_v1(table_name,old_row) IS DISTINCT FROM row_key) THEN
   RAISE EXCEPTION 'Gen1 withdrawal projection OLD does not follow held or prior persisted state' USING ERRCODE='42501';
  END IF;
  IF p_step->>'kind'='withdrawal_projection_delete' THEN
   IF op IS DISTINCT FROM 'DELETE' OR old_row->>'role_id' IS DISTINCT FROM p_role OR new_row IS DISTINCT FROM 'null'::jsonb THEN
    RAISE EXCEPTION 'Gen1 withdrawal projection DELETE image differs' USING ERRCODE='42501';
   END IF;
   result:=result-row_key;
   CONTINUE;
  END IF;
  IF coalesce(op,'') NOT IN ('INSERT','UPDATE') OR new_row->>'role_id' IS DISTINCT FROM p_role
   OR NOT EXISTS(SELECT FROM jsonb_each(p_before) o WHERE
    CASE table_name
     WHEN 'role_rule_selectors' THEN kaname._authority_unregister_role_selector_contains_v1(o.value,new_row)
     WHEN 'role_verb' THEN o.value=new_row
     WHEN 'role_rule_ref' THEN o.value=new_row
     WHEN 'role_create_binding_rule' THEN o.value->'role_id'=new_row->'role_id'
     WHEN 'role_bind_role_rule' THEN o.value->'role_id'=new_row->'role_id'
      AND o.value->'bound_role_id'=new_row->'bound_role_id'
     ELSE false
    END) THEN
   RAISE EXCEPTION 'Gen1 withdrawal projection exceeds preceding role state' USING ERRCODE='42501';
  END IF;
  result:=result||jsonb_build_object(row_key,new_row);
 END LOOP;
 IF p_step->>'kind'='withdrawal_projection_delete' AND result IS DISTINCT FROM '{}'::jsonb THEN
  RAISE EXCEPTION 'Gen1 withdrawal did not delete the complete preceding projection' USING ERRCODE='42501';
 END IF;
 RETURN result;
END;
$projection$;
-- +goose StatementEnd

-- The signed compiler already locks and rereads every witness. The first
-- role block starts from held OLD; later blocks start from the preceding
-- block's persisted role and projections. An audit closes each role block.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_unregister_role_order_prepare_v1(
 p_proof jsonb,p_verified jsonb,p_held jsonb,p_body jsonb
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE
 schedule jsonb; role_keys jsonb; source_keys jsonb; mirror_steps jsonb:='{}'; command_list jsonb;
 role_states jsonb:='{}'; role_state jsonb; baseline jsonb; working jsonb; table_rows jsonb;
 entry record; relation record; step jsonb; slot jsonb; key_value jsonb; physical jsonb; facts jsonb;
 old_role jsonb; new_role jsonb; transformed jsonb;
 coordinate text; row_key text; role_id text; active_role text; kind text; table_name text;
 nonce uuid; xid xid8; mirror_ordinal integer; step_ordinal integer; root_ordinal integer;
 prior_root integer; position integer:=0; comparisons bigint:=0;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF p_proof->>'writer_contract' IS DISTINCT FROM '1' OR p_verified->'changed_roles'='{}'::jsonb
  OR NOT kaname.authority_role_gen1_installation_required_v1() THEN RETURN; END IF;
 IF NOT kaname._authority_unregister_role_runtime_v1(p_proof,false)
  OR p_verified#>>'{certificate,action}' IS DISTINCT FROM '2' THEN
  RAISE EXCEPTION 'role withdrawal requires the enrolled Gen1 Unregister participant' USING ERRCODE='42501';
 END IF;
 nonce:=(p_proof->>'nonce')::uuid;
 xid:=(p_proof->>'transaction_id')::xid8;
 command_list:=p_body#>'{physical,commands}';
 SELECT coalesce(jsonb_agg(jsonb_build_object('role_id',r.value->>'ID','key',d.key) ORDER BY s.n,r.n),'[]'::jsonb),
  coalesce(jsonb_object_agg(r.value->>'ID',true),'{}'::jsonb),
  coalesce(jsonb_object_agg(d.key::text,true),'{}'::jsonb)
 INTO schedule,role_keys,source_keys
 FROM jsonb_array_elements(p_verified->'steps') WITH ORDINALITY s(value,n)
 CROSS JOIN LATERAL jsonb_array_elements(s.value->'Roles') WITH ORDINALITY r(value,n)
 CROSS JOIN LATERAL (SELECT jsonb_build_array(s.value#>>'{Key,Type}',s.value#>>'{Key,ID}') key) d;
 IF role_keys='{}'::jsonb OR role_keys IS DISTINCT FROM p_verified->'changed_roles' THEN
  RAISE EXCEPTION 'Gen1 withdrawal role census differs' USING ERRCODE='42501';
 END IF;
 PERFORM kaname._authority_unregister_role_order_storage_v1(true);
 IF EXISTS(SELECT FROM ONLY pg_temp.kaname_unregister_role_order) THEN
  RAISE EXCEPTION 'Gen1 withdrawal receipt already prepared' USING ERRCODE='42501';
 END IF;
 FOR entry IN SELECT c.value,c.n::integer ordinal FROM jsonb_array_elements(command_list) WITH ORDINALITY c(value,n) LOOP
  step:=entry.value; step_ordinal:=entry.ordinal; kind:=step->>'kind';
  IF kind='cleanup_mirror_delete' THEN
   key_value:=jsonb_build_array(step->>'dotted_type',step->>'object_id');
   IF NOT (source_keys ? key_value::text) THEN CONTINUE; END IF;
   coordinate:=jsonb_build_array(2,step->>'dotted_type',step->>'object_id','')::text;
   physical:=p_held->coordinate->0;
   IF active_role IS NOT NULL OR position<>0
    OR step->'deleted' IS DISTINCT FROM 'true'::jsonb OR jsonb_array_length(p_held->coordinate) IS DISTINCT FROM 1
    OR physical->'write' IS DISTINCT FROM 'true'::jsonb
    OR (physical->>'relation')::oid IS DISTINCT FROM 'kaname.resource_mirror'::regclass::oid
    OR coalesce(physical->>'xmin','')='' OR coalesce(physical->>'tid','')=''
    OR physical->'data' IS DISTINCT FROM step#>'{images,0,old}' OR mirror_steps ? key_value::text THEN
    RAISE EXCEPTION 'Gen1 withdrawal requires the held, deleting physical mirror row' USING ERRCODE='42501';
   END IF;
   facts:=jsonb_build_object('old',physical->'data','xmin',physical->'xmin','tid',physical->'tid');
   mirror_steps:=mirror_steps||jsonb_build_object(key_value::text,step_ordinal);
   INSERT INTO pg_temp.kaname_unregister_role_order VALUES(step_ordinal,nonce,xid,kind,NULL,facts,false);
   CONTINUE;
  END IF;
  CASE kind
   WHEN 'withdrawal_role' THEN role_id:=step#>>'{row,id}';
   WHEN 'withdrawal_projection_delete' THEN role_id:=step->>'role_id';
   WHEN 'withdrawal_projection_insert' THEN role_id:=step#>>'{rows,0,role_id}';
   WHEN 'withdrawal_audit' THEN
    role_id:=CASE WHEN step#>>'{row,event_type}'='iam.role.resource_unregistered_narrowed'
     THEN step#>>'{row,event_payload,role_id}' END;
   ELSE role_id:=NULL;
  END CASE;
  IF role_id IS NULL AND kind NOT IN ('withdrawal_role','withdrawal_projection_delete','withdrawal_projection_insert') THEN
   IF active_role IS NOT NULL THEN
    RAISE EXCEPTION 'Gen1 withdrawal interrupted a role block before its audit' USING ERRCODE='42501';
   END IF;
   CONTINUE;
  END IF;
  IF active_role IS NULL THEN
   slot:=schedule->position;
   active_role:=slot->>'role_id'; key_value:=slot->'key'; root_ordinal:=NULL;
   mirror_ordinal:=(mirror_steps->>(key_value::text))::integer;
   IF active_role IS NULL OR mirror_ordinal IS NULL OR mirror_ordinal>=step_ordinal THEN
    RAISE EXCEPTION 'Gen1 role withdrawal escaped its mirror ordinal' USING ERRCODE='42501';
   END IF;
   role_state:=role_states->active_role;
   prior_root:=(role_state->>'ordinal')::integer;
   IF role_state IS NULL THEN
    coordinate:=jsonb_build_array(12,'role',active_role,'')::text;
    physical:=p_held->coordinate->0;
    IF jsonb_array_length(p_held->coordinate) IS DISTINCT FROM 1 OR physical->'write' IS DISTINCT FROM 'true'::jsonb
     OR (physical->>'relation')::oid IS DISTINCT FROM 'kaname.roles'::regclass::oid
     OR physical#>>'{data,id}' IS DISTINCT FROM active_role THEN
     RAISE EXCEPTION 'Gen1 withdrawal held role is absent' USING ERRCODE='42501';
    END IF;
    role_state:=jsonb_build_object('role',physical->'data');
    baseline:='{}';
    FOR relation IN SELECT * FROM (VALUES (13,'role_rule_selectors'),(14,'role_verb'),(15,'role_rule_ref'),
     (16,'role_create_binding_rule'),(17,'role_bind_role_rule'),(37,'role_selector_verbs_pending')) t(source_kind,table_name) LOOP
     coordinate:=jsonb_build_array(relation.source_kind,'role',active_role,'')::text;
     IF jsonb_typeof(p_held->coordinate) IS DISTINCT FROM 'array' THEN
      RAISE EXCEPTION 'Gen1 withdrawal held projection is absent' USING ERRCODE='42501';
     END IF;
     table_rows:='{}';
     FOR physical IN SELECT value FROM jsonb_array_elements(p_held->coordinate) LOOP
      row_key:=kaname._authority_unregister_role_projection_key_v1(relation.table_name,physical->'data');
      IF physical->'write' IS DISTINCT FROM 'true'::jsonb
       OR (physical->>'relation')::oid IS DISTINCT FROM to_regclass('kaname.'||relation.table_name)::oid
       OR physical#>>'{data,role_id}' IS DISTINCT FROM active_role OR row_key IS NULL OR table_rows ? row_key THEN
       RAISE EXCEPTION 'Gen1 withdrawal held projection identity differs' USING ERRCODE='42501';
      END IF;
      table_rows:=table_rows||jsonb_build_object(row_key,physical->'data');
     END LOOP;
     baseline:=baseline||jsonb_build_object(relation.table_name,table_rows);
    END LOOP;
   ELSE
    baseline:=role_state->'projections';
   END IF;
   working:=baseline;
  END IF;
  IF active_role IS DISTINCT FROM role_id THEN
   RAISE EXCEPTION 'Gen1 withdrawal role blocks differ from the ordered census' USING ERRCODE='42501';
  END IF;
  CASE kind
   WHEN 'withdrawal_role' THEN
    old_role:=step->'before'; new_role:=step->'row';
    transformed:=kaname._authority_resource_withdrawal_rules_v2(old_role->'rules',key_value->>0,key_value->>1);
    IF root_ordinal IS NOT NULL OR role_state->'role' IS DISTINCT FROM old_role OR old_role->'live' IS DISTINCT FROM 'true'::jsonb
     OR transformed->'changed' IS DISTINCT FROM 'true'::jsonb OR transformed->'rules' IS DISTINCT FROM new_role->'rules'
     OR old_role-ARRAY['rules','permissions','updated_at'] IS DISTINCT FROM new_role-ARRAY['rules','permissions','updated_at']
     OR NOT coalesce((old_role->'permissions') @> (new_role->'permissions'),false) THEN
     RAISE EXCEPTION 'Gen1 role withdrawal is outside the preceding role narrowing' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS(SELECT FROM jsonb_each(baseline->'role_rule_selectors') h
     WHERE h.value->>'live'='true' AND (
      ((h.value->'object_types') ? (key_value->>0) AND (h.value->'resource_names') ? (key_value->>1))
      OR (h.value->>'container_type'=key_value->>0 AND (h.value->'container_resource_names') ? (key_value->>1))
     )) THEN
     RAISE EXCEPTION 'Gen1 role withdrawal key is outside the preceding selector' USING ERRCODE='42501';
    END IF;
    facts:=jsonb_build_object('old',CASE WHEN prior_root IS NULL THEN old_role ELSE old_role-'updated_at' END,
     'new',new_role-'updated_at','previous_role_ordinal',prior_root);
    role_state:=jsonb_build_object('role',new_role);
    root_ordinal:=step_ordinal;
   WHEN 'withdrawal_audit' THEN
    IF root_ordinal IS NULL OR jsonb_build_array(step#>>'{row,event_payload,unregistered_resource,type}',
      step#>>'{row,event_payload,unregistered_resource,id}') IS DISTINCT FROM key_value THEN
     RAISE EXCEPTION 'Gen1 withdrawal audit did not close the expected role and key' USING ERRCODE='42501';
    END IF;
    role_states:=role_states||jsonb_build_object(active_role,role_state||
     jsonb_build_object('ordinal',root_ordinal,'projections',working));
    active_role:=NULL;
    position:=position+1;
    facts:=step;
   ELSE
    table_name:=step->>'table';
    IF table_name IS NULL OR NOT (working ? table_name) THEN
     RAISE EXCEPTION 'Gen1 withdrawal projection table is outside the held census' USING ERRCODE='42501';
    END IF;
    IF kind='withdrawal_projection_insert' THEN
     comparisons:=comparisons+(SELECT count(*) FROM jsonb_object_keys(baseline->table_name))
      *jsonb_array_length(step->'images');
     IF comparisons>1000000 THEN
      RAISE EXCEPTION 'Gen1 withdrawal projection comparison overbound' USING ERRCODE='54000';
     END IF;
    END IF;
    working:=jsonb_set(working,ARRAY[table_name],
     kaname._authority_unregister_role_projection_step_v1(active_role,step,baseline->table_name,working->table_name));
    facts:=step;
  END CASE;
  INSERT INTO pg_temp.kaname_unregister_role_order VALUES(step_ordinal,nonce,xid,kind,mirror_ordinal,facts,false);
 END LOOP;
 IF active_role IS NOT NULL OR position<>jsonb_array_length(schedule) THEN
  RAISE EXCEPTION 'Gen1 withdrawal role ordinal census differs' USING ERRCODE='42501';
 END IF;
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_unregister_role_order_observe_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $observe$
DECLARE proof jsonb; manifest jsonb; command_ordinal integer;
BEGIN
 IF TG_RELID<>'kaname.resource_mirror'::regclass OR TG_WHEN<>'AFTER' OR TG_LEVEL<>'ROW' OR TG_OP<>'DELETE' THEN
  RAISE EXCEPTION 'Gen1 withdrawal observation requires an actual mirror DELETE' USING ERRCODE='42501';
 END IF;
 IF to_regclass('pg_temp.kaname_unregister_role_order') IS NULL THEN RETURN NULL; END IF;
 proof:=kaname.authority_protocol_attestation();
 IF NOT kaname._authority_unregister_role_runtime_v1(proof,true) THEN RETURN NULL; END IF;
 PERFORM kaname._authority_unregister_role_order_storage_v1(false);
 manifest:=kaname._authority_resource_manifest_v2();
 command_ordinal:=(manifest->>'object_command')::integer;
 IF manifest#>>'{intent,Action}' IS DISTINCT FROM '2' OR manifest->>'state' IS DISTINCT FROM 'body' THEN
  RAISE EXCEPTION 'Gen1 withdrawal observation lacks the finalized Unregister program' USING ERRCODE='42501';
 END IF;
 UPDATE ONLY pg_temp.kaname_unregister_role_order r SET observed=true
  WHERE r.ordinal=command_ordinal AND r.nonce=(proof->>'nonce')::uuid AND r.xid=(proof->>'transaction_id')::xid8
   AND r.kind='cleanup_mirror_delete' AND NOT r.observed
   AND r.facts=jsonb_build_object('old',to_jsonb(OLD),'xmin',OLD.xmin::text,'tid',OLD.ctid::text);
 IF NOT FOUND AND EXISTS(SELECT FROM ONLY pg_temp.kaname_unregister_role_order r WHERE r.ordinal=command_ordinal) THEN
  RAISE EXCEPTION 'Gen1 withdrawal DELETE differs from its held mirror row' USING ERRCODE='42501';
 END IF;
 RETURN NULL;
END;
$observe$;
-- +goose StatementEnd

CREATE TRIGGER resource_mirror_001_gen1_role_withdrawal_order
 AFTER DELETE ON kaname.resource_mirror
 FOR EACH ROW EXECUTE FUNCTION kaname._authority_unregister_role_order_observe_v1();
ALTER TABLE kaname.resource_mirror ENABLE ALWAYS TRIGGER resource_mirror_001_gen1_role_withdrawal_order;

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_unregister_role_order_step_v1(p_manifest jsonb,p_ordinal integer,p_command jsonb)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $step$
DECLARE proof jsonb; prepared record; kind text; expected jsonb; prior_ordinal integer; prior_command jsonb;
BEGIN
 kind:=p_command->>'kind';
 IF p_manifest#>>'{intent,Action}' IS DISTINCT FROM '2'
  OR NOT (kind IN ('withdrawal_role','withdrawal_projection_delete','withdrawal_projection_insert')
   OR (kind='withdrawal_audit' AND p_command#>>'{row,event_type}'='iam.role.resource_unregistered_narrowed'))
  OR NOT kaname.authority_role_gen1_installation_required_v1() THEN RETURN; END IF;
 proof:=kaname.authority_protocol_attestation();
 IF proof->>'writer_contract' IS DISTINCT FROM '1' THEN RETURN; END IF;
 IF NOT kaname._authority_unregister_role_runtime_v1(proof,true)
  OR kaname._authority_unregister_role_order_storage_v1(false) IS NULL THEN
  RAISE EXCEPTION 'Gen1 withdrawal role step lacks prepared physical receipt' USING ERRCODE='42501';
 END IF;
 SELECT r.kind,r.facts,m.observed INTO prepared FROM ONLY pg_temp.kaname_unregister_role_order r
 JOIN ONLY pg_temp.kaname_unregister_role_order m ON (m.ordinal,m.nonce,m.xid)=(r.mirror_ordinal,r.nonce,r.xid)
 WHERE r.ordinal=p_ordinal AND r.nonce=(proof->>'nonce')::uuid AND r.xid=(proof->>'transaction_id')::xid8
  AND m.kind='cleanup_mirror_delete' AND m.ordinal<r.ordinal;
 expected:=p_command;
 IF kind='withdrawal_role' THEN
  prior_ordinal:=(prepared.facts->>'previous_role_ordinal')::integer;
  IF prior_ordinal IS NOT NULL THEN
   prior_command:=p_manifest#>ARRAY['registration_program','commands',(prior_ordinal-1)::text];
   IF prior_ordinal<1 OR prior_ordinal>=p_ordinal OR prior_command->>'kind' IS DISTINCT FROM 'withdrawal_role'
    OR prior_command->'row' IS DISTINCT FROM p_command->'before' THEN
    RAISE EXCEPTION 'Gen1 withdrawal role OLD differs from preceding finalized NEW' USING ERRCODE='42501';
   END IF;
  END IF;
  expected:=jsonb_build_object('old',CASE WHEN prior_ordinal IS NULL THEN p_command->'before'
   ELSE (p_command->'before')-'updated_at' END,'new',(p_command->'row')-'updated_at','previous_role_ordinal',prior_ordinal);
 END IF;
 IF prepared.kind IS DISTINCT FROM kind OR prepared.facts IS DISTINCT FROM expected
  OR prepared.observed IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Gen1 withdrawal role step lacks matching earlier mirror DELETE' USING ERRCODE='42501';
 END IF;
END;
$step$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_unregister_role_order_guard_v1(p_old jsonb,p_new jsonb,p_proof jsonb)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $guard$
DECLARE manifest jsonb; ordinal integer; command jsonb;
BEGIN
 IF NOT kaname._authority_unregister_role_runtime_v1(p_proof,true) THEN RETURN false; END IF;
 manifest:=kaname._authority_resource_manifest_v2();
 ordinal:=(manifest->>'object_command')::integer;
 command:=manifest#>ARRAY['registration_program','commands',(ordinal-1)::text];
 IF manifest#>>'{intent,Action}' IS DISTINCT FROM '2' OR manifest->>'state' IS DISTINCT FROM 'body'
  OR ordinal IS NULL OR ordinal<1 OR command->>'kind' IS DISTINCT FROM 'withdrawal_role'
  OR command->'before' IS DISTINCT FROM p_old OR command->'row' IS DISTINCT FROM p_new THEN RETURN false; END IF;
 PERFORM kaname._authority_unregister_role_order_step_v1(manifest,ordinal,command);
 RETURN true;
END;
$guard$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure; grantee record;
BEGIN
 FOREACH fn IN ARRAY ARRAY[
  'kaname._authority_unregister_role_runtime_v1(jsonb,boolean)'::regprocedure,
  'kaname._authority_unregister_role_order_storage_v1(boolean)'::regprocedure,
  'kaname._authority_unregister_role_selector_contains_v1(jsonb,jsonb)'::regprocedure,
  'kaname._authority_unregister_role_projection_key_v1(text,jsonb)'::regprocedure,
  'kaname._authority_unregister_role_projection_step_v1(text,jsonb,jsonb,jsonb)'::regprocedure,
  'kaname._authority_unregister_role_order_prepare_v1(jsonb,jsonb,jsonb,jsonb)'::regprocedure,
  'kaname._authority_unregister_role_order_observe_v1()'::regprocedure,
  'kaname._authority_unregister_role_order_step_v1(jsonb,integer,jsonb)'::regprocedure,
  'kaname._authority_unregister_role_order_guard_v1(jsonb,jsonb,jsonb)'::regprocedure
 ] LOOP
  FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
   CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
   LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
    CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
  END LOOP;
 END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Preserve the closed SQL identity chain, including the current FULL and
-- metadata readiness contracts, while changing the Gen1 consumer.
DO $pins$
DECLARE item record; fn regprocedure; old_body text; new_body text; definition text; edit jsonb;
BEGIN
 FOR item IN SELECT * FROM (VALUES
  ('_authority_resource_unregistration_prepare_v2(jsonb,integer,integer)','0b3db5c5d17e95abdac9eebd6b627d38185cf141785c8ef972acb79b6dedc4ed','6192b0fa37b3be9da098b2d6ac63f329742fd0f958be3c35d2c1a29ae6585f49',$changes$[[" used_reads:=used_reads+kaname._authority_resource_registration_sequence_prepare_v3(sequence_body,2,p_reads-used_reads);", " PERFORM kaname._authority_unregister_role_order_prepare_v1(proof,verified,current_result.held_rows,sequence_body);\n used_reads:=used_reads+kaname._authority_resource_registration_sequence_prepare_v3(sequence_body,2,p_reads-used_reads);"]]$changes$::jsonb),
  ('_authority_resource_registration_sequence_prepare_v3(jsonb,integer,integer)','0d6ab18cc9cac1395df175c0c91912737bf8e78464d46da0c385e31aa36c9b66','851d9e5fca1d2f7dc8a03c2fcfc62da5e9db60590a3f8a4b2e4fa71bc8733902',$changes$[["  IF image_value->>'table' NOT IN ('roles','access_bindings') THEN CONTINUE;END IF;\n", "  IF image_value->>'table' NOT IN ('roles','access_bindings') THEN CONTINUE;END IF;\n  -- A withdrawal's optional BEFORE attempt has no AFTER journal obligation.\n  IF image_value->>'table'='roles' AND image_value->>'operation'='UPDATE'\n   AND image_value->'required'='false'::jsonb\n   AND image_value#>'{new,is_system}'='null'::jsonb AND image_value#>'{new,owner_module_live}'='null'::jsonb\n   AND kaname._authority_unregister_role_runtime_v1(kaname.authority_protocol_attestation(),false)\n   AND kaname._authority_unregister_role_order_storage_v1(false) IS NOT NULL THEN CONTINUE; END IF;\n"]]$changes$::jsonb),
  ('_authority_resource_registration_sequence_final_v3(jsonb,timestamptz)','ca262446dbab831c80c933c45b0095f12ceaa10367477a696266217b44736911','817f58544228e4255ed4da5493081219aa412e01d5d1136c7984f25370c57d5c',$changes$[["  IF image_value->>'table' NOT IN ('roles','access_bindings') THEN CONTINUE;END IF;\n", "  IF image_value->>'table' NOT IN ('roles','access_bindings') THEN CONTINUE;END IF;\n  -- A withdrawal's optional BEFORE attempt has no AFTER journal obligation.\n  IF image_value->>'table'='roles' AND image_value->>'operation'='UPDATE'\n   AND image_value->'required'='false'::jsonb\n   AND image_value#>'{new,is_system}'='null'::jsonb AND image_value#>'{new,owner_module_live}'='null'::jsonb\n   AND kaname._authority_unregister_role_runtime_v1(kaname.authority_protocol_attestation(),false)\n   AND kaname._authority_unregister_role_order_storage_v1(false) IS NOT NULL THEN CONTINUE; END IF;\n"]]$changes$::jsonb),
  ('authority_resource_registration_step_v2(integer)','4eac2d6e2992b2dd1681bdb30bfb72427b90bc87c1229179df1f9432d304d54b','601d30bf61ee49ee6a8c0b9ba229098568ec0445555a57325a8b71082ed5fa19',$changes$[[" UPDATE pg_temp.kaname_authority_resource_manifest SET object_command=p_ordinal;", " PERFORM kaname._authority_unregister_role_order_step_v1(manifest,p_ordinal,commands->(p_ordinal-1));\n UPDATE pg_temp.kaname_authority_resource_manifest SET object_command=p_ordinal;"]]$changes$::jsonb),
  ('_authority_role_gen1_root_guard_v1()','23b7e6d392906bba45749fca33efdad39f2aa8f0665e18678741117cbccee3d3','432dd14fd8adcf60068326b819cef13135c07be9cb0d6bfe70d38241a36878e1',$changes$[["    RAISE EXCEPTION 'Gen1 role write requires the enrolled command'", "    IF TG_OP='UPDATE' AND kaname._authority_unregister_role_order_guard_v1(to_jsonb(OLD),to_jsonb(NEW),proof) THEN\n        RETURN NEW;\n    END IF;\n    RAISE EXCEPTION 'Gen1 role write requires the enrolled command'"]]$changes$::jsonb),
  ('_authority_crud_storage_v3()','ac973b18ccdc5dcb428405a5fc7720d7639e58e4de56989524470363eab21c51','2951c5969ddb0f84426f9910636684cbc82cb43776a1dad456690cb1b74849fa',$changes$[[" ('_authority_resource_unregistration_prepare_v2(jsonb,integer,integer)','0b3db5c5d17e95abdac9eebd6b627d38185cf141785c8ef972acb79b6dedc4ed',true,'v',true,'preserve'),", " ('authority_resource_registration_step_v2(integer)','601d30bf61ee49ee6a8c0b9ba229098568ec0445555a57325a8b71082ed5fa19',true,'v',true,'preserve'),\n ('_authority_role_gen1_root_guard_v1()','432dd14fd8adcf60068326b819cef13135c07be9cb0d6bfe70d38241a36878e1',true,'v',true,'private'),\n ('_authority_unregister_role_runtime_v1(jsonb,boolean)','da328d70a215368c7a7830fc5ed8f31106d35c32e672faa8f8e11f0551057400',false,'v',true,'private'),\n ('_authority_unregister_role_order_storage_v1(boolean)','b5dbc9589b67e1a46ebec18c580455d5dc7d7ec2bb6418206e5c001b80d84f02',false,'v',true,'private'),\n ('_authority_unregister_role_selector_contains_v1(jsonb,jsonb)','1c27432d3424bb656cef5ec60fdd5bbc6d52c52e500bac30466796009d3c4679',false,'i',true,'private'),\n ('_authority_unregister_role_projection_key_v1(text,jsonb)','9840508125012a5194202843f9018ae8656cc7c5e70d3129eececd5d73daf072',false,'i',true,'private'),\n ('_authority_unregister_role_projection_step_v1(text,jsonb,jsonb,jsonb)','2cf1055cc74a9d115115ae10c09d2bba149c3c7f7b8abb161ddee262e38d621a',false,'i',true,'private'),\n ('_authority_unregister_role_order_prepare_v1(jsonb,jsonb,jsonb,jsonb)','b38e91aa4a6118862d374321c31fc892e856a5cff16797fdf0a45a8c99f1e9be',false,'v',true,'private'),\n ('_authority_unregister_role_order_observe_v1()','9f25bd24b521664cddec3aa4968f371912a9c6f9669d531a0ad73235f6554881',true,'v',true,'private'),\n ('_authority_unregister_role_order_step_v1(jsonb,integer,jsonb)','5ab8414943d42cde6d1efb755f358176d8ff25ae0a007e0acfdceacabcd0d4cf',false,'v',true,'private'),\n ('_authority_unregister_role_order_guard_v1(jsonb,jsonb,jsonb)','b72a7c327b2e217eb45173937d90f2d80c95a832d5bd4298c8bdb574db8a2fce',false,'v',true,'private'),\n ('_authority_resource_unregistration_prepare_v2(jsonb,integer,integer)','6192b0fa37b3be9da098b2d6ac63f329742fd0f958be3c35d2c1a29ae6585f49',true,'v',true,'preserve'),"], [" IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;", " IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;\n IF NOT EXISTS(SELECT FROM pg_catalog.pg_trigger t\n  WHERE t.tgrelid='kaname.resource_mirror'::regclass\n   AND t.tgfoid='kaname._authority_unregister_role_order_observe_v1()'::regprocedure\n   AND t.tgname='resource_mirror_001_gen1_role_withdrawal_order' AND t.tgenabled='A'\n   AND t.tgtype=9 AND t.tgnargs=0 AND t.tgqual IS NULL AND NOT t.tgisinternal AND t.tgconstraint=0\n ) THEN RETURN false;END IF;"], ["0d6ab18cc9cac1395df175c0c91912737bf8e78464d46da0c385e31aa36c9b66", "851d9e5fca1d2f7dc8a03c2fcfc62da5e9db60590a3f8a4b2e4fa71bc8733902"], ["ca262446dbab831c80c933c45b0095f12ceaa10367477a696266217b44736911", "817f58544228e4255ed4da5493081219aa412e01d5d1136c7984f25370c57d5c"]]$changes$::jsonb),
  ('_authority_full_contract_storage_v3()','b19cd04e3d68ec8b968e09d9678fa8a115f478f4ab2d38fedafa287eafb0c89c','c7368b6296afea0ba3e4a1bb832c7a43cabfbdc7c49d394b24a6dacfdc4de728',$changes$[["ac973b18ccdc5dcb428405a5fc7720d7639e58e4de56989524470363eab21c51", "2951c5969ddb0f84426f9910636684cbc82cb43776a1dad456690cb1b74849fa"]]$changes$::jsonb),
  ('authority_metadata_service_account_access_label_ready_v1()','ab6675a89fb1de7172c7d698afdfaf5c449138f040b16b00f7bea6dbe6c14da9','7f94a01f8a00e10902d430c0b304eb19ad65112301d0e85186021eb3038d22be',$changes$[["ac973b18ccdc5dcb428405a5fc7720d7639e58e4de56989524470363eab21c51", "2951c5969ddb0f84426f9910636684cbc82cb43776a1dad456690cb1b74849fa"], ["b19cd04e3d68ec8b968e09d9678fa8a115f478f4ab2d38fedafa287eafb0c89c", "c7368b6296afea0ba3e4a1bb832c7a43cabfbdc7c49d394b24a6dacfdc4de728"]]$changes$::jsonb),
  ('_authority_metadata_user_exports_v1(oid,boolean)','8c1773eb4ad2b0d503dcb410deebd43193028c7d6c9e5cf87e9e03ea879e92a9','db09dc37a072e33e40e9be2832206ea0a59ff0639853492654ac7d4e32bf6d00',$changes$[["b19cd04e3d68ec8b968e09d9678fa8a115f478f4ab2d38fedafa287eafb0c89c", "c7368b6296afea0ba3e4a1bb832c7a43cabfbdc7c49d394b24a6dacfdc4de728"]]$changes$::jsonb),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','2b14777c34708b2a68a0373cf0364d927831710a94ccbde68ce72818635d8397','c1ff39c6c77f268cce300351b6bfd0f9c317da360583e6b64e92767d0504090d',$changes$[["8c1773eb4ad2b0d503dcb410deebd43193028c7d6c9e5cf87e9e03ea879e92a9", "db09dc37a072e33e40e9be2832206ea0a59ff0639853492654ac7d4e32bf6d00"]]$changes$::jsonb)
 ) v(signature,prior,installed,replacements) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT old_body,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(old_body,'UTF8')),'hex') IS DISTINCT FROM item.prior
   OR octet_length(definition)-octet_length(replace(definition,old_body,''))<>octet_length(old_body) THEN
   RAISE EXCEPTION 'ordered withdrawal predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  new_body:=old_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.replacements) LOOP
   IF octet_length(new_body)-octet_length(replace(new_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'ordered withdrawal replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   new_body:=replace(new_body,edit->>0,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(new_body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'ordered withdrawal replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,old_body,new_body);
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
   IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'ordered withdrawal installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ordered withdrawal storage graph differs' USING ERRCODE='55000';
 END IF;
END;
$pins$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- Preserve the closed SQL identity chain, including the current FULL and
-- metadata readiness contracts, while changing the Gen1 consumer.
DO $pins$
DECLARE item record; fn regprocedure; old_body text; new_body text; definition text; edit jsonb;
BEGIN
 FOR item IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','c1ff39c6c77f268cce300351b6bfd0f9c317da360583e6b64e92767d0504090d','2b14777c34708b2a68a0373cf0364d927831710a94ccbde68ce72818635d8397',$changes$[["db09dc37a072e33e40e9be2832206ea0a59ff0639853492654ac7d4e32bf6d00", "8c1773eb4ad2b0d503dcb410deebd43193028c7d6c9e5cf87e9e03ea879e92a9"]]$changes$::jsonb),
  ('_authority_metadata_user_exports_v1(oid,boolean)','db09dc37a072e33e40e9be2832206ea0a59ff0639853492654ac7d4e32bf6d00','8c1773eb4ad2b0d503dcb410deebd43193028c7d6c9e5cf87e9e03ea879e92a9',$changes$[["c7368b6296afea0ba3e4a1bb832c7a43cabfbdc7c49d394b24a6dacfdc4de728", "b19cd04e3d68ec8b968e09d9678fa8a115f478f4ab2d38fedafa287eafb0c89c"]]$changes$::jsonb),
  ('authority_metadata_service_account_access_label_ready_v1()','7f94a01f8a00e10902d430c0b304eb19ad65112301d0e85186021eb3038d22be','ab6675a89fb1de7172c7d698afdfaf5c449138f040b16b00f7bea6dbe6c14da9',$changes$[["c7368b6296afea0ba3e4a1bb832c7a43cabfbdc7c49d394b24a6dacfdc4de728", "b19cd04e3d68ec8b968e09d9678fa8a115f478f4ab2d38fedafa287eafb0c89c"], ["2951c5969ddb0f84426f9910636684cbc82cb43776a1dad456690cb1b74849fa", "ac973b18ccdc5dcb428405a5fc7720d7639e58e4de56989524470363eab21c51"]]$changes$::jsonb),
  ('_authority_full_contract_storage_v3()','c7368b6296afea0ba3e4a1bb832c7a43cabfbdc7c49d394b24a6dacfdc4de728','b19cd04e3d68ec8b968e09d9678fa8a115f478f4ab2d38fedafa287eafb0c89c',$changes$[["2951c5969ddb0f84426f9910636684cbc82cb43776a1dad456690cb1b74849fa", "ac973b18ccdc5dcb428405a5fc7720d7639e58e4de56989524470363eab21c51"]]$changes$::jsonb),
  ('_authority_crud_storage_v3()','2951c5969ddb0f84426f9910636684cbc82cb43776a1dad456690cb1b74849fa','ac973b18ccdc5dcb428405a5fc7720d7639e58e4de56989524470363eab21c51',$changes$[["817f58544228e4255ed4da5493081219aa412e01d5d1136c7984f25370c57d5c", "ca262446dbab831c80c933c45b0095f12ceaa10367477a696266217b44736911"], ["851d9e5fca1d2f7dc8a03c2fcfc62da5e9db60590a3f8a4b2e4fa71bc8733902", "0d6ab18cc9cac1395df175c0c91912737bf8e78464d46da0c385e31aa36c9b66"], [" IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;\n IF NOT EXISTS(SELECT FROM pg_catalog.pg_trigger t\n  WHERE t.tgrelid='kaname.resource_mirror'::regclass\n   AND t.tgfoid='kaname._authority_unregister_role_order_observe_v1()'::regprocedure\n   AND t.tgname='resource_mirror_001_gen1_role_withdrawal_order' AND t.tgenabled='A'\n   AND t.tgtype=9 AND t.tgnargs=0 AND t.tgqual IS NULL AND NOT t.tgisinternal AND t.tgconstraint=0\n ) THEN RETURN false;END IF;", " IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;"], [" ('authority_resource_registration_step_v2(integer)','601d30bf61ee49ee6a8c0b9ba229098568ec0445555a57325a8b71082ed5fa19',true,'v',true,'preserve'),\n ('_authority_role_gen1_root_guard_v1()','432dd14fd8adcf60068326b819cef13135c07be9cb0d6bfe70d38241a36878e1',true,'v',true,'private'),\n ('_authority_unregister_role_runtime_v1(jsonb,boolean)','da328d70a215368c7a7830fc5ed8f31106d35c32e672faa8f8e11f0551057400',false,'v',true,'private'),\n ('_authority_unregister_role_order_storage_v1(boolean)','b5dbc9589b67e1a46ebec18c580455d5dc7d7ec2bb6418206e5c001b80d84f02',false,'v',true,'private'),\n ('_authority_unregister_role_selector_contains_v1(jsonb,jsonb)','1c27432d3424bb656cef5ec60fdd5bbc6d52c52e500bac30466796009d3c4679',false,'i',true,'private'),\n ('_authority_unregister_role_projection_key_v1(text,jsonb)','9840508125012a5194202843f9018ae8656cc7c5e70d3129eececd5d73daf072',false,'i',true,'private'),\n ('_authority_unregister_role_projection_step_v1(text,jsonb,jsonb,jsonb)','2cf1055cc74a9d115115ae10c09d2bba149c3c7f7b8abb161ddee262e38d621a',false,'i',true,'private'),\n ('_authority_unregister_role_order_prepare_v1(jsonb,jsonb,jsonb,jsonb)','b38e91aa4a6118862d374321c31fc892e856a5cff16797fdf0a45a8c99f1e9be',false,'v',true,'private'),\n ('_authority_unregister_role_order_observe_v1()','9f25bd24b521664cddec3aa4968f371912a9c6f9669d531a0ad73235f6554881',true,'v',true,'private'),\n ('_authority_unregister_role_order_step_v1(jsonb,integer,jsonb)','5ab8414943d42cde6d1efb755f358176d8ff25ae0a007e0acfdceacabcd0d4cf',false,'v',true,'private'),\n ('_authority_unregister_role_order_guard_v1(jsonb,jsonb,jsonb)','b72a7c327b2e217eb45173937d90f2d80c95a832d5bd4298c8bdb574db8a2fce',false,'v',true,'private'),\n ('_authority_resource_unregistration_prepare_v2(jsonb,integer,integer)','6192b0fa37b3be9da098b2d6ac63f329742fd0f958be3c35d2c1a29ae6585f49',true,'v',true,'preserve'),", " ('_authority_resource_unregistration_prepare_v2(jsonb,integer,integer)','0b3db5c5d17e95abdac9eebd6b627d38185cf141785c8ef972acb79b6dedc4ed',true,'v',true,'preserve'),"]]$changes$::jsonb),
  ('_authority_role_gen1_root_guard_v1()','432dd14fd8adcf60068326b819cef13135c07be9cb0d6bfe70d38241a36878e1','23b7e6d392906bba45749fca33efdad39f2aa8f0665e18678741117cbccee3d3',$changes$[["    IF TG_OP='UPDATE' AND kaname._authority_unregister_role_order_guard_v1(to_jsonb(OLD),to_jsonb(NEW),proof) THEN\n        RETURN NEW;\n    END IF;\n    RAISE EXCEPTION 'Gen1 role write requires the enrolled command'", "    RAISE EXCEPTION 'Gen1 role write requires the enrolled command'"]]$changes$::jsonb),
  ('authority_resource_registration_step_v2(integer)','601d30bf61ee49ee6a8c0b9ba229098568ec0445555a57325a8b71082ed5fa19','4eac2d6e2992b2dd1681bdb30bfb72427b90bc87c1229179df1f9432d304d54b',$changes$[[" PERFORM kaname._authority_unregister_role_order_step_v1(manifest,p_ordinal,commands->(p_ordinal-1));\n UPDATE pg_temp.kaname_authority_resource_manifest SET object_command=p_ordinal;", " UPDATE pg_temp.kaname_authority_resource_manifest SET object_command=p_ordinal;"]]$changes$::jsonb),
  ('_authority_resource_registration_sequence_final_v3(jsonb,timestamptz)','817f58544228e4255ed4da5493081219aa412e01d5d1136c7984f25370c57d5c','ca262446dbab831c80c933c45b0095f12ceaa10367477a696266217b44736911',$changes$[["  IF image_value->>'table' NOT IN ('roles','access_bindings') THEN CONTINUE;END IF;\n  -- A withdrawal's optional BEFORE attempt has no AFTER journal obligation.\n  IF image_value->>'table'='roles' AND image_value->>'operation'='UPDATE'\n   AND image_value->'required'='false'::jsonb\n   AND image_value#>'{new,is_system}'='null'::jsonb AND image_value#>'{new,owner_module_live}'='null'::jsonb\n   AND kaname._authority_unregister_role_runtime_v1(kaname.authority_protocol_attestation(),false)\n   AND kaname._authority_unregister_role_order_storage_v1(false) IS NOT NULL THEN CONTINUE; END IF;\n", "  IF image_value->>'table' NOT IN ('roles','access_bindings') THEN CONTINUE;END IF;\n"]]$changes$::jsonb),
  ('_authority_resource_registration_sequence_prepare_v3(jsonb,integer,integer)','851d9e5fca1d2f7dc8a03c2fcfc62da5e9db60590a3f8a4b2e4fa71bc8733902','0d6ab18cc9cac1395df175c0c91912737bf8e78464d46da0c385e31aa36c9b66',$changes$[["  IF image_value->>'table' NOT IN ('roles','access_bindings') THEN CONTINUE;END IF;\n  -- A withdrawal's optional BEFORE attempt has no AFTER journal obligation.\n  IF image_value->>'table'='roles' AND image_value->>'operation'='UPDATE'\n   AND image_value->'required'='false'::jsonb\n   AND image_value#>'{new,is_system}'='null'::jsonb AND image_value#>'{new,owner_module_live}'='null'::jsonb\n   AND kaname._authority_unregister_role_runtime_v1(kaname.authority_protocol_attestation(),false)\n   AND kaname._authority_unregister_role_order_storage_v1(false) IS NOT NULL THEN CONTINUE; END IF;\n", "  IF image_value->>'table' NOT IN ('roles','access_bindings') THEN CONTINUE;END IF;\n"]]$changes$::jsonb),
  ('_authority_resource_unregistration_prepare_v2(jsonb,integer,integer)','6192b0fa37b3be9da098b2d6ac63f329742fd0f958be3c35d2c1a29ae6585f49','0b3db5c5d17e95abdac9eebd6b627d38185cf141785c8ef972acb79b6dedc4ed',$changes$[[" PERFORM kaname._authority_unregister_role_order_prepare_v1(proof,verified,current_result.held_rows,sequence_body);\n used_reads:=used_reads+kaname._authority_resource_registration_sequence_prepare_v3(sequence_body,2,p_reads-used_reads);", " used_reads:=used_reads+kaname._authority_resource_registration_sequence_prepare_v3(sequence_body,2,p_reads-used_reads);"]]$changes$::jsonb)
 ) v(signature,prior,installed,replacements) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT old_body,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(old_body,'UTF8')),'hex') IS DISTINCT FROM item.prior
   OR octet_length(definition)-octet_length(replace(definition,old_body,''))<>octet_length(old_body) THEN
   RAISE EXCEPTION 'ordered withdrawal predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  new_body:=old_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.replacements) LOOP
   IF octet_length(new_body)-octet_length(replace(new_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'ordered withdrawal replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   new_body:=replace(new_body,edit->>0,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(new_body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'ordered withdrawal replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,old_body,new_body);
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
   IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'ordered withdrawal installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ordered withdrawal storage graph differs' USING ERRCODE='55000';
 END IF;
END;
$pins$;
-- +goose StatementEnd

DROP TRIGGER resource_mirror_001_gen1_role_withdrawal_order ON kaname.resource_mirror;
DROP FUNCTION kaname._authority_unregister_role_order_guard_v1(jsonb,jsonb,jsonb);
DROP FUNCTION kaname._authority_unregister_role_order_step_v1(jsonb,integer,jsonb);
DROP FUNCTION kaname._authority_unregister_role_order_observe_v1();
DROP FUNCTION kaname._authority_unregister_role_order_prepare_v1(jsonb,jsonb,jsonb,jsonb);
DROP FUNCTION kaname._authority_unregister_role_projection_step_v1(text,jsonb,jsonb,jsonb);
DROP FUNCTION kaname._authority_unregister_role_projection_key_v1(text,jsonb);
DROP FUNCTION kaname._authority_unregister_role_selector_contains_v1(jsonb,jsonb);
DROP FUNCTION kaname._authority_unregister_role_order_storage_v1(boolean);
DROP FUNCTION kaname._authority_unregister_role_runtime_v1(jsonb,boolean);
