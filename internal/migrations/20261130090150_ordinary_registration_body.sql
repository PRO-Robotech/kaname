-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Acceptance: docs/engineering/acceptance/account-scoped-registration-writer.md

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_ordinary_registration_body_v1(
 p_intent jsonb,p_decision_at timestamptz,p_actor text,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
 proof jsonb; manifest jsonb; certificate jsonb; body_values jsonb; commands jsonb; physical jsonb;
 command_value jsonb; input_command jsonb; row_value jsonb; tuple_value jsonb; result_value jsonb;
 operations jsonb; acl record; outcome record; field text; relation_oid oid; runtime_oid oid;
 manifest_oid oid; command_view constant oid:='kaname.resource_registration_command'::regclass;
 command_count integer; ordinal integer; rows_used integer:=2; reads_used integer:=20; affected integer;
 model text; dotted text; identifier text; module_value text; relation_value text; subject_value text;
 transaction_at timestamptz; version_value timestamptz; versionless boolean;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF p_rows IS NULL OR p_rows NOT BETWEEN 1 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 1 AND 4096 THEN
  RAISE EXCEPTION 'ordinary registration body exceeds its budget' USING ERRCODE='54000';
 END IF;
 IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
  OR jsonb_typeof(p_intent) IS DISTINCT FROM 'object' OR p_intent->'Action' IS DISTINCT FROM '1'::jsonb
  OR p_intent ?| ARRAY['kind','InitialAccessLabels'] OR coalesce(p_actor,'')='' OR NOT coalesce(isfinite(p_decision_at),false) THEN
  RAISE EXCEPTION 'ordinary registration body requires the signed Register decision' USING ERRCODE='42501';
 END IF;
 proof:=kaname.authority_protocol_attestation();
 runtime_oid:=kaname._authority_ordinary_registration_runtime_oid_v1(proof,'clocked');
 IF runtime_oid IS NULL OR runtime_oid=(proof->>'invoker_oid')::oid THEN
  RAISE EXCEPTION 'ordinary registration body requires the linked runtime' USING ERRCODE='42501';
 END IF;
 PERFORM 1 FROM ONLY pg_temp.kaname_ordinary_registration_executor e
 WHERE e.singleton AND e.phase='clocked' AND e.nonce::text=proof->>'nonce'
  AND e.runtime_oid=runtime_oid AND e.intent=p_intent AND e.actor=p_actor AND e.decision_at=p_decision_at;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'ordinary registration body differs from the clocked decision' USING ERRCODE='42501';
 END IF;
 manifest:=kaname._authority_resource_manifest_v2();
 certificate:=manifest->'registration_certificate';
 commands:=manifest#>'{registration_program,commands}';
 physical:=manifest->'registration_physical';
 input_command:=certificate->'input_command';
 tuple_value:=certificate->'tuple';
 result_value:=manifest#>'{registration_body,result}';
 model:=certificate->>'model_type'; dotted:=certificate->>'object_type'; identifier:=certificate->>'object_id';
 module_value:=certificate->>'module'; relation_value:=tuple_value->>'Relation'; subject_value:=tuple_value->>'User';
 transaction_at:=(manifest->>'transaction_at')::timestamptz;
 IF manifest->>'state' IS DISTINCT FROM 'final' OR manifest->'intent' IS DISTINCT FROM p_intent
  OR (manifest->>'decision_at')::timestamptz IS DISTINCT FROM p_decision_at
  OR transaction_at IS DISTINCT FROM transaction_timestamp()
  OR manifest->'registration_program_claimed' IS DISTINCT FROM 'false'::jsonb
  OR manifest->'object_command' IS DISTINCT FROM '0'::jsonb
  OR certificate->'action' IS DISTINCT FROM '1'::jsonb OR certificate ? 'initial_access_labels'
  OR certificate->>'actor' IS DISTINCT FROM p_actor OR certificate->'tuple' IS DISTINCT FROM p_intent->'Tuple'
  OR jsonb_typeof(certificate->'versionless') IS DISTINCT FROM 'boolean'
  OR jsonb_typeof(input_command) IS DISTINCT FROM 'object' OR jsonb_typeof(input_command->'parent_chain') IS DISTINCT FROM 'array'
  OR jsonb_typeof(input_command->'labels') IS DISTINCT FROM 'object'
  OR (input_command->>'dotted_type',input_command->>'object_id') IS DISTINCT FROM (dotted,identifier)
  OR coalesce(model,'')='' OR coalesce(dotted,'')='' OR coalesce(identifier,'')='' OR coalesce(module_value,'')=''
  OR tuple_value->>'Object' IS DISTINCT FROM model||':'||identifier
  OR coalesce(relation_value,'')='' OR coalesce(subject_value,'')=''
  OR jsonb_typeof(commands) IS DISTINCT FROM 'array' OR commands#>>'{0,kind}' IS DISTINCT FROM 'mirror'
  OR manifest#>'{registration_body,program,commands}' IS DISTINCT FROM commands
  OR result_value->>'CatalogType' IS DISTINCT FROM dotted OR jsonb_typeof(result_value->'Changed') IS DISTINCT FROM 'boolean'
  OR jsonb_typeof(result_value->'ProjectionUnchanged') IS DISTINCT FROM 'boolean' THEN
  RAISE EXCEPTION 'ordinary registration closed body is missing or changed' USING ERRCODE='42501';
 END IF;
 version_value:=kaname._authority_resource_registration_version_v2(input_command->>'source_version');
 versionless:=(certificate->>'versionless')::boolean;
 FOREACH field IN ARRAY ARRAY['images','fold_images','bindings','audits','reconcile','outboxes'] LOOP
  IF jsonb_typeof(physical->field) IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'ordinary registration physical obligations are missing' USING ERRCODE='42501';
  END IF;
  rows_used:=rows_used+jsonb_array_length(physical->field);
 END LOOP;
 command_count:=jsonb_array_length(commands);
 rows_used:=rows_used+command_count;
 reads_used:=reads_used+command_count;
 IF rows_used>p_rows OR reads_used>p_reads THEN
  RAISE EXCEPTION 'ordinary registration body exceeds its budget' USING ERRCODE='54000';
 END IF;
 IF EXISTS(SELECT FROM jsonb_array_elements(commands) c
  WHERE jsonb_typeof(c->'operations') IS DISTINCT FROM 'object'
   OR coalesce(c->>'kind','') NOT IN ('mirror','scope_clear','scope_insert','receipt_invalidate','receipt_save','pointer_save',
    'registration_journal','registration_audit','registration_reconcile'))
  OR jsonb_array_length(physical->'outboxes')>1 THEN
  RAISE EXCEPTION 'ordinary registration command escaped the closed program' USING ERRCODE='42501';
 END IF;
 -- The canonical INSERT RETURNING uses these view columns. Preserve the
 -- straightforward checks for table SQL, including zero-row UPDATE/DELETE.
 FOREACH field IN ARRAY ARRAY['dotted_type','object_id','parent_project_id','parent_account_id','labels','source_version','parent_chain'] LOOP
  IF has_column_privilege(runtime_oid,command_view,field,'INSERT') IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'ordinary registration original view INSERT privilege changed' USING ERRCODE='42501';
  END IF;
 END LOOP;
 FOREACH field IN ARRAY ARRAY['type_live','model_type','applied','projection_unchanged'] LOOP
  IF has_column_privilege(runtime_oid,command_view,field,'SELECT') IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'ordinary registration original view RETURNING privilege changed' USING ERRCODE='42501';
  END IF;
 END LOOP;
 IF has_schema_privilege(runtime_oid,'kaname','USAGE') IS DISTINCT FROM true
  OR has_table_privilege(runtime_oid,'kaname.object_project_binding','SELECT') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ordinary registration original schema or binding privilege changed' USING ERRCODE='42501';
 END IF;
 FOR acl IN SELECT op.key AS relation_name,jsonb_agg(DISTINCT v.value) AS required_operations
  FROM jsonb_array_elements(commands) c CROSS JOIN LATERAL jsonb_each(c->'operations') op
  CROSS JOIN LATERAL jsonb_array_elements_text(op.value) v(value)
  GROUP BY op.key
 LOOP
  IF acl.relation_name NOT IN ('resource_mirror','object_project_binding','resource_parent_edge','resource_registration_scope',
   'producer_source_receipt','resource_registration_pointer','resource_registration_retirement','fga_outbox','relation_fact',
   'audit_outbox','resource_reconcile_outbox') THEN
   RAISE EXCEPTION 'ordinary registration operation escaped the closed relation set' USING ERRCODE='42501';
  END IF;
  operations:=acl.required_operations;
  IF operations ?| ARRAY['UPDATE','DELETE'] THEN operations:=operations||'["SELECT"]'::jsonb; END IF;
  relation_oid:=to_regclass('kaname.'||acl.relation_name);
  FOR field IN SELECT jsonb_array_elements_text(operations) LOOP
   reads_used:=reads_used+1;
   IF reads_used>p_reads THEN RAISE EXCEPTION 'ordinary registration body exceeds its budget' USING ERRCODE='54000'; END IF;
   IF field NOT IN ('SELECT','INSERT','UPDATE','DELETE') OR has_table_privilege(runtime_oid,relation_oid,field) IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'ordinary registration original table privilege changed' USING ERRCODE='42501';
   END IF;
  END LOOP;
 END LOOP;
 IF jsonb_array_length(physical->'outboxes')=1 THEN
  reads_used:=reads_used+2;
  IF reads_used>p_reads THEN RAISE EXCEPTION 'ordinary registration body exceeds its budget' USING ERRCODE='54000'; END IF;
  IF has_sequence_privilege(runtime_oid,pg_get_serial_sequence('kaname.fga_outbox','id'),'USAGE,UPDATE') IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'ordinary registration original journal sequence privilege changed' USING ERRCODE='42501';
  END IF;
 END IF;
 UPDATE ONLY pg_temp.kaname_ordinary_registration_executor e SET phase='body'
 WHERE e.singleton AND e.nonce::text=proof->>'nonce' AND e.phase='clocked';
 IF NOT FOUND OR kaname.authority_resource_assert_body_v2(p_intent) IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ordinary registration body admission failed' USING ERRCODE='42501';
 END IF;
 body_values:=kaname.authority_resource_registration_body_values_v2();
 IF body_values->'commands' IS DISTINCT FROM commands OR body_values->'result' IS DISTINCT FROM result_value
  OR body_values->'audits' IS DISTINCT FROM physical->'audits'
  OR (body_values->>'transaction_at')::timestamptz IS DISTINCT FROM transaction_at
  OR (body_values->>'decision_at')::timestamptz IS DISTINCT FROM p_decision_at THEN
  RAISE EXCEPTION 'ordinary registration claimed program changed' USING ERRCODE='42501';
 END IF;
 FOR ordinal IN 1..command_count LOOP
  command_value:=kaname.authority_resource_registration_step_v2(ordinal);
  IF command_value IS DISTINCT FROM commands->(ordinal-1) THEN
   RAISE EXCEPTION 'ordinary registration current command differs' USING ERRCODE='42501';
  END IF;
  row_value:=command_value->'row';
  CASE command_value->>'kind'
  WHEN 'mirror' THEN
   INSERT INTO kaname.resource_registration_command(dotted_type,object_id,parent_project_id,parent_account_id,labels,source_version,parent_chain)
   VALUES(dotted,identifier,input_command->>'parent_project_id',input_command->>'parent_account_id',input_command->'labels',
    version_value,ARRAY(SELECT v FROM jsonb_array_elements_text(input_command->'parent_chain') WITH ORDINALITY e(v,i) ORDER BY i))
   RETURNING type_live,model_type,applied,projection_unchanged INTO STRICT outcome;
   IF outcome.type_live IS DISTINCT FROM true OR outcome.model_type IS DISTINCT FROM model
    OR to_jsonb(outcome.applied) IS DISTINCT FROM command_value->'applied'
    OR to_jsonb(outcome.projection_unchanged) IS DISTINCT FROM command_value->'projection_unchanged' THEN
    RAISE EXCEPTION 'ordinary registration mirror outcome changed' USING ERRCODE='42501';
   END IF;
  WHEN 'scope_clear' THEN
   DELETE FROM ONLY kaname.resource_registration_scope s WHERE s.object_type=model AND s.object_id=identifier;
  WHEN 'scope_insert' THEN
   IF (row_value->>'object_type',row_value->>'object_id') IS DISTINCT FROM (model,identifier)
    OR coalesce(row_value->>'account_id','')='' THEN
    RAISE EXCEPTION 'ordinary registration scope differs from the held object' USING ERRCODE='42501';
   END IF;
   INSERT INTO kaname.resource_registration_scope(object_type,object_id,project_id,account_id)
   VALUES(model,identifier,row_value->>'project_id',row_value->>'account_id') ON CONFLICT DO NOTHING;
  WHEN 'receipt_invalidate' THEN
   UPDATE kaname.producer_source_receipt r SET active=false,invalidation='projection_replaced',
    source_version=greatest(r.source_version,version_value),model_identity=NULL,catalog_identity=NULL,projector_version=NULL
   WHERE r.kind='registration_owner' AND r.object_type=model AND r.object_id=identifier;
  WHEN 'receipt_save' THEN
   row_value:=command_value->'receipt';
   IF jsonb_typeof(row_value) IS DISTINCT FROM 'object'
    OR (row_value->>'kind',row_value->>'module',row_value->>'object_type',row_value->>'object_id')
      IS DISTINCT FROM ('registration_owner',module_value,model,identifier) THEN
    RAISE EXCEPTION 'ordinary registration receipt differs from the held object' USING ERRCODE='42501';
   END IF;
   UPDATE kaname.producer_source_receipt p
    SET active=false,invalidation='module_replaced',model_identity=NULL,catalog_identity=NULL,projector_version=NULL
   FROM jsonb_populate_record(NULL::kaname.producer_source_receipt,row_value) r
   WHERE p.kind=r.kind AND p.object_type=r.object_type AND p.object_id=r.object_id AND p.module<>r.module;
   INSERT INTO kaname.producer_source_receipt(kind,module,catalog_type,object_type,object_id,relation,subject_type,
    subject_id,condition_name,condition_parameters,scopes,source_version,versionless,active)
   SELECT r.kind,r.module,r.catalog_type,r.object_type,r.object_id,r.relation,r.subject_type,r.subject_id,
    r.condition_name,r.condition_parameters,r.scopes,r.source_version,r.versionless,true
   FROM jsonb_populate_record(NULL::kaname.producer_source_receipt,row_value) r
   ON CONFLICT(kind,module,object_type,object_id,relation,subject_type,subject_id) DO UPDATE
    SET catalog_type=EXCLUDED.catalog_type,scopes=EXCLUDED.scopes,
     source_version=greatest(producer_source_receipt.source_version,EXCLUDED.source_version),
     versionless=EXCLUDED.versionless,active=true,invalidation='',model_identity=NULL,catalog_identity=NULL,projector_version=NULL;
  WHEN 'pointer_save' THEN
   INSERT INTO kaname.resource_registration_pointer(module,object_type,object_id,relation,subject,source_version,versionless)
   VALUES(module_value,model,identifier,relation_value,subject_value,version_value,versionless)
   ON CONFLICT(module,object_type,object_id,relation,subject) DO UPDATE
    SET source_version=greatest(resource_registration_pointer.source_version,EXCLUDED.source_version),active=true,versionless=EXCLUDED.versionless
    WHERE EXCLUDED.versionless OR resource_registration_pointer.source_version<EXCLUDED.source_version
     OR (resource_registration_pointer.source_version=EXCLUDED.source_version
      AND resource_registration_pointer.active AND NOT resource_registration_pointer.versionless);
   GET DIAGNOSTICS affected=ROW_COUNT;
   IF affected<>1 THEN RAISE EXCEPTION 'ordinary registration pointer version refused' USING ERRCODE='42501'; END IF;
  WHEN 'registration_journal' THEN
   row_value:=command_value->'journal';
   IF row_value->>'event_type' IS DISTINCT FROM 'fga.tuple.write'
    OR (row_value->>'created_at')::timestamptz IS DISTINCT FROM transaction_at
    OR physical->'outboxes' IS DISTINCT FROM jsonb_build_array(
     jsonb_build_object('command',ordinal,'row',row_value,'requires_update_acl',false)) THEN
    RAISE EXCEPTION 'ordinary registration journal differs from the selected fold' USING ERRCODE='42501';
   END IF;
   DELETE FROM ONLY kaname.resource_registration_retirement r
   WHERE r.object_type=model AND r.object_id=identifier AND r.relation=relation_value AND r.subject=subject_value
    AND relation_value IN ('project','parent','owner');
   UPDATE ONLY pg_temp.kaname_ordinary_registration_executor e SET phase='journal'
   WHERE e.singleton AND e.nonce::text=proof->>'nonce' AND e.phase='body';
   IF NOT FOUND THEN RAISE EXCEPTION 'ordinary registration journal is out of order' USING ERRCODE='42501'; END IF;
   -- The default consumes the held sequence slot. Store neither a supplied ID
   -- nor a separate fact. The actual INSERT drives the existing fold.
   INSERT INTO kaname.fga_outbox(event_type,payload,created_at)
   VALUES(row_value->>'event_type',row_value->'payload',transaction_at);
   UPDATE ONLY pg_temp.kaname_ordinary_registration_executor e SET phase='body'
   FROM ONLY pg_temp.kaname_authority_resource_manifest m
   WHERE e.singleton AND e.nonce::text=proof->>'nonce' AND e.phase='journal' AND m.nonce=e.nonce::text
    AND m.state='body' AND m.object_command=ordinal AND m.consumed_object_folds=ARRAY[1];
   IF NOT FOUND THEN RAISE EXCEPTION 'ordinary registration journal fold was not consumed' USING ERRCODE='42501'; END IF;
  WHEN 'registration_audit' THEN
   IF row_value->>'id' IS DISTINCT FROM certificate->>'audit_id' OR coalesce(row_value->>'id','')=''
    OR row_value->>'event_type' IS DISTINCT FROM 'iam.resource_registration.registered'
    OR (row_value->>'created_at')::timestamptz IS DISTINCT FROM transaction_at
    OR (row_value->>'next_attempt_at')::timestamptz IS DISTINCT FROM transaction_at THEN
    RAISE EXCEPTION 'ordinary registration audit differs from the reservation' USING ERRCODE='42501';
   END IF;
   INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload,status,attempts,created_at,next_attempt_at)
   VALUES(row_value->>'id',row_value->>'event_type',row_value->>'tenant_account_id',row_value->'event_payload',
    'pending',0,transaction_at,transaction_at);
  WHEN 'registration_reconcile' THEN
   IF coalesce(row_value->>'id','') !~ '^[1-9][0-9]{0,18}$'
    OR (row_value->>'event_type',row_value->>'object_type',row_value->>'object_id') IS DISTINCT FROM ('mirror.upsert',dotted,identifier)
    OR (row_value->>'created_at')::timestamptz IS DISTINCT FROM transaction_at THEN
    RAISE EXCEPTION 'ordinary registration reconciliation differs from the reservation' USING ERRCODE='42501';
   END IF;
   INSERT INTO kaname.resource_reconcile_outbox(id,event_type,object_type,object_id,created_at,attempt_count) OVERRIDING SYSTEM VALUE
   VALUES((row_value->>'id')::bigint,row_value->>'event_type',dotted,identifier,transaction_at,0);
  ELSE RAISE EXCEPTION 'ordinary registration current command is unknown' USING ERRCODE='42501';
  END CASE;
 END LOOP;

 -- The existing completion trigger checks every required write, binding,
 -- audit, reconcile and fold. Check uniqueness before firing the named
 -- constraint, so a second TEMP trigger cannot run as the migration owner.
 manifest_oid:=to_regclass('pg_temp.kaname_authority_resource_manifest');
 IF (SELECT count(*)=1 AND bool_and(c.contype='t' AND c.condeferrable AND c.condeferred AND c.conrelid=manifest_oid
   AND EXISTS(SELECT FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class r ON r.oid=t.tgrelid
    WHERE t.tgconstraint=c.oid AND t.tgrelid=c.conrelid AND t.tgenabled='O' AND t.tgtype=5 AND NOT t.tgisinternal
     AND t.tgdeferrable AND t.tginitdeferred AND t.tgnargs=0 AND t.tgqual IS NULL
     AND r.relowner=current_user::regrole AND r.relpersistence='t' AND r.relkind='r' AND r.relnamespace=c.connamespace
     AND t.tgfoid='kaname._authority_resource_require_completion_v2()'::regprocedure))
  FROM pg_catalog.pg_constraint c WHERE c.connamespace=pg_my_temp_schema() AND c.conname='authority_resource_completion')
  IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ordinary registration completion constraint changed' USING ERRCODE='42501';
 END IF;
 SET CONSTRAINTS pg_temp.authority_resource_completion IMMEDIATE;
 UPDATE ONLY pg_temp.kaname_ordinary_registration_executor e SET phase='complete'
 WHERE e.singleton AND e.nonce::text=proof->>'nonce' AND e.phase='body';
 IF NOT FOUND THEN RAISE EXCEPTION 'ordinary registration completion is out of order' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object('result',result_value,'decision_at',p_decision_at,'rows',rows_used,'reads',reads_used);
END;
$body$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE port constant regprocedure:='kaname._authority_ordinary_registration_body_v1(jsonb,timestamptz,text,integer,integer)'::regprocedure;
 grantee record;
BEGIN
 FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
  CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
  LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=port AND a.grantee<>p.proowner LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',port,CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
 END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname._authority_ordinary_registration_body_v1(jsonb,timestamptz,text,integer,integer);
