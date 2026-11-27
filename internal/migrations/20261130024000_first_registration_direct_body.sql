-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Owner-only execution of the selected first-registration program for a project's new object.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_body_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $direct_body$
DECLARE
 frame record;storage oid;manifest jsonb;cert jsonb;body_values jsonb;commands jsonb;command_value jsonb;
 step_kinds text[]:=ARRAY['mirror','scope_clear','scope_insert','receipt_invalidate','registration_journal','registration_audit','registration_reconcile'];
 ordinal integer;model text;dotted text;identifier text;project_id_value text;account_id_value text;
 tuple_value jsonb;version_value timestamptz;scope_value jsonb;journal_value jsonb;audit_value jsonb;reconcile_value jsonb;
 result_value jsonb;acl record;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed' THEN
  RAISE EXCEPTION 'first registration body requires direct read committed entry' USING ERRCODE='42501';END IF;
 FOREACH storage IN ARRAY ARRAY[to_regclass('pg_temp.kaname_authority_first_registration_executor')::oid,
  to_regclass('pg_temp.kaname_authority_resource_manifest')::oid,to_regclass('pg_temp.kaname_authority_attestation')::oid,
  to_regclass('pg_temp.kaname_authority_consumer')::oid] LOOP
  IF NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=storage AND c.relnamespace=pg_my_temp_schema()
   AND c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='t'
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)) THEN
   RAISE EXCEPTION 'first registration body storage is not private' USING ERRCODE='42501';END IF;
 END LOOP;
 SELECT m.nonce,m.transaction_at,m.decision_at,e.executor_oid,e.runtime_oid,e.runtime_name INTO frame
 FROM ONLY pg_temp.kaname_authority_resource_manifest m JOIN ONLY pg_temp.kaname_authority_first_registration_executor e ON
  (m.nonce,m.backend,m.transaction_id,m.invoker_oid)=(e.nonce::text,e.backend::text,e.transaction_id::text,e.executor_oid)
 JOIN ONLY pg_temp.kaname_authority_attestation a ON a.singleton AND
  (a.nonce,a.backend,a.transaction_id,a.invoker_oid,a.decision_at)=(e.nonce,e.backend,e.transaction_id,e.executor_oid,m.decision_at)
 JOIN ONLY pg_temp.kaname_authority_consumer c ON c.singleton AND c.finalized AND c.abi=2 AND c.profile='resource_pending'
  AND (c.nonce,c.backend,c.transaction_id,c.invoker_oid)=(e.nonce,e.backend,e.transaction_id,e.executor_oid)
 JOIN ONLY kaname.authority_role_actor_login r ON r.singleton AND
  (r.role_oid,r.role_name,r.runtime_oid,r.runtime_name)=(e.executor_oid,e.executor_name,e.runtime_oid,e.runtime_name)
 WHERE m.state='final' AND m.mode='global' AND m.consumer_profile='resource_pending' AND isfinite(m.decision_at)
  AND m.transaction_at=transaction_timestamp() AND m.object_command=0 AND NOT m.registration_program_claimed
  AND m.intent->'Action'='1'::jsonb AND NOT (m.intent ? 'kind') AND m.intent->'InitialAccessLabels'=m.registration_certificate->'initial_access_labels'
  AND m.registration_sources#>'{before,mirror}'='null'::jsonb AND m.registration_certificate ? 'initial_access_labels'
  AND jsonb_typeof(m.registration_authority->'initial_producer_cohort')='object'
  AND jsonb_typeof(m.registration_authority->'initial_relation_custody')='object'
  AND m.registration_authority#>>'{initial_grant_enrollment,runtime_oid}'=e.runtime_oid::text
  AND e.singleton AND e.mirror_phase='ready' AND NOT e.prewait_open AND e.executor_name=session_user
  AND e.backend=pg_backend_pid() AND e.transaction_id=pg_current_xact_id_if_assigned() AND e.executor_oid<>e.runtime_oid;
 IF NOT FOUND THEN RAISE EXCEPTION 'first registration body lacks a selected Grant' USING ERRCODE='42501';END IF;
 IF kaname.authority_role_actor_pair_ready_v1(frame.runtime_oid,frame.runtime_name::text) IS DISTINCT FROM true
  OR has_schema_privilege(frame.runtime_oid,'kaname','USAGE') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration linked role changed' USING ERRCODE='42501';END IF;
 manifest:=kaname._authority_resource_manifest_v2();cert:=manifest->'registration_certificate';
 commands:=manifest#>'{registration_program,commands}';model:=cert->>'model_type';dotted:=cert->>'object_type';
 identifier:=cert->>'object_id';project_id_value:=cert#>>'{command,parent_project_id}';account_id_value:=cert#>>'{command,parent_account_id}';
 tuple_value:=cert->'tuple';version_value:=kaname._authority_resource_registration_version_v2(cert#>>'{command,source_version}');
 scope_value:=jsonb_build_object('object_type',model,'object_id',identifier,'project_id',project_id_value,'account_id',account_id_value);
 result_value:=jsonb_build_object('CatalogType',dotted,'Changed',true,'ProjectionUnchanged',false);
 IF manifest->>'nonce' IS DISTINCT FROM frame.nonce OR manifest->>'state' IS DISTINCT FROM 'final'
  OR (manifest->>'decision_at')::timestamptz IS DISTINCT FROM frame.decision_at OR jsonb_typeof(commands) IS DISTINCT FROM 'array'
  OR jsonb_array_length(commands) IS DISTINCT FROM cardinality(step_kinds)
  OR manifest#>'{registration_body,program,commands}' IS DISTINCT FROM commands
  OR manifest#>'{registration_body,result}' IS DISTINCT FROM result_value
  OR (SELECT array_agg(x->>'kind' ORDER BY i) FROM jsonb_array_elements(commands) WITH ORDINALITY t(x,i)) IS DISTINCT FROM step_kinds
  OR cert->'action' IS DISTINCT FROM '1'::jsonb OR cert->'versionless' IS DISTINCT FROM 'false'::jsonb
  OR NOT isfinite(version_value) OR coalesce(model,'')='' OR coalesce(dotted,'')='' OR coalesce(identifier,'')=''
  OR coalesce(project_id_value,'')='' OR coalesce(account_id_value,'')=''
  OR cert->'new_scopes' IS DISTINCT FROM jsonb_build_array(jsonb_build_object('Registered',true,'ProjectID',project_id_value,'AccountID',account_id_value))
  OR tuple_value IS DISTINCT FROM jsonb_build_object('User','project:'||project_id_value,'Relation','project','Object',model||':'||identifier)
  OR commands#>'{0,applied}' IS DISTINCT FROM 'true'::jsonb OR commands#>'{0,projection_unchanged}' IS DISTINCT FROM 'false'::jsonb
  OR commands#>'{2,row}' IS DISTINCT FROM scope_value THEN
  RAISE EXCEPTION 'first registration body differs from the certified project program' USING ERRCODE='42501';END IF;
 journal_value:=commands#>'{4,journal}';audit_value:=commands#>'{5,row}';reconcile_value:=commands#>'{6,row}';
 IF journal_value IS DISTINCT FROM jsonb_build_object('event_type','fga.tuple.write','payload',jsonb_build_object(
    'user',tuple_value->'User','relation',tuple_value->'Relation','object',tuple_value->'Object','source_version',version_value),'created_at',frame.transaction_at)
  OR manifest#>'{registration_physical,outboxes}' IS DISTINCT FROM jsonb_build_array(
     jsonb_build_object('command',5,'row',journal_value,'requires_update_acl',false))
  OR manifest#>'{registration_physical,audits}' IS DISTINCT FROM jsonb_build_array(jsonb_build_object('command',6,'row',audit_value))
  OR audit_value->>'id' IS DISTINCT FROM cert->>'audit_id' OR coalesce(audit_value->>'id','')=''
  OR (audit_value->>'event_type',audit_value->>'tenant_account_id') IS DISTINCT FROM ('iam.resource_registration.registered',account_id_value)
  OR (audit_value->>'created_at')::timestamptz IS DISTINCT FROM frame.transaction_at
  OR (audit_value->>'next_attempt_at')::timestamptz IS DISTINCT FROM frame.transaction_at
  OR manifest#>'{registration_physical,reconcile}' IS DISTINCT FROM jsonb_build_array(jsonb_build_object('command',7,'row',reconcile_value))
  OR coalesce(reconcile_value->>'id','') !~ '^[1-9][0-9]{0,18}$'
  OR reconcile_value IS DISTINCT FROM jsonb_build_object('id',(reconcile_value->>'id')::bigint,'event_type','mirror.upsert',
    'object_type',dotted,'object_id',identifier,'created_at',frame.transaction_at,'sent_at',NULL,'last_error',NULL,'attempt_count',0)
  OR manifest#>'{registration_step_obligations,7,reconcile}' IS DISTINCT FROM jsonb_build_array(reconcile_value->'id') THEN
  RAISE EXCEPTION 'first registration journal or reservation differs' USING ERRCODE='42501';END IF;
 -- Recheck the original SQL authority, including the operations whose predicates may match zero rows.
 -- Table-level rights match the closed physical-relations prewait. The mirror helper additionally checks its protected column.
 FOR acl IN SELECT * FROM (VALUES ('resource_parent_edge','SELECT'),('resource_parent_edge','DELETE'),('resource_parent_edge','INSERT'),
   ('resource_registration_scope','SELECT'),('resource_registration_scope','DELETE'),('resource_registration_scope','INSERT'),
   ('producer_source_receipt','SELECT'),('producer_source_receipt','UPDATE'),('resource_registration_retirement','SELECT'),
   ('resource_registration_retirement','DELETE'),('fga_outbox','INSERT'),('relation_fact','SELECT'),('relation_fact','INSERT'),
   ('relation_fact','UPDATE'),('audit_outbox','INSERT'),('resource_reconcile_outbox','INSERT')) x(rel,op) LOOP
  IF has_table_privilege(frame.runtime_oid,to_regclass('kaname.'||acl.rel),acl.op) IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'first registration original table privilege changed' USING ERRCODE='42501';END IF;
 END LOOP;
 IF cert#>'{catalog,permanent_project}'='true'::jsonb AND (has_table_privilege(frame.runtime_oid,'kaname.object_project_binding','SELECT') IS DISTINCT FROM true
    OR has_table_privilege(frame.runtime_oid,'kaname.object_project_binding','INSERT') IS DISTINCT FROM true) THEN
  RAISE EXCEPTION 'first registration original binding privilege changed' USING ERRCODE='42501';END IF;
 IF has_sequence_privilege(frame.runtime_oid,pg_get_serial_sequence('kaname.fga_outbox','id'),'USAGE,UPDATE') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration original journal privilege changed' USING ERRCODE='42501';END IF;
 IF kaname.authority_resource_assert_body_v2(manifest->'intent') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration body admission failed' USING ERRCODE='42501';END IF;
 body_values:=kaname.authority_resource_registration_body_values_v2();
 IF body_values->'commands' IS DISTINCT FROM commands OR body_values->'result' IS DISTINCT FROM result_value
  OR (body_values->>'transaction_at')::timestamptz IS DISTINCT FROM frame.transaction_at
  OR (body_values->>'decision_at')::timestamptz IS DISTINCT FROM frame.decision_at THEN
  RAISE EXCEPTION 'first registration claimed program changed' USING ERRCODE='42501';END IF;
 FOR ordinal IN 1..cardinality(step_kinds) LOOP
  command_value:=kaname.authority_resource_registration_step_v2(ordinal);
  IF command_value IS DISTINCT FROM commands->(ordinal-1) THEN
   RAISE EXCEPTION 'first registration current command differs' USING ERRCODE='42501';END IF;
  CASE ordinal
   WHEN 1 THEN PERFORM kaname._authority_resource_first_registration_mirror_step_v1();
   WHEN 2 THEN DELETE FROM ONLY kaname.resource_registration_scope s WHERE s.object_type=model AND s.object_id=identifier;
   WHEN 3 THEN
    INSERT INTO kaname.resource_registration_scope(object_type,object_id,project_id,account_id)
    VALUES(model,identifier,project_id_value,account_id_value) ON CONFLICT DO NOTHING;
   WHEN 4 THEN
    UPDATE kaname.producer_source_receipt r SET active=false,invalidation='projection_replaced',
     source_version=greatest(r.source_version,version_value),model_identity=NULL,catalog_identity=NULL,projector_version=NULL
    WHERE r.kind='registration_owner' AND r.object_type=model AND r.object_id=identifier;
   WHEN 5 THEN
    DELETE FROM ONLY kaname.resource_registration_retirement r WHERE r.object_type=model AND r.object_id=identifier
     AND r.relation=tuple_value->>'Relation' AND r.subject=tuple_value->>'User' AND tuple_value->>'Relation' IN ('project','parent','owner');
    UPDATE ONLY pg_temp.kaname_authority_first_registration_executor e SET mirror_phase='journal'
     WHERE e.singleton AND e.nonce::text=frame.nonce AND e.mirror_phase='done' AND NOT e.prewait_open;
    IF NOT FOUND THEN RAISE EXCEPTION 'first registration journal is not next' USING ERRCODE='42501';END IF;
    -- The actual default claims its reserved sequence slot. AFTER ROW and statement callbacks apply and consume the selected fold.
    INSERT INTO kaname.fga_outbox(event_type,payload,created_at)
    VALUES(journal_value->>'event_type',journal_value->'payload',frame.transaction_at);
    UPDATE ONLY pg_temp.kaname_authority_first_registration_executor e SET mirror_phase='done'
     FROM ONLY pg_temp.kaname_authority_resource_manifest m WHERE e.singleton AND e.nonce::text=frame.nonce AND e.mirror_phase='journal'
      AND m.nonce=e.nonce::text AND m.state='body' AND m.object_command=5 AND m.consumed_object_folds=ARRAY[1];
    IF NOT FOUND THEN RAISE EXCEPTION 'first registration journal fold was not consumed' USING ERRCODE='42501';END IF;
   WHEN 6 THEN
    INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload,status,attempts,created_at,next_attempt_at)
    VALUES(audit_value->>'id',audit_value->>'event_type',audit_value->>'tenant_account_id',audit_value->'event_payload','pending',0,frame.transaction_at,frame.transaction_at);
   WHEN 7 THEN
    INSERT INTO kaname.resource_reconcile_outbox(id,event_type,object_type,object_id,created_at,attempt_count) OVERRIDING SYSTEM VALUE
    VALUES((reconcile_value->>'id')::bigint,reconcile_value->>'event_type',dotted,identifier,frame.transaction_at,0);
  END CASE;
 END LOOP;
 IF NOT EXISTS(SELECT FROM ONLY pg_temp.kaname_authority_resource_manifest m WHERE m.nonce=frame.nonce AND m.invoker_oid=frame.executor_oid
  AND m.backend=pg_backend_pid()::text AND m.transaction_id=pg_current_xact_id_if_assigned()::text AND m.decision_at=frame.decision_at
  AND m.state='body' AND m.registration_program_claimed AND m.object_command=7 AND m.consumed_object_folds=ARRAY[1]
  AND m.consumed_audit_ids=ARRAY[audit_value->>'id'] AND m.consumed_reconcile_ids=ARRAY[(reconcile_value->>'id')::bigint]) THEN
  RAISE EXCEPTION 'first registration body effects were not consumed' USING ERRCODE='42501';END IF;
 RETURN jsonb_build_object('result',result_value,'decision_at',frame.decision_at);
END;
$direct_body$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_journal_oid_v1(p_proof jsonb,p_fold boolean) RETURNS oid
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $journal_oid$
DECLARE invoker oid:=(p_proof->>'invoker_oid')::oid;linked oid;storage oid;
BEGIN
 -- Ordinary defaults and folds keep the signed invoker. A relation with the
 -- same name created by an ordinary caller is never opened.
 IF p_proof->>'kind' IS DISTINCT FROM 'resource' OR p_proof->>'purpose' IS DISTINCT FROM 'participant'
  OR p_proof->>'writer_contract' IS DISTINCT FROM '2' OR p_proof->>'mode' IS DISTINCT FROM 'global'
  OR p_proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending' OR p_proof->>'consumer_abi' IS DISTINCT FROM '2'
  OR p_proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR p_fold IS NULL
  OR pg_trigger_depth()<>(CASE WHEN p_fold THEN 1 ELSE 0 END) THEN RETURN invoker;END IF;
 FOREACH storage IN ARRAY ARRAY[to_regclass('pg_temp.kaname_authority_first_registration_executor')::oid,
  to_regclass('pg_temp.kaname_authority_resource_manifest')::oid] LOOP
  IF NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=storage AND c.relnamespace=pg_my_temp_schema() AND c.relowner=current_user::regrole
    AND c.relpersistence='t' AND c.relkind='r' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
     WHERE a.grantee<>c.relowner)) THEN RETURN invoker;END IF;
 END LOOP;
 SELECT e.runtime_oid INTO linked FROM ONLY pg_temp.kaname_authority_first_registration_executor e
 JOIN ONLY pg_temp.kaname_authority_resource_manifest m ON
  (m.nonce,m.backend,m.transaction_id,m.invoker_oid)=(e.nonce::text,e.backend::text,e.transaction_id::text,e.executor_oid)
 JOIN ONLY kaname.authority_role_actor_login r ON r.singleton AND
  (r.role_oid,r.role_name,r.runtime_oid,r.runtime_name)=(e.executor_oid,e.executor_name,e.runtime_oid,e.runtime_name)
 WHERE e.singleton AND NOT e.prewait_open AND e.mirror_phase='journal' AND e.executor_name=session_user AND e.executor_oid<>e.runtime_oid
  AND e.backend=pg_backend_pid() AND e.transaction_id=pg_current_xact_id_if_assigned()
  AND (m.nonce,m.backend,m.transaction_id,m.invoker_oid)=(p_proof->>'nonce',p_proof->>'backend',p_proof->>'transaction_id',invoker)
  AND m.decision_at=(p_proof->>'decision_at')::timestamptz AND m.mode='global' AND m.consumer_profile='resource_pending'
  AND m.state='body' AND m.registration_program_claimed AND m.object_command=5 AND m.consumed_object_folds=ARRAY[]::integer[]
  AND m.registration_program#>>'{commands,4,kind}'='registration_journal' AND m.registration_certificate#>>'{tuple,Relation}'='project'
  AND m.intent->'Action'='1'::jsonb AND m.registration_sources#>'{before,mirror}'='null'::jsonb
  AND m.registration_certificate->'initial_access_labels'=m.intent->'InitialAccessLabels'
  AND m.registration_authority#>>'{initial_grant_enrollment,runtime_oid}'=e.runtime_oid::text
  AND kaname.authority_role_actor_pair_ready_v1(e.runtime_oid,e.runtime_name::text);
 RETURN coalesce(linked,invoker);
END;
$journal_oid$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure;grantee record;
BEGIN
 FOREACH fn IN ARRAY ARRAY['kaname._authority_resource_first_registration_body_v1()'::regprocedure,'kaname._authority_resource_first_registration_journal_oid_v1(jsonb,boolean)'::regprocedure] LOOP
  FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
   CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
   LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
  END LOOP;
 END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)',
         'd54e6204c5bc8455fe1481a841056dead90cd0a4261c8c0c5ffbfa3f1151e7a6',
         '277f2255b72d96c8197d70913e2e81bf73bde54cee0626e78f51efa021d9d281',
         jsonb_build_array(
          jsonb_build_array($was$'ready','dispatch','inserting','checked','done'$was$,$becomes$'ready','dispatch','inserting','checked','done','journal'$becomes$))),
        ('authority_resource_fold_body_v2(text,jsonb,timestamptz)',
         '6be8def5de6ed9a89e95f50764835b8da6baa06ca26a053b84bb4d6279b38282',
         'e70550da9069c94673dd8359830767f2f518f0f56a5d0cb8ea7870a44243d53c',
         jsonb_build_array(
          jsonb_build_array($was$ invoker:=(manifest->>'invoker_oid')::oid;$was$,$becomes$ invoker:=(manifest->>'invoker_oid')::oid;
 IF manifest->'registration_certificate' ? 'initial_access_labels' AND manifest->'object_command'='5'::jsonb THEN
  invoker:=kaname._authority_resource_first_registration_journal_oid_v1(kaname.authority_protocol_attestation(),true);
 END IF;$becomes$))),
        ('_authority_sequence_default_v3(text)',
         '55bbb442c7aefc7e080eb6dc33b7255444438eb653d9d1f493986315aa8c3196',
         '17d366cd272319d948e40e7aed67d38e16750b72f97ac4879f4c112ea7eab3bf',
         jsonb_build_array(
          jsonb_build_array($was$ IF NOT has_sequence_privilege(invoker,sequence_id,'USAGE,UPDATE')$was$,$becomes$ IF p_table='fga_outbox' AND proof->>'consumer_profile'='resource_pending'
  AND to_regclass('pg_temp.kaname_authority_first_registration_executor') IS NOT NULL THEN
  invoker:=kaname._authority_resource_first_registration_journal_oid_v1(proof,false);
 END IF;
 IF NOT has_sequence_privilege(invoker,sequence_id,'USAGE,UPDATE')$becomes$))),
        ('_authority_crud_storage_v3()',
         '342ebbfbb424ea0feb8f60b9dd3f50b99d188dbed04cf7bc1cbb721fe8e71612',
         'a67e0e2c9429b0b4b1b47806080e1ec405a794c7c5c2214c1bdb02ae8237b599',
         jsonb_build_array(
          jsonb_build_array($was$d54e6204c5bc8455fe1481a841056dead90cd0a4261c8c0c5ffbfa3f1151e7a6$was$,$becomes$277f2255b72d96c8197d70913e2e81bf73bde54cee0626e78f51efa021d9d281$becomes$),
          jsonb_build_array($was$6be8def5de6ed9a89e95f50764835b8da6baa06ca26a053b84bb4d6279b38282$was$,$becomes$e70550da9069c94673dd8359830767f2f518f0f56a5d0cb8ea7870a44243d53c$becomes$),
          jsonb_build_array($was$55bbb442c7aefc7e080eb6dc33b7255444438eb653d9d1f493986315aa8c3196$was$,$becomes$17d366cd272319d948e40e7aed67d38e16750b72f97ac4879f4c112ea7eab3bf$becomes$),
          jsonb_build_array($was$ ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_body_v1()','482b4097dae5e07c5d5ab2f7d51934585d06f058e23edb70cae31e48b7dad0c1',false,'v',true,'private'),
 ('_authority_resource_first_registration_journal_oid_v1(jsonb,boolean)','a0e3c90363e7e8019643bb50d781ae8929e655f79de23b8e55c53c49eccdb8ba',false,'v',true,'private'),
 ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),$becomes$),
          jsonb_build_array($was$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;$was$,$becomes$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 IF EXISTS(SELECT FROM (VALUES ('_authority_resource_first_registration_body_v1()','jsonb'::regtype,0,NULL::text[]),
   ('_authority_resource_first_registration_journal_oid_v1(jsonb,boolean)','oid'::regtype,2,ARRAY['p_proof','p_fold'])) f(signature,rettype,narg,argnames)
  WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('kaname.'||f.signature)
   AND p.proowner=owner_oid AND p.prokind='f' AND p.prorettype=f.rettype AND NOT (p.proretset OR p.prosecdef OR p.proisstrict)
   AND p.provolatile='v' AND p.provariadic=0 AND p.pronargdefaults=0 AND p.pronargs=f.narg
   AND p.proargnames IS NOT DISTINCT FROM f.argnames AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
   AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])) THEN RETURN false;END IF;$becomes$))),
        ('_authority_full_contract_storage_v3()',
         'f546da04bc9f0e68733edc7ec108294787483fb007277fd47ff60b47efdb0e3b',
         '0bcb1f18a2b6d38f629ae6d4fad9a9a1a5cfff357453cf85f479beb0bff5282d',
         jsonb_build_array(
          jsonb_build_array($was$342ebbfbb424ea0feb8f60b9dd3f50b99d188dbed04cf7bc1cbb721fe8e71612$was$,$becomes$a67e0e2c9429b0b4b1b47806080e1ec405a794c7c5c2214c1bdb02ae8237b599$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '9d7dd2ee9b865dc26367b097d711d2988f5f0c20a2fad1b12a9adef45ed7edec',
         'efecdb8524b94d686f7f953f7f1f992f90e457909f6112e7be4fd3cc6281aaf0',
         jsonb_build_array(
          jsonb_build_array($was$342ebbfbb424ea0feb8f60b9dd3f50b99d188dbed04cf7bc1cbb721fe8e71612$was$,$becomes$a67e0e2c9429b0b4b1b47806080e1ec405a794c7c5c2214c1bdb02ae8237b599$becomes$),
          jsonb_build_array($was$f546da04bc9f0e68733edc7ec108294787483fb007277fd47ff60b47efdb0e3b$was$,$becomes$0bcb1f18a2b6d38f629ae6d4fad9a9a1a5cfff357453cf85f479beb0bff5282d$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '3021f1880838007acc92b671b4aa2de1efac5f85114247b0b9d0c9560253feb6',
         '557821512d022e65c35ca92104ee526bf3364c8f3d094877c62538ccadc5edd9',
         jsonb_build_array(
          jsonb_build_array($was$f546da04bc9f0e68733edc7ec108294787483fb007277fd47ff60b47efdb0e3b$was$,$becomes$0bcb1f18a2b6d38f629ae6d4fad9a9a1a5cfff357453cf85f479beb0bff5282d$becomes$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '75b929646de0d0fa174e753eaa973b18cc42b11ee4ee68056ef31e2d1cc4fec8',
         '0abdc6eb26119684d168502c3916a853333ce7e8e8e6a3b888ee0a760fa7d0a9',
         jsonb_build_array(
          jsonb_build_array($was$3021f1880838007acc92b671b4aa2de1efac5f85114247b0b9d0c9560253feb6$was$,$becomes$557821512d022e65c35ca92104ee526bf3364c8f3d094877c62538ccadc5edd9$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration direct body predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration direct body replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration direct body body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration direct body installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration direct body storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '0abdc6eb26119684d168502c3916a853333ce7e8e8e6a3b888ee0a760fa7d0a9',
         '75b929646de0d0fa174e753eaa973b18cc42b11ee4ee68056ef31e2d1cc4fec8',
         jsonb_build_array(
          jsonb_build_array($was$557821512d022e65c35ca92104ee526bf3364c8f3d094877c62538ccadc5edd9$was$,$becomes$3021f1880838007acc92b671b4aa2de1efac5f85114247b0b9d0c9560253feb6$becomes$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '557821512d022e65c35ca92104ee526bf3364c8f3d094877c62538ccadc5edd9',
         '3021f1880838007acc92b671b4aa2de1efac5f85114247b0b9d0c9560253feb6',
         jsonb_build_array(
          jsonb_build_array($was$0bcb1f18a2b6d38f629ae6d4fad9a9a1a5cfff357453cf85f479beb0bff5282d$was$,$becomes$f546da04bc9f0e68733edc7ec108294787483fb007277fd47ff60b47efdb0e3b$becomes$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'efecdb8524b94d686f7f953f7f1f992f90e457909f6112e7be4fd3cc6281aaf0',
         '9d7dd2ee9b865dc26367b097d711d2988f5f0c20a2fad1b12a9adef45ed7edec',
         jsonb_build_array(
          jsonb_build_array($was$0bcb1f18a2b6d38f629ae6d4fad9a9a1a5cfff357453cf85f479beb0bff5282d$was$,$becomes$f546da04bc9f0e68733edc7ec108294787483fb007277fd47ff60b47efdb0e3b$becomes$),
          jsonb_build_array($was$a67e0e2c9429b0b4b1b47806080e1ec405a794c7c5c2214c1bdb02ae8237b599$was$,$becomes$342ebbfbb424ea0feb8f60b9dd3f50b99d188dbed04cf7bc1cbb721fe8e71612$becomes$))),
        ('_authority_full_contract_storage_v3()',
         '0bcb1f18a2b6d38f629ae6d4fad9a9a1a5cfff357453cf85f479beb0bff5282d',
         'f546da04bc9f0e68733edc7ec108294787483fb007277fd47ff60b47efdb0e3b',
         jsonb_build_array(
          jsonb_build_array($was$a67e0e2c9429b0b4b1b47806080e1ec405a794c7c5c2214c1bdb02ae8237b599$was$,$becomes$342ebbfbb424ea0feb8f60b9dd3f50b99d188dbed04cf7bc1cbb721fe8e71612$becomes$))),
        ('_authority_crud_storage_v3()',
         'a67e0e2c9429b0b4b1b47806080e1ec405a794c7c5c2214c1bdb02ae8237b599',
         '342ebbfbb424ea0feb8f60b9dd3f50b99d188dbed04cf7bc1cbb721fe8e71612',
         jsonb_build_array(
          jsonb_build_array($was$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 IF EXISTS(SELECT FROM (VALUES ('_authority_resource_first_registration_body_v1()','jsonb'::regtype,0,NULL::text[]),
   ('_authority_resource_first_registration_journal_oid_v1(jsonb,boolean)','oid'::regtype,2,ARRAY['p_proof','p_fold'])) f(signature,rettype,narg,argnames)
  WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_proc p WHERE p.oid=to_regprocedure('kaname.'||f.signature)
   AND p.proowner=owner_oid AND p.prokind='f' AND p.prorettype=f.rettype AND NOT (p.proretset OR p.prosecdef OR p.proisstrict)
   AND p.provolatile='v' AND p.provariadic=0 AND p.pronargdefaults=0 AND p.pronargs=f.narg
   AND p.proargnames IS NOT DISTINCT FROM f.argnames AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
   AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])) THEN RETURN false;END IF;$was$,$becomes$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;$becomes$),
          jsonb_build_array($was$ ('_authority_resource_first_registration_body_v1()','482b4097dae5e07c5d5ab2f7d51934585d06f058e23edb70cae31e48b7dad0c1',false,'v',true,'private'),
 ('_authority_resource_first_registration_journal_oid_v1(jsonb,boolean)','a0e3c90363e7e8019643bb50d781ae8929e655f79de23b8e55c53c49eccdb8ba',false,'v',true,'private'),
 ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),$was$,$becomes$ ('_authority_resource_first_registration_select_v1(integer,integer)','baaed8e5d0b60e3c2ea805574cdfb2475f2df06724481cd14a63007419e68895',false,'v',true,'private'),$becomes$),
          jsonb_build_array($was$17d366cd272319d948e40e7aed67d38e16750b72f97ac4879f4c112ea7eab3bf$was$,$becomes$55bbb442c7aefc7e080eb6dc33b7255444438eb653d9d1f493986315aa8c3196$becomes$),
          jsonb_build_array($was$e70550da9069c94673dd8359830767f2f518f0f56a5d0cb8ea7870a44243d53c$was$,$becomes$6be8def5de6ed9a89e95f50764835b8da6baa06ca26a053b84bb4d6279b38282$becomes$),
          jsonb_build_array($was$277f2255b72d96c8197d70913e2e81bf73bde54cee0626e78f51efa021d9d281$was$,$becomes$d54e6204c5bc8455fe1481a841056dead90cd0a4261c8c0c5ffbfa3f1151e7a6$becomes$))),
        ('_authority_sequence_default_v3(text)',
         '17d366cd272319d948e40e7aed67d38e16750b72f97ac4879f4c112ea7eab3bf',
         '55bbb442c7aefc7e080eb6dc33b7255444438eb653d9d1f493986315aa8c3196',
         jsonb_build_array(
          jsonb_build_array($was$ IF p_table='fga_outbox' AND proof->>'consumer_profile'='resource_pending'
  AND to_regclass('pg_temp.kaname_authority_first_registration_executor') IS NOT NULL THEN
  invoker:=kaname._authority_resource_first_registration_journal_oid_v1(proof,false);
 END IF;
 IF NOT has_sequence_privilege(invoker,sequence_id,'USAGE,UPDATE')$was$,$becomes$ IF NOT has_sequence_privilege(invoker,sequence_id,'USAGE,UPDATE')$becomes$))),
        ('authority_resource_fold_body_v2(text,jsonb,timestamptz)',
         'e70550da9069c94673dd8359830767f2f518f0f56a5d0cb8ea7870a44243d53c',
         '6be8def5de6ed9a89e95f50764835b8da6baa06ca26a053b84bb4d6279b38282',
         jsonb_build_array(
          jsonb_build_array($was$ invoker:=(manifest->>'invoker_oid')::oid;
 IF manifest->'registration_certificate' ? 'initial_access_labels' AND manifest->'object_command'='5'::jsonb THEN
  invoker:=kaname._authority_resource_first_registration_journal_oid_v1(kaname.authority_protocol_attestation(),true);
 END IF;$was$,$becomes$ invoker:=(manifest->>'invoker_oid')::oid;$becomes$))),
        ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)',
         '277f2255b72d96c8197d70913e2e81bf73bde54cee0626e78f51efa021d9d281',
         'd54e6204c5bc8455fe1481a841056dead90cd0a4261c8c0c5ffbfa3f1151e7a6',
         jsonb_build_array(
          jsonb_build_array($was$'ready','dispatch','inserting','checked','done','journal'$was$,$becomes$'ready','dispatch','inserting','checked','done'$becomes$)))
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'first registration direct body predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'first registration direct body replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration direct body body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'first registration direct body installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'first registration direct body storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_resource_first_registration_body_v1();
DROP FUNCTION kaname._authority_resource_first_registration_journal_oid_v1(jsonb,boolean);
