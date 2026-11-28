-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Acceptance: docs/engineering/acceptance/account-scoped-registration-writer.md
-- Acceptance: docs/engineering/acceptance/anonymous-and-authenticated-are-subject-classes.md
-- The Registry enrollment reuses the existing role-writer LOGIN pair. The
-- ordinary LOGIN still drives the signed version-only and subtraction programs.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_publication_expands_v1(p_certificate jsonb,p_sources jsonb,p_program jsonb)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $expand$
BEGIN
 RETURN p_certificate->>'action'='3' AND p_program->'changed'='true'::jsonb AND (
  p_sources#>'{before,publication,published}' IS DISTINCT FROM 'true'::jsonb
  OR p_certificate#>'{catalog,live}' IS DISTINCT FROM 'true'::jsonb
  OR (p_sources#>>'{before,fact,condition_name}',p_sources#>'{before,fact,condition_params}')
    IS DISTINCT FROM ('','{}'::jsonb)
  OR NOT EXISTS (
   SELECT FROM jsonb_array_elements(p_sources#>'{before,receipts}') r
   WHERE (r->>'kind',r->>'module',r->>'catalog_type',r->>'relation',r->>'subject_type',r->>'subject_id')
    =('publication',p_certificate->>'module',p_certificate->>'object_type','v_get','system_class','anonymous')
   AND (r->'active',r->>'invalidation',r->'receipt_version',r->>'condition_name',r->>'condition_parameters')
    =('true'::jsonb,'','1'::jsonb,'','')
   AND r->'source_version'=p_sources#>'{before,publication,source_version}'
   AND r->'scopes'=p_certificate->'old_scopes'));
END;
$expand$;

-- This private frame borrows the existing runtime's DML permission for the
-- finite publication program. It cannot borrow the runtime identity itself.
CREATE FUNCTION kaname._authority_resource_publication_executor_oid_v1(p_proof jsonb,p_phase text) RETURNS oid
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $frame$
DECLARE storage oid:=to_regclass('pg_temp.kaname_resource_publication_executor'); linked oid;
BEGIN
 IF storage IS NULL OR p_proof->>'kind' IS DISTINCT FROM 'resource' OR p_proof->>'purpose' IS DISTINCT FROM 'participant'
  OR p_proof->>'consumer_abi' IS DISTINCT FROM '2' OR p_proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR p_proof->>'mode' IS DISTINCT FROM 'global' OR coalesce(p_proof->>'writer_contract','') NOT IN ('1','2') THEN
  RETURN NULL;
 END IF;
 IF NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=storage AND c.relnamespace=pg_my_temp_schema()
  AND c.relowner=current_user::regrole AND c.relpersistence='t' AND c.relkind='r'
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)) THEN
  RETURN NULL;
 END IF;
 SELECT e.runtime_oid INTO linked
 FROM ONLY pg_temp.kaname_resource_publication_executor e
 JOIN ONLY kaname.authority_role_actor_login r ON r.singleton
  AND (r.role_oid,r.role_name,r.runtime_oid,r.runtime_name)=(e.seat_oid,e.seat_name,e.runtime_oid,e.runtime_name)
 WHERE e.singleton AND e.phase=p_phase AND e.seat_name=session_user AND e.seat_oid<>e.runtime_oid
  AND e.backend=pg_backend_pid() AND e.xid=pg_current_xact_id_if_assigned()
  AND (e.nonce::text,e.backend::text,e.xid::text,e.seat_oid::text)
      =(p_proof->>'nonce',p_proof->>'backend',p_proof->>'transaction_id',p_proof->>'invoker_oid')
  AND kaname.authority_role_actor_pair_ready_v1(e.runtime_oid,e.runtime_name::text);
 RETURN linked;
END;
$frame$;

CREATE FUNCTION kaname.authority_resource_publication_ready_v1(p_runtime oid,p_runtime_name text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE seat oid; port regprocedure;
BEGIN
 IF NOT kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) THEN RETURN false; END IF;
 seat:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
 FOR port IN SELECT unnest(ARRAY[
   'kaname.authority_resource_publication_ready_v1(oid,text)'::regprocedure,
   'kaname.authority_resource_publication_prepare_v1(jsonb,jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)'::regprocedure,
   'kaname.authority_resource_publication_clock_v1(jsonb,integer,integer)'::regprocedure,
   'kaname.authority_resource_publication_apply_v1(jsonb,timestamptz,text,integer,integer)'::regprocedure])
 LOOP
  IF NOT has_function_privilege(seat,port,'EXECUTE') OR has_function_privilege(p_runtime,port,'EXECUTE') THEN RETURN false; END IF;
 END LOOP;
 RETURN EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
  WHERE c.singleton AND (c.required_contract,c.staged_contract) IN ((1,1),(2,2)));
END;
$ready$;

CREATE FUNCTION kaname.authority_resource_publication_prepare_v1(
 p_envelope jsonb,p_refs jsonb,p_model text,p_catalog text,p_projector text,p_population jsonb,p_epochs jsonb,
 p_rows integer,p_reads integer,p_runtime oid,p_runtime_name text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE
 proof jsonb; m jsonb; current_population jsonb; pair kaname.authority_role_actor_login%ROWTYPE;
 statement_budget constant integer:=32; used_rows integer:=16; used_reads integer:=statement_budget;
 count_rows integer; keys text[]; prepared record; at_entry timestamptz; g record;
BEGIN
 IF p_rows IS NULL OR p_rows NOT BETWEEN 17 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 33 AND 4096
  OR jsonb_typeof(p_envelope) IS DISTINCT FROM 'object' OR octet_length(p_envelope::text)>67108864
  OR jsonb_typeof(p_population) IS DISTINCT FROM 'object' OR jsonb_typeof(p_epochs) IS DISTINCT FROM 'object'
  OR octet_length(p_epochs::text)>1048576 THEN
  RAISE EXCEPTION 'publication preparation exceeds its budget' USING ERRCODE='54000';
 END IF;
 IF NOT kaname.authority_resource_publication_ready_v1(p_runtime,p_runtime_name) OR p_envelope->'abi' IS DISTINCT FROM '2'::jsonb
  OR p_envelope#>'{intent,Action}' IS DISTINCT FROM '3'::jsonb OR p_envelope->'intent' ? 'kind'
  OR to_regclass('pg_temp.kaname_resource_publication_executor') IS NOT NULL
  OR to_regclass('pg_temp.kaname_authority_resource_manifest') IS NOT NULL THEN
  RAISE EXCEPTION 'publication requires a fresh enrolled executor' USING ERRCODE='42501';
 END IF;
 IF (SELECT required_contract=2 FROM ONLY kaname.authority_writer_contract WHERE singleton) THEN
  at_entry:=kaname.authority_resource_enter_v3('global',ARRAY[]::text[],p_refs,p_model,p_catalog,p_projector);
 ELSE
  at_entry:=kaname.authority_resource_enter_v2('global',ARRAY[]::text[],p_refs,p_model,p_catalog,p_projector);
 END IF;
 proof:=kaname.authority_protocol_attestation();
 SELECT e.* INTO STRICT pair FROM ONLY kaname.authority_role_actor_login e WHERE e.singleton;
 IF NOT kaname.authority_resource_publication_ready_v1(p_runtime,p_runtime_name)
  OR (pair.runtime_oid,pair.runtime_name::text,pair.role_oid::text,pair.role_name)
     IS DISTINCT FROM (p_runtime,p_runtime_name,proof->>'invoker_oid',session_user)
  OR proof->>'consumer_finalized' IS DISTINCT FROM 'false' THEN
  RAISE EXCEPTION 'publication executor pair changed under admission' USING ERRCODE='42501';
 END IF;
 -- GLOBAL entry already excludes concurrent compatibility producers. Its
 -- attested resource profile must retain only ROW EXCLUSIVE on the latch.
 SELECT array_agg(k ORDER BY k COLLATE "C") INTO keys FROM jsonb_object_keys(p_epochs) k;
 IF keys IS NULL OR cardinality(keys) NOT BETWEEN 2 AND 4096 OR NOT ('*'=ANY(keys))
  OR (('service_account:'||(p_envelope->>'actor'))=ANY(keys)) IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'publication issuer keys incomplete' USING ERRCODE='42501';
 END IF;
 used_rows:=used_rows+3*cardinality(keys);
 IF used_rows>=p_rows THEN RAISE EXCEPTION 'publication issuer epoch budget exceeded' USING ERRCODE='54000'; END IF;
 IF kaname.authority_policy_epoch_read(keys) IS DISTINCT FROM p_epochs THEN
  RAISE EXCEPTION 'publication issuer epochs changed' USING ERRCODE='P1034';
 END IF;
 SELECT jsonb_build_object('generation',scheduler.generation,'count',scheduler.row_count,'revision',scheduler.revision_sum),scheduler.row_count
 INTO STRICT current_population,count_rows FROM kaname.authority_policy_population_read(p_rows-used_rows) scheduler;
 IF current_population IS DISTINCT FROM p_population THEN
  RAISE EXCEPTION 'publication issuer population changed' USING ERRCODE='P1034';
 END IF;
 used_rows:=used_rows+count_rows;
 CREATE TEMP TABLE pg_temp.kaname_resource_publication_executor(
  singleton boolean PRIMARY KEY CHECK(singleton), nonce uuid NOT NULL, backend integer NOT NULL, xid xid8 NOT NULL,
  seat_oid oid NOT NULL,seat_name name NOT NULL,runtime_oid oid NOT NULL,runtime_name name NOT NULL,
  phase text NOT NULL CHECK(phase IN ('prewait','held','clocked','body','complete')),
  intent jsonb NOT NULL,actor text,model text,object_id text,version timestamptz,scopes jsonb,
  decision_at timestamptz
 ) ON COMMIT DROP;
 FOR g IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_class c
  CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
  LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
  WHERE c.oid='pg_temp.kaname_resource_publication_executor'::regclass AND a.grantee<>c.relowner LOOP
   EXECUTE format('REVOKE ALL ON TABLE pg_temp.kaname_resource_publication_executor FROM %s',
    CASE WHEN g.grantee=0 THEN 'PUBLIC' ELSE format('%I',g.rolname) END);
 END LOOP;
 INSERT INTO pg_temp.kaname_resource_publication_executor(singleton,nonce,backend,xid,seat_oid,seat_name,runtime_oid,runtime_name,phase,intent)
 VALUES(true,(proof->>'nonce')::uuid,pg_backend_pid(),pg_current_xact_id_if_assigned(),pair.role_oid,pair.role_name,
  pair.runtime_oid,pair.runtime_name,'prewait',p_envelope->'intent');
 SELECT * INTO STRICT prepared FROM kaname._authority_resource_registration_direct_prepare_v2(p_envelope,p_rows-used_rows,p_reads-used_reads);
 m:=kaname._authority_resource_manifest_v2();
 IF m->>'state' IS DISTINCT FROM 'prepared'
  OR m#>'{registration_certificate,catalog,live}' IS DISTINCT FROM 'true'::jsonb
  OR m#>>'{registration_certificate,model_type}' IS DISTINCT FROM 'registry_repository'
  OR m#>>'{registration_certificate,actor}' IS DISTINCT FROM p_envelope->>'actor' THEN
  RAISE EXCEPTION 'publication program does not match the exact issuer' USING ERRCODE='42501';
 END IF;
 UPDATE ONLY pg_temp.kaname_resource_publication_executor e SET phase='held',
  actor=m#>>'{registration_certificate,actor}',model=m#>>'{registration_certificate,model_type}',
  object_id=m#>>'{registration_certificate,object_id}',scopes=m#>'{registration_certificate,old_scopes}',
  version=(m#>>'{registration_certificate,command,source_version}')::timestamptz
 WHERE e.singleton AND e.phase='prewait' AND e.intent=m->'intent';
 IF NOT FOUND THEN RAISE EXCEPTION 'publication preparation frame changed' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object('at',at_entry,'rows',used_rows+prepared.logical_rows,'reads',used_reads+prepared.logical_reads);
EXCEPTION WHEN lock_not_available THEN
 RAISE EXCEPTION 'publication issuer population is busy' USING ERRCODE='40001';
END;
$prepare$;

CREATE FUNCTION kaname.authority_resource_publication_clock_v1(p_intent jsonb,p_rows integer,p_reads integer) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $clock$
DECLARE proof jsonb; held record;
BEGIN
 IF p_rows IS NULL OR p_rows NOT BETWEEN 9 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 9 AND 4096 THEN
  RAISE EXCEPTION 'publication clock exceeds its budget' USING ERRCODE='54000';
 END IF;
 proof:=kaname.authority_protocol_attestation();
 IF kaname._authority_resource_publication_executor_oid_v1(proof,'held') IS NULL
  OR proof->>'consumer_finalized' IS DISTINCT FROM 'false' THEN
  RAISE EXCEPTION 'publication clock requires this enrolled attempt' USING ERRCODE='42501';
 END IF;
 SELECT * INTO STRICT held FROM kaname.authority_resource_finalize_v2(p_intent,p_rows-8,p_reads-8);
 UPDATE ONLY pg_temp.kaname_resource_publication_executor e SET phase='clocked',decision_at=held.decision_at
 WHERE e.singleton AND e.phase='held' AND e.intent=p_intent;
 IF NOT FOUND THEN RAISE EXCEPTION 'publication clock frame changed' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object('at',held.decision_at,'rows',8+held.logical_rows,'reads',8+held.logical_reads);
END;
$clock$;

CREATE FUNCTION kaname.authority_resource_publication_apply_v1(p_intent jsonb,p_at timestamptz,p_actor text,p_rows integer,p_reads integer) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE
 proof jsonb; m jsonb; vals jsonb; command jsonb; journal jsonb; receipt jsonb; frame record; privilege record;
 version_value timestamptz; original_runtime oid; used_rows integer;
BEGIN
 IF p_rows IS NULL OR p_rows NOT BETWEEN 32 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 36 AND 4096 THEN
  RAISE EXCEPTION 'publication body exceeds its budget' USING ERRCODE='54000';
 END IF;
 proof:=kaname.authority_protocol_attestation();
 original_runtime:=kaname._authority_resource_publication_executor_oid_v1(proof,'clocked');
 IF original_runtime IS NULL OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR p_at IS NULL
  OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM p_at THEN
  RAISE EXCEPTION 'publication body requires the enrolled final clock' USING ERRCODE='42501';
 END IF;
 SELECT e.* INTO STRICT frame FROM ONLY pg_temp.kaname_resource_publication_executor e
 WHERE e.singleton AND e.intent=p_intent AND e.actor=p_actor AND e.decision_at=p_at AND e.runtime_oid=original_runtime;
 IF NOT kaname.authority_resource_assert_body_v2(p_intent) THEN
  RAISE EXCEPTION 'publication body admission failed' USING ERRCODE='42501';
 END IF;
 m:=kaname._authority_resource_manifest_v2();
 vals:=kaname.authority_resource_registration_body_values_v2();
 IF m->>'state' IS DISTINCT FROM 'body' OR m#>'{intent,Action}' IS DISTINCT FROM '3'::jsonb
  OR m#>>'{registration_certificate,actor}' IS DISTINCT FROM frame.actor
  OR m#>'{registration_certificate,old_scopes}' IS DISTINCT FROM frame.scopes
  OR jsonb_typeof(vals->'commands') IS DISTINCT FROM 'array' OR jsonb_array_length(vals->'commands') IS DISTINCT FROM 2
  OR (vals->>'transaction_at')::timestamptz IS DISTINCT FROM transaction_timestamp()
  OR (vals->>'decision_at')::timestamptz IS DISTINCT FROM p_at THEN
  RAISE EXCEPTION 'publication body selection differs from the held Grant' USING ERRCODE='42501';
 END IF;
 IF jsonb_typeof(m#>'{registration_sources,before,receipts}') IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION 'publication body receipt census is unavailable' USING ERRCODE='42501';
 END IF;
 used_rows:=32+3*jsonb_array_length(m#>'{registration_sources,before,receipts}');
 IF used_rows>p_rows THEN RAISE EXCEPTION 'publication body receipt budget exceeded' USING ERRCODE='54000'; END IF;
 -- Close the original permissions, including the expected trigger fold.
 FOR privilege IN SELECT * FROM (VALUES ('public_read_publication','INSERT'),('public_read_publication','UPDATE'),
  ('public_read_publication','SELECT'),('producer_source_receipt','INSERT'),('producer_source_receipt','UPDATE'),
  ('producer_source_receipt','SELECT'),('fga_outbox','INSERT'),('relation_fact','INSERT'),('relation_fact','UPDATE')) AS acl(rel,op)
 LOOP
  IF NOT has_table_privilege(original_runtime,to_regclass('kaname.'||privilege.rel),privilege.op) THEN
   RAISE EXCEPTION 'publication runtime table privilege changed' USING ERRCODE='42501';
  END IF;
 END LOOP;
 IF NOT has_sequence_privilege(original_runtime,pg_get_serial_sequence('kaname.fga_outbox','id'),'USAGE,UPDATE') THEN
  RAISE EXCEPTION 'publication runtime journal privilege changed' USING ERRCODE='42501';
 END IF;
 UPDATE ONLY pg_temp.kaname_resource_publication_executor e SET phase='body' WHERE e.singleton AND e.phase='clocked';
 IF NOT FOUND THEN RAISE EXCEPTION 'publication body already started' USING ERRCODE='42501'; END IF;
 command:=kaname.authority_resource_registration_step_v2(1);
 journal:=command->'journal';
 IF command IS DISTINCT FROM vals#>'{commands,0}' OR command->>'kind' IS DISTINCT FROM 'publication'
  OR command->'applied' IS DISTINCT FROM 'true'::jsonb
  OR journal->>'event_type' IS DISTINCT FROM 'fga.tuple.write'
  OR (journal->>'created_at')::timestamptz IS DISTINCT FROM transaction_timestamp()
  OR journal->'payload' IS DISTINCT FROM jsonb_build_object('user','system_class:anonymous','relation','v_get',
   'object',frame.model||':'||frame.object_id,'source_version',frame.version) THEN
  RAISE EXCEPTION 'publication positive journal does not match the held effect' USING ERRCODE='42501';
 END IF;
 INSERT INTO kaname.public_read_publication AS p(object_type,object_id,source_version,published,updated_at)
 VALUES(frame.model,frame.object_id,frame.version,true,transaction_timestamp())
 ON CONFLICT (object_type,object_id) DO UPDATE
 SET source_version=greatest(p.source_version,EXCLUDED.source_version),published=true,updated_at=transaction_timestamp()
 WHERE p.source_version<EXCLUDED.source_version OR (EXCLUDED.source_version='-infinity' AND p.source_version='-infinity')
 RETURNING p.source_version INTO STRICT version_value;
 IF version_value IS DISTINCT FROM frame.version THEN
  RAISE EXCEPTION 'publication owner version changed after Grant' USING ERRCODE='42501';
 END IF;
 UPDATE kaname.producer_source_receipt SET active=false,invalidation='publication_replaced',
  source_version=greatest(source_version,version_value),model_identity=NULL,catalog_identity=NULL,projector_version=NULL
 WHERE kind='publication' AND object_type=frame.model AND object_id=frame.object_id;
 INSERT INTO kaname.fga_outbox(event_type,payload,created_at)
 VALUES(journal->>'event_type',journal->'payload',transaction_timestamp());
 command:=kaname.authority_resource_registration_step_v2(2);
 receipt:=command->'receipt';
 IF command IS DISTINCT FROM vals#>'{commands,1}' OR command->>'kind' IS DISTINCT FROM 'receipt_save'
  OR (receipt->>'kind',receipt->>'module',receipt->>'catalog_type',receipt->>'object_type',receipt->>'object_id',
   receipt->>'relation',receipt->>'subject_type',receipt->>'subject_id',receipt->'scopes',(receipt->>'source_version')::timestamptz)
  IS DISTINCT FROM ('publication',m#>>'{registration_certificate,module}',m#>>'{registration_certificate,object_type}',
   frame.model,frame.object_id,'v_get','system_class','anonymous',frame.scopes,version_value) THEN
  RAISE EXCEPTION 'publication receipt does not match the held effect' USING ERRCODE='42501';
 END IF;
 UPDATE kaname.producer_source_receipt p
 SET active=false,invalidation='module_replaced',model_identity=NULL,catalog_identity=NULL,projector_version=NULL
 WHERE p.kind='publication' AND p.object_type=frame.model AND p.object_id=frame.object_id AND p.module<>receipt->>'module';
 INSERT INTO kaname.producer_source_receipt(kind,module,catalog_type,object_type,object_id,relation,subject_type,subject_id,
  condition_name,condition_parameters,scopes,source_version,versionless,active)
 SELECT r.kind,r.module,r.catalog_type,r.object_type,r.object_id,r.relation,r.subject_type,r.subject_id,
  r.condition_name,r.condition_parameters,r.scopes,r.source_version,r.versionless,true
 FROM jsonb_populate_record(NULL::kaname.producer_source_receipt,receipt) r
 ON CONFLICT(kind,module,object_type,object_id,relation,subject_type,subject_id) DO UPDATE
 SET catalog_type=EXCLUDED.catalog_type,scopes=EXCLUDED.scopes,
  source_version=greatest(producer_source_receipt.source_version,EXCLUDED.source_version),
  versionless=EXCLUDED.versionless,active=true,invalidation='',model_identity=NULL,catalog_identity=NULL,projector_version=NULL;
 UPDATE ONLY pg_temp.kaname_resource_publication_executor e SET phase='complete' WHERE e.singleton AND e.phase='body';
 IF NOT FOUND THEN RAISE EXCEPTION 'publication signed body is incomplete' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object('at',p_at,'rows',used_rows,'reads',36,'result',vals->'result');
END;
$apply$;

-- An ordinary Gen1 participant can still serve ordinary registration. It
-- cannot use that older participant body to establish a publication source.
CREATE FUNCTION kaname._authority_resource_publication_positive_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $transition$
DECLARE proof jsonb; m jsonb;
BEGIN
 IF NOT NEW.published OR NEW.object_type<>'registry_repository' THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT FROM ONLY kaname.authority_semantic_identity i WHERE i.singleton AND i.phase IN ('prepared','active')) THEN
  RETURN NULL;
 END IF;
 -- The migration owner can seed storage during an isolated fixture or restore.
 IF session_user=current_user AND current_setting('role') IN ('none',session_user) THEN RETURN NULL; END IF;
 proof:=kaname.authority_protocol_attestation();
 IF proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR to_regclass('pg_temp.kaname_authority_resource_manifest') IS NULL THEN
  RAISE EXCEPTION 'positive publication requires a signed Registry decision' USING ERRCODE='42501';
 END IF;
 m:=kaname._authority_resource_manifest_v2();
 IF m->>'state' IS DISTINCT FROM 'body' OR m->>'object_command' IS DISTINCT FROM '1'
  OR m#>'{intent,Action}' IS DISTINCT FROM '3'::jsonb
  OR (m#>>'{registration_certificate,model_type}',m#>>'{registration_certificate,object_id}') IS DISTINCT FROM (NEW.object_type,NEW.object_id) THEN
  RAISE EXCEPTION 'publication body differs from the signed Registry decision' USING ERRCODE='42501';
 END IF;
 IF NOT kaname._authority_resource_publication_expands_v1(m->'registration_certificate',m->'registration_sources',
    jsonb_build_object('changed',m#>'{registration_body,result,Changed}')) THEN
    -- No positive write exists for a stale program. An applied publication
    -- has an owner-signed result and retains the preceding canonical source.
  IF m#>'{registration_body,result,Changed}' IS DISTINCT FROM 'true'::jsonb
   OR TG_OP IS DISTINCT FROM 'UPDATE' OR NOT OLD.published THEN
    RAISE EXCEPTION 'publication version-only transition is not exact' USING ERRCODE='42501';
  END IF;
  RETURN NULL;
 END IF;
 IF kaname._authority_resource_publication_executor_oid_v1(proof,'body') IS NULL THEN
  RAISE EXCEPTION 'positive publication requires the enrolled Grant decision' USING ERRCODE='42501';
 END IF;
 RETURN NULL;
END;
$transition$;
-- +goose StatementEnd

CREATE TRIGGER public_read_publication_099_positive_grant
 AFTER INSERT OR UPDATE ON kaname.public_read_publication
 FOR EACH ROW EXECUTE FUNCTION kaname._authority_resource_publication_positive_v1();
ALTER TABLE kaname.public_read_publication ENABLE ALWAYS TRIGGER public_read_publication_099_positive_grant;

-- +goose StatementBegin
DO $acl$
DECLARE f record; a record; seat name;
BEGIN
 SELECT e.role_name INTO seat FROM ONLY kaname.authority_role_actor_login e
 WHERE e.singleton AND kaname._authority_role_actor_ordinary_login_v1(e.role_oid)
  AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=e.role_oid);
 FOR f IN SELECT p.oid::regprocedure fn,p.proname FROM pg_catalog.pg_proc p
  WHERE p.pronamespace='kaname'::regnamespace AND p.proname IN (
   '_authority_resource_publication_expands_v1','_authority_resource_publication_executor_oid_v1',
   '_authority_resource_publication_positive_v1','authority_resource_publication_ready_v1',
   'authority_resource_publication_prepare_v1','authority_resource_publication_clock_v1','authority_resource_publication_apply_v1')
 LOOP
  FOR a IN SELECT DISTINCT x.grantee,r.rolname FROM pg_catalog.pg_proc p
    CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) x
    LEFT JOIN pg_catalog.pg_roles r ON r.oid=x.grantee
    WHERE p.oid=f.fn AND x.grantee<>p.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',f.fn,CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE format('%I',a.rolname) END);
  END LOOP;
  IF seat IS NOT NULL AND left(f.proname,1)<>'_' THEN
   EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',f.fn,seat);
  END IF;
 END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $registry$
DECLARE item record;edit jsonb;fn regprocedure;original text;definition text;body text;marker text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
  '4d67c3039d044d0696a900f5b3b22ae912fb7ce06c6ecf712bb51147b7029e1d',
  'b866035ecb28d8f0fdc5106324ef23257fb71d7731e6f18ae61a8fecf11887c2',
  $changes$[["global_required boolean;requires_update boolean;", "global_required boolean;requires_update boolean;publication_required boolean;"], [" global_required:=(maximum->>'global')::boolean OR (predicates->>'global')::boolean;", " publication_required:=kaname._authority_resource_publication_expands_v1(certificate,sources,program);\n IF publication_required THEN\n  IF kaname._authority_resource_publication_executor_oid_v1(proof,'prewait') IS NULL THEN\n   RAISE EXCEPTION 'positive Registry publication requires the enrolled Grant writer'\n    USING ERRCODE='42501',CONSTRAINT='resource_publication_grant_required';\n  END IF;\n  maximum:=jsonb_set(maximum,'{global}','true'::jsonb);\n ELSIF kaname._authority_resource_publication_executor_oid_v1(proof,'prewait') IS NOT NULL THEN\n  RAISE EXCEPTION 'publication Grant classification changed' USING ERRCODE='P1034';\n END IF;\n global_required:=(maximum->>'global')::boolean OR (predicates->>'global')::boolean;"]]$changes$::jsonb),
 ('_authority_resource_first_registration_write_oid_v1(jsonb)',
  '8edb94ad62dbdae15bed487e7f09411ac0fa5286da4c9e149b6855af6dbb329d',
  'b292cf8ca2f96941afa26e5f93faa02ad3f1cc3cf5625025b4f4f5783a460b43',
  $changes$[[" IF storage IS NULL THEN RETURN invoker;END IF;", " IF storage IS NULL THEN RETURN coalesce(kaname._authority_resource_publication_executor_oid_v1(p_proof,'prewait'),invoker);END IF;"]]$changes$::jsonb),
 ('_authority_resource_first_registration_journal_oid_v1(jsonb,boolean)',
  'a0e3c90363e7e8019643bb50d781ae8929e655f79de23b8e55c53c49eccdb8ba',
  '48578e9b8038a21a98599a3219c0e3f273b99aa6f7a8e310c964cc9529a3c92b',
  $changes$[[" -- Ordinary defaults and folds keep the signed invoker.", " IF p_fold IS NOT NULL AND pg_trigger_depth()=(CASE WHEN p_fold THEN 1 ELSE 0 END) THEN\n  linked:=kaname._authority_resource_publication_executor_oid_v1(p_proof,'body');\n  IF linked IS NOT NULL THEN RETURN linked;END IF;\n END IF;\n -- Ordinary defaults and folds keep the signed invoker."]]$changes$::jsonb),
 ('_authority_resource_publication_direct_program_v2(jsonb,jsonb,timestamptz)',
  '753c099113766391b73c537756b40729a0e39111983d8fe2b1803407918bd25e',
  '0d3bb5d4cdeddc9921ee394e0e182d7d3adff39d6e6d7fef9ae1637da467081f',
  $changes$[["DECLARE physical jsonb;folded jsonb;part jsonb;receipt jsonb;receipts jsonb;steps jsonb:=", "DECLARE physical jsonb;folded jsonb;part jsonb;receipt jsonb;receipts jsonb;publication_receipts jsonb;steps jsonb:="], ["identifier text;module_value text;work integer;", "identifier text;module_value text;work integer;receipt_count integer;"], [" physical:=kaname._authority_resource_publication_images_v2(model,identifier,published,version_value,\n  p_before->'publication',p_before->'receipts',p_transaction_at);\n work:=(physical->>'work')::integer;receipts:=physical->'receipts';", " -- Keep the entire object predicate in the outer private manifest.\n -- This physical program replaces only the publication producer. An owner\n -- receipt has its own lifecycle and is never a publication update image.\n IF jsonb_typeof(p_before->'receipts') IS DISTINCT FROM 'array' THEN\n  RAISE EXCEPTION 'publication receipt census missing' USING ERRCODE='42501';END IF;\n receipt_count:=jsonb_array_length(p_before->'receipts');\n IF receipt_count>100000 THEN\n  RAISE EXCEPTION 'publication receipt census exceeded' USING ERRCODE='54000';END IF;\n SELECT coalesce(jsonb_agg(r.value ORDER BY r.ordinality),'[]'::jsonb) INTO publication_receipts\n  FROM jsonb_array_elements(p_before->'receipts') WITH ORDINALITY r(value,ordinality)\n  WHERE r.value->>'kind' IS DISTINCT FROM 'registration_owner';\n physical:=kaname._authority_resource_publication_images_v2(model,identifier,published,version_value,\n  p_before->'publication',publication_receipts,p_transaction_at);\n work:=(physical->>'work')::integer+receipt_count;receipts:=physical->'receipts';"]]$changes$::jsonb),
 ('authority_role_actor_grant_v1(regrole)',
  '3dcb3ffb0fa5355b8bda08221718750d036208991f99f4ee219abb12a36968ba',
  '86776a63a203fd8e975fbea3ac0990ae1c2fdc010301edbd4dcef19f33630a9b',
  $changes$[["  'authority_resource_first_registration_ready_v1(oid,text)','authority_resource_first_registration_execute_v1(integer,integer)'", "  'authority_resource_first_registration_ready_v1(oid,text)','authority_resource_first_registration_execute_v1(integer,integer)',\n  'authority_resource_publication_ready_v1(oid,text)',\n  'authority_resource_publication_prepare_v1(jsonb,jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)',\n  'authority_resource_publication_clock_v1(jsonb,integer,integer)',\n  'authority_resource_publication_apply_v1(jsonb,timestamptz,text,integer,integer)'"]]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
  'e3a08373e222319ceb275263006e41aa7ed2d6f4f8f3dd6a72cfcc74151ebbb7',
  'bbbf1de516afaac0d6dec56ce93fb62fa74acedc339b92e89514e95ba96d3a34',
  $changes$[[" IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;", " IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;\n IF NOT EXISTS(SELECT FROM pg_catalog.pg_trigger t\n  WHERE t.tgrelid='kaname.public_read_publication'::regclass\n   AND t.tgfoid='kaname._authority_resource_publication_positive_v1()'::regprocedure\n   AND t.tgname='public_read_publication_099_positive_grant' AND t.tgenabled='A'\n   AND t.tgtype=21 AND t.tgnargs=0 AND t.tgqual IS NULL AND NOT t.tgisinternal AND t.tgconstraint=0\n ) THEN RETURN false;END IF;"], [" ('_authority_resource_first_registration_write_oid_v1(jsonb)',", " ('_authority_resource_publication_expands_v1(jsonb,jsonb,jsonb)','f0cb3a79f583ebfe58525b7d79028209881bffee25b1552bfbeaeee1425ad15b',false,'i',true,'private'),\n ('_authority_resource_publication_executor_oid_v1(jsonb,text)','b72b262de5fa38d6013d89bf077f342d3f4f474688ec4a98c75e38037a8dd2b4',false,'s',true,'private'),\n ('_authority_resource_publication_positive_v1()','d537ab99d31e6fa3da8f925b0f6eb1f1d9560aeb9fc63418a558980f8a20bcf6',true,'v',true,'private'),\n ('authority_resource_publication_ready_v1(oid,text)','e24acb4f7ee639703742e28166be4389a6d4852881bb5c652875f5b98236fb1e',true,'s',true,'role_login'),\n ('authority_resource_publication_prepare_v1(jsonb,jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)','730708c900262572c4fade4c36b35d6beca9cdb3a2ceda328197b75b6f51ff4a',true,'v',true,'role_login'),\n ('authority_resource_publication_clock_v1(jsonb,integer,integer)','8203a13e4e8b750f5f18d166d826197f5ae0747583c1301fac1eb3649b1e540f',true,'v',true,'role_login'),\n ('authority_resource_publication_apply_v1(jsonb,timestamptz,text,integer,integer)','e9dcc7f520efc8fc1006a679c9b3eb3e38174272e5938a4cfcb099aaf3e379f0',true,'v',true,'role_login'),\n ('_authority_resource_first_registration_write_oid_v1(jsonb)',"], ["  ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)','jsonb',7,ARRAY[", "  ('_authority_resource_publication_expands_v1(jsonb,jsonb,jsonb)','boolean',3,ARRAY['p_certificate','p_sources','p_program']),\n  ('_authority_resource_publication_executor_oid_v1(jsonb,text)','oid',2,ARRAY['p_proof','p_phase']),\n  ('_authority_resource_publication_positive_v1()','trigger',0,NULL::text[]),\n  ('authority_resource_publication_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime','p_runtime_name']),\n  ('authority_resource_publication_prepare_v1(jsonb,jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)','jsonb',11,ARRAY['p_envelope','p_refs','p_model','p_catalog','p_projector','p_population','p_epochs','p_rows','p_reads','p_runtime','p_runtime_name']),\n  ('authority_resource_publication_clock_v1(jsonb,integer,integer)','jsonb',3,ARRAY['p_intent','p_rows','p_reads']),\n  ('authority_resource_publication_apply_v1(jsonb,timestamptz,text,integer,integer)','jsonb',5,ARRAY['p_intent','p_at','p_actor','p_rows','p_reads']),\n  ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)','jsonb',7,ARRAY["], ["4d67c3039d044d0696a900f5b3b22ae912fb7ce06c6ecf712bb51147b7029e1d", "b866035ecb28d8f0fdc5106324ef23257fb71d7731e6f18ae61a8fecf11887c2"], ["8edb94ad62dbdae15bed487e7f09411ac0fa5286da4c9e149b6855af6dbb329d", "b292cf8ca2f96941afa26e5f93faa02ad3f1cc3cf5625025b4f4f5783a460b43"], ["a0e3c90363e7e8019643bb50d781ae8929e655f79de23b8e55c53c49eccdb8ba", "48578e9b8038a21a98599a3219c0e3f273b99aa6f7a8e310c964cc9529a3c92b"], ["3dcb3ffb0fa5355b8bda08221718750d036208991f99f4ee219abb12a36968ba", "86776a63a203fd8e975fbea3ac0990ae1c2fdc010301edbd4dcef19f33630a9b"], ["753c099113766391b73c537756b40729a0e39111983d8fe2b1803407918bd25e", "0d3bb5d4cdeddc9921ee394e0e182d7d3adff39d6e6d7fef9ae1637da467081f"]]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
  '3856a9141772b2008f6264be48b5b856d884fcbe9bfaff34b69204f882a5502f',
  '1fae3ef3627228ea81b63781b4a980dd84bb8b4419a1fe3492c6e820f4ae42b7',
  $changes$[["e3a08373e222319ceb275263006e41aa7ed2d6f4f8f3dd6a72cfcc74151ebbb7", "bbbf1de516afaac0d6dec56ce93fb62fa74acedc339b92e89514e95ba96d3a34"]]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
  'c1cbccad6b07bc42de0b627ab51c443d6a94030c55c3d00564751a0675a7767b',
  'b206cb2f713d359c33be4b82cc060227efa9898f91b5e77df71815822225e0f7',
  $changes$[["e3a08373e222319ceb275263006e41aa7ed2d6f4f8f3dd6a72cfcc74151ebbb7", "bbbf1de516afaac0d6dec56ce93fb62fa74acedc339b92e89514e95ba96d3a34"], ["3856a9141772b2008f6264be48b5b856d884fcbe9bfaff34b69204f882a5502f", "1fae3ef3627228ea81b63781b4a980dd84bb8b4419a1fe3492c6e820f4ae42b7"]]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '48cfd5f761c56df302635d7305cab8ab669c9f488ba3bd1404ff474cbd80cbb6',
  '839bfadd28ccb873d2e95c2e902d18f060634970bac980f699e87e0405c40873',
  $changes$[["3856a9141772b2008f6264be48b5b856d884fcbe9bfaff34b69204f882a5502f", "1fae3ef3627228ea81b63781b4a980dd84bb8b4419a1fe3492c6e820f4ae42b7"]]$changes$::jsonb),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  '2651a5b9e0f020d9682ba630af4a41d6bb695fe9a1888d3dc98352c12d5f3c41',
  '8a1dc5d7cef874bd67fe589aab146b46cdf6004d6045a0bf50cc06223c217499',
  $changes$[["48cfd5f761c56df302635d7305cab8ab669c9f488ba3bd1404ff474cbd80cbb6", "839bfadd28ccb873d2e95c2e902d18f060634970bac980f699e87e0405c40873"]]$changes$::jsonb)
 ) AS x(signature,prior,installed,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
    RAISE EXCEPTION 'Registry publication predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'Registry publication replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
   OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
    RAISE EXCEPTION 'Registry publication replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,marker||body||marker);
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Registry publication storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$registry$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registry$
DECLARE item record;edit jsonb;fn regprocedure;original text;definition text;body text;marker text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  '8a1dc5d7cef874bd67fe589aab146b46cdf6004d6045a0bf50cc06223c217499',
  '2651a5b9e0f020d9682ba630af4a41d6bb695fe9a1888d3dc98352c12d5f3c41',
  $changes$[["839bfadd28ccb873d2e95c2e902d18f060634970bac980f699e87e0405c40873", "48cfd5f761c56df302635d7305cab8ab669c9f488ba3bd1404ff474cbd80cbb6"]]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '839bfadd28ccb873d2e95c2e902d18f060634970bac980f699e87e0405c40873',
  '48cfd5f761c56df302635d7305cab8ab669c9f488ba3bd1404ff474cbd80cbb6',
  $changes$[["1fae3ef3627228ea81b63781b4a980dd84bb8b4419a1fe3492c6e820f4ae42b7", "3856a9141772b2008f6264be48b5b856d884fcbe9bfaff34b69204f882a5502f"]]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
  'b206cb2f713d359c33be4b82cc060227efa9898f91b5e77df71815822225e0f7',
  'c1cbccad6b07bc42de0b627ab51c443d6a94030c55c3d00564751a0675a7767b',
  $changes$[["1fae3ef3627228ea81b63781b4a980dd84bb8b4419a1fe3492c6e820f4ae42b7", "3856a9141772b2008f6264be48b5b856d884fcbe9bfaff34b69204f882a5502f"], ["bbbf1de516afaac0d6dec56ce93fb62fa74acedc339b92e89514e95ba96d3a34", "e3a08373e222319ceb275263006e41aa7ed2d6f4f8f3dd6a72cfcc74151ebbb7"]]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
  '1fae3ef3627228ea81b63781b4a980dd84bb8b4419a1fe3492c6e820f4ae42b7',
  '3856a9141772b2008f6264be48b5b856d884fcbe9bfaff34b69204f882a5502f',
  $changes$[["bbbf1de516afaac0d6dec56ce93fb62fa74acedc339b92e89514e95ba96d3a34", "e3a08373e222319ceb275263006e41aa7ed2d6f4f8f3dd6a72cfcc74151ebbb7"]]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
  'bbbf1de516afaac0d6dec56ce93fb62fa74acedc339b92e89514e95ba96d3a34',
  'e3a08373e222319ceb275263006e41aa7ed2d6f4f8f3dd6a72cfcc74151ebbb7',
  $changes$[["0d3bb5d4cdeddc9921ee394e0e182d7d3adff39d6e6d7fef9ae1637da467081f", "753c099113766391b73c537756b40729a0e39111983d8fe2b1803407918bd25e"], ["86776a63a203fd8e975fbea3ac0990ae1c2fdc010301edbd4dcef19f33630a9b", "3dcb3ffb0fa5355b8bda08221718750d036208991f99f4ee219abb12a36968ba"], ["48578e9b8038a21a98599a3219c0e3f273b99aa6f7a8e310c964cc9529a3c92b", "a0e3c90363e7e8019643bb50d781ae8929e655f79de23b8e55c53c49eccdb8ba"], ["b292cf8ca2f96941afa26e5f93faa02ad3f1cc3cf5625025b4f4f5783a460b43", "8edb94ad62dbdae15bed487e7f09411ac0fa5286da4c9e149b6855af6dbb329d"], ["b866035ecb28d8f0fdc5106324ef23257fb71d7731e6f18ae61a8fecf11887c2", "4d67c3039d044d0696a900f5b3b22ae912fb7ce06c6ecf712bb51147b7029e1d"], ["  ('_authority_resource_publication_expands_v1(jsonb,jsonb,jsonb)','boolean',3,ARRAY['p_certificate','p_sources','p_program']),\n  ('_authority_resource_publication_executor_oid_v1(jsonb,text)','oid',2,ARRAY['p_proof','p_phase']),\n  ('_authority_resource_publication_positive_v1()','trigger',0,NULL::text[]),\n  ('authority_resource_publication_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime','p_runtime_name']),\n  ('authority_resource_publication_prepare_v1(jsonb,jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)','jsonb',11,ARRAY['p_envelope','p_refs','p_model','p_catalog','p_projector','p_population','p_epochs','p_rows','p_reads','p_runtime','p_runtime_name']),\n  ('authority_resource_publication_clock_v1(jsonb,integer,integer)','jsonb',3,ARRAY['p_intent','p_rows','p_reads']),\n  ('authority_resource_publication_apply_v1(jsonb,timestamptz,text,integer,integer)','jsonb',5,ARRAY['p_intent','p_at','p_actor','p_rows','p_reads']),\n  ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)','jsonb',7,ARRAY[", "  ('authority_resource_first_registration_prewait_v1(jsonb,jsonb,text,text,text,integer,integer)','jsonb',7,ARRAY["], [" ('_authority_resource_publication_expands_v1(jsonb,jsonb,jsonb)','f0cb3a79f583ebfe58525b7d79028209881bffee25b1552bfbeaeee1425ad15b',false,'i',true,'private'),\n ('_authority_resource_publication_executor_oid_v1(jsonb,text)','b72b262de5fa38d6013d89bf077f342d3f4f474688ec4a98c75e38037a8dd2b4',false,'s',true,'private'),\n ('_authority_resource_publication_positive_v1()','d537ab99d31e6fa3da8f925b0f6eb1f1d9560aeb9fc63418a558980f8a20bcf6',true,'v',true,'private'),\n ('authority_resource_publication_ready_v1(oid,text)','e24acb4f7ee639703742e28166be4389a6d4852881bb5c652875f5b98236fb1e',true,'s',true,'role_login'),\n ('authority_resource_publication_prepare_v1(jsonb,jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)','730708c900262572c4fade4c36b35d6beca9cdb3a2ceda328197b75b6f51ff4a',true,'v',true,'role_login'),\n ('authority_resource_publication_clock_v1(jsonb,integer,integer)','8203a13e4e8b750f5f18d166d826197f5ae0747583c1301fac1eb3649b1e540f',true,'v',true,'role_login'),\n ('authority_resource_publication_apply_v1(jsonb,timestamptz,text,integer,integer)','e9dcc7f520efc8fc1006a679c9b3eb3e38174272e5938a4cfcb099aaf3e379f0',true,'v',true,'role_login'),\n ('_authority_resource_first_registration_write_oid_v1(jsonb)',", " ('_authority_resource_first_registration_write_oid_v1(jsonb)',"], [" IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;\n IF NOT EXISTS(SELECT FROM pg_catalog.pg_trigger t\n  WHERE t.tgrelid='kaname.public_read_publication'::regclass\n   AND t.tgfoid='kaname._authority_resource_publication_positive_v1()'::regprocedure\n   AND t.tgname='public_read_publication_099_positive_grant' AND t.tgenabled='A'\n   AND t.tgtype=21 AND t.tgnargs=0 AND t.tgqual IS NULL AND NOT t.tgisinternal AND t.tgconstraint=0\n ) THEN RETURN false;END IF;", " IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;"]]$changes$::jsonb),
 ('authority_role_actor_grant_v1(regrole)',
  '86776a63a203fd8e975fbea3ac0990ae1c2fdc010301edbd4dcef19f33630a9b',
  '3dcb3ffb0fa5355b8bda08221718750d036208991f99f4ee219abb12a36968ba',
  $changes$[["  'authority_resource_first_registration_ready_v1(oid,text)','authority_resource_first_registration_execute_v1(integer,integer)',\n  'authority_resource_publication_ready_v1(oid,text)',\n  'authority_resource_publication_prepare_v1(jsonb,jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)',\n  'authority_resource_publication_clock_v1(jsonb,integer,integer)',\n  'authority_resource_publication_apply_v1(jsonb,timestamptz,text,integer,integer)'", "  'authority_resource_first_registration_ready_v1(oid,text)','authority_resource_first_registration_execute_v1(integer,integer)'"]]$changes$::jsonb),
 ('_authority_resource_publication_direct_program_v2(jsonb,jsonb,timestamptz)',
  '0d3bb5d4cdeddc9921ee394e0e182d7d3adff39d6e6d7fef9ae1637da467081f',
  '753c099113766391b73c537756b40729a0e39111983d8fe2b1803407918bd25e',
  $changes$[[" -- Keep the entire object predicate in the outer private manifest.\n -- This physical program replaces only the publication producer. An owner\n -- receipt has its own lifecycle and is never a publication update image.\n IF jsonb_typeof(p_before->'receipts') IS DISTINCT FROM 'array' THEN\n  RAISE EXCEPTION 'publication receipt census missing' USING ERRCODE='42501';END IF;\n receipt_count:=jsonb_array_length(p_before->'receipts');\n IF receipt_count>100000 THEN\n  RAISE EXCEPTION 'publication receipt census exceeded' USING ERRCODE='54000';END IF;\n SELECT coalesce(jsonb_agg(r.value ORDER BY r.ordinality),'[]'::jsonb) INTO publication_receipts\n  FROM jsonb_array_elements(p_before->'receipts') WITH ORDINALITY r(value,ordinality)\n  WHERE r.value->>'kind' IS DISTINCT FROM 'registration_owner';\n physical:=kaname._authority_resource_publication_images_v2(model,identifier,published,version_value,\n  p_before->'publication',publication_receipts,p_transaction_at);\n work:=(physical->>'work')::integer+receipt_count;receipts:=physical->'receipts';", " physical:=kaname._authority_resource_publication_images_v2(model,identifier,published,version_value,\n  p_before->'publication',p_before->'receipts',p_transaction_at);\n work:=(physical->>'work')::integer;receipts:=physical->'receipts';"], ["identifier text;module_value text;work integer;receipt_count integer;", "identifier text;module_value text;work integer;"], ["DECLARE physical jsonb;folded jsonb;part jsonb;receipt jsonb;receipts jsonb;publication_receipts jsonb;steps jsonb:=", "DECLARE physical jsonb;folded jsonb;part jsonb;receipt jsonb;receipts jsonb;steps jsonb:="]]$changes$::jsonb),
 ('_authority_resource_first_registration_journal_oid_v1(jsonb,boolean)',
  '48578e9b8038a21a98599a3219c0e3f273b99aa6f7a8e310c964cc9529a3c92b',
  'a0e3c90363e7e8019643bb50d781ae8929e655f79de23b8e55c53c49eccdb8ba',
  $changes$[[" IF p_fold IS NOT NULL AND pg_trigger_depth()=(CASE WHEN p_fold THEN 1 ELSE 0 END) THEN\n  linked:=kaname._authority_resource_publication_executor_oid_v1(p_proof,'body');\n  IF linked IS NOT NULL THEN RETURN linked;END IF;\n END IF;\n -- Ordinary defaults and folds keep the signed invoker.", " -- Ordinary defaults and folds keep the signed invoker."]]$changes$::jsonb),
 ('_authority_resource_first_registration_write_oid_v1(jsonb)',
  'b292cf8ca2f96941afa26e5f93faa02ad3f1cc3cf5625025b4f4f5783a460b43',
  '8edb94ad62dbdae15bed487e7f09411ac0fa5286da4c9e149b6855af6dbb329d',
  $changes$[[" IF storage IS NULL THEN RETURN coalesce(kaname._authority_resource_publication_executor_oid_v1(p_proof,'prewait'),invoker);END IF;", " IF storage IS NULL THEN RETURN invoker;END IF;"]]$changes$::jsonb),
 ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
  'b866035ecb28d8f0fdc5106324ef23257fb71d7731e6f18ae61a8fecf11887c2',
  '4d67c3039d044d0696a900f5b3b22ae912fb7ce06c6ecf712bb51147b7029e1d',
  $changes$[[" publication_required:=kaname._authority_resource_publication_expands_v1(certificate,sources,program);\n IF publication_required THEN\n  IF kaname._authority_resource_publication_executor_oid_v1(proof,'prewait') IS NULL THEN\n   RAISE EXCEPTION 'positive Registry publication requires the enrolled Grant writer'\n    USING ERRCODE='42501',CONSTRAINT='resource_publication_grant_required';\n  END IF;\n  maximum:=jsonb_set(maximum,'{global}','true'::jsonb);\n ELSIF kaname._authority_resource_publication_executor_oid_v1(proof,'prewait') IS NOT NULL THEN\n  RAISE EXCEPTION 'publication Grant classification changed' USING ERRCODE='P1034';\n END IF;\n global_required:=(maximum->>'global')::boolean OR (predicates->>'global')::boolean;", " global_required:=(maximum->>'global')::boolean OR (predicates->>'global')::boolean;"], ["global_required boolean;requires_update boolean;publication_required boolean;", "global_required boolean;requires_update boolean;"]]$changes$::jsonb)
 ) AS x(signature,prior,installed,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
    RAISE EXCEPTION 'Registry publication predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'Registry publication replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
   OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
    RAISE EXCEPTION 'Registry publication replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,marker||body||marker);
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Registry publication storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$registry$;
-- +goose StatementEnd

DROP TRIGGER public_read_publication_099_positive_grant ON kaname.public_read_publication;
DROP FUNCTION kaname.authority_resource_publication_apply_v1(jsonb,timestamptz,text,integer,integer);
DROP FUNCTION kaname.authority_resource_publication_clock_v1(jsonb,integer,integer);
DROP FUNCTION kaname.authority_resource_publication_prepare_v1(jsonb,jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text);
DROP FUNCTION kaname.authority_resource_publication_ready_v1(oid,text);
DROP FUNCTION kaname._authority_resource_publication_positive_v1();
DROP FUNCTION kaname._authority_resource_publication_executor_oid_v1(jsonb,text);
DROP FUNCTION kaname._authority_resource_publication_expands_v1(jsonb,jsonb,jsonb);
