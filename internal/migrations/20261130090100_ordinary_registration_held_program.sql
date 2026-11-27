-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Acceptance: docs/engineering/acceptance/account-scoped-registration-writer.md

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
-- Resolve the linked runtime only inside the transaction that opened the seat.
CREATE FUNCTION kaname._authority_ordinary_registration_runtime_oid_v1(p_proof jsonb,p_phase text)
RETURNS oid LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $runtime$
DECLARE storage oid; linked oid;
BEGIN
 IF p_phase IS NULL OR p_phase NOT IN ('prewait','held','clocked','body','journal')
  OR p_proof->>'kind' IS DISTINCT FROM 'resource' OR p_proof->>'purpose' IS DISTINCT FROM 'participant'
  OR p_proof->>'consumer_abi' IS DISTINCT FROM '2' OR p_proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR coalesce(p_proof->>'writer_contract','') NOT IN ('1','2')
  OR coalesce(p_proof->>'mode','') NOT IN ('global','accounts') THEN
  RETURN NULL;
 END IF;
 storage:=to_regclass('pg_temp.kaname_ordinary_registration_executor');
 IF storage IS NULL OR NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=storage
  AND c.relnamespace=pg_my_temp_schema() AND c.relowner=current_user::regrole AND c.relpersistence='t' AND c.relkind='r'
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
  AND NOT EXISTS(SELECT FROM pg_catalog.pg_attribute v CROSS JOIN LATERAL aclexplode(v.attacl) a
   WHERE v.attrelid=c.oid AND a.grantee<>c.relowner)
  AND NOT EXISTS(SELECT FROM pg_catalog.pg_inherits i WHERE c.oid IN (i.inhrelid,i.inhparent))) THEN
  RETURN NULL;
 END IF;
 SELECT e.runtime_oid INTO linked FROM ONLY pg_temp.kaname_ordinary_registration_executor e
 JOIN ONLY kaname.authority_role_actor_login pair ON pair.singleton
  AND (pair.role_oid,pair.role_name,pair.runtime_oid,pair.runtime_name)=(e.seat_oid,e.seat_name,e.runtime_oid,e.runtime_name)
 WHERE e.singleton AND e.phase=p_phase AND e.seat_name=session_user AND e.seat_oid<>e.runtime_oid
  AND e.backend=pg_backend_pid() AND e.xid=pg_current_xact_id_if_assigned()
  AND (e.nonce::text,e.backend::text,e.xid::text,e.seat_oid::text,e.mode,e.accounts) IS NOT DISTINCT FROM
      (p_proof->>'nonce',p_proof->>'backend',p_proof->>'transaction_id',p_proof->>'invoker_oid',p_proof->>'mode',p_proof->'accounts')
  AND (CASE WHEN e.phase IN ('prewait','held') THEN p_proof->>'consumer_finalized'='false' AND e.decision_at IS NULL
       ELSE p_proof->>'consumer_finalized'='true' AND e.decision_at=(p_proof->>'decision_at')::timestamptz END)
  AND kaname.authority_role_actor_pair_ready_v1(e.runtime_oid,e.runtime_name::text);
 RETURN linked;
END;
$runtime$;

-- The ordinary runtime can execute only a neutral, fully compiled program.
-- Compare the effective rows and fold, rather than the delivery version or
-- the mirror's Applied flag. A missed or new image family requires the seat.
CREATE FUNCTION kaname._authority_ordinary_registration_neutral_v1(
 p_before jsonb,p_program jsonb,p_physical jsonb
) RETURNS boolean LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $neutral$
DECLARE
 field text; side integer; image jsonb; normalized jsonb;
 old_rows jsonb; projection jsonb; mirror_version timestamptz;
BEGIN
 IF jsonb_typeof(p_before) IS DISTINCT FROM 'object' OR jsonb_typeof(p_program) IS DISTINCT FROM 'object'
  OR jsonb_typeof(p_physical->'images') IS DISTINCT FROM 'array'
  OR jsonb_typeof(p_physical->'fold_images') IS DISTINCT FROM 'array'
  OR NOT (p_before ?& ARRAY['mirror','binding']) OR NOT (p_program ?& ARRAY['mirror','binding'])
  OR jsonb_typeof(p_before->'mirror') NOT IN ('object','null') OR jsonb_typeof(p_program->'mirror') NOT IN ('object','null')
  OR p_before->'binding' IS DISTINCT FROM p_program->'binding'
  OR (CASE WHEN p_before->'mirror'='null'::jsonb THEN NULL ELSE (p_before->'mirror')-ARRAY['source_version','updated_at'] END)
     IS DISTINCT FROM
     (CASE WHEN p_program->'mirror'='null'::jsonb THEN NULL ELSE (p_program->'mirror')-ARRAY['source_version','updated_at'] END) THEN
  RETURN false;
 END IF;
 FOREACH field IN ARRAY ARRAY['edges','scopes','receipts','pointers'] LOOP
  IF jsonb_typeof(p_before->field) IS DISTINCT FROM 'array' OR jsonb_typeof(p_program->field) IS DISTINCT FROM 'array' THEN
   RETURN false;
  END IF;
  IF jsonb_array_length(p_before->field)<>jsonb_array_length(p_program->field) THEN RETURN false; END IF;
  FOR side IN 1..2 LOOP
   projection:=CASE side WHEN 1 THEN p_before ELSE p_program END;
   mirror_version:=(projection#>>'{mirror,source_version}')::timestamptz;
   IF field IN ('edges','scopes') THEN
    SELECT coalesce(jsonb_agg(v ORDER BY v),'[]'::jsonb) INTO normalized FROM jsonb_array_elements(projection->field) e(v);
   ELSE
    IF EXISTS(SELECT FROM jsonb_array_elements(projection->field) e(v)
     WHERE jsonb_typeof(v) IS DISTINCT FROM 'object'
      OR jsonb_typeof(v->'active') IS DISTINCT FROM 'boolean'
      OR jsonb_typeof(v->'versionless') IS DISTINCT FROM 'boolean'
      OR jsonb_typeof(v->'source_version') IS DISTINCT FROM 'string') THEN
     RETURN false;
    END IF;
    SELECT coalesce(jsonb_agg(effect ORDER BY effect),'[]'::jsonb) INTO normalized
    FROM (
     SELECT jsonb_build_array(v-'source_version',v->'active'='true'::jsonb AND mirror_version IS NOT NULL
      AND (v->'versionless'='true'::jsonb OR (isfinite(version_value) AND mirror_version>=version_value))) AS effect
     FROM jsonb_array_elements(projection->field) e(v)
     CROSS JOIN LATERAL (SELECT (v->>'source_version')::timestamptz AS version_value) s
    ) effects;
   END IF;
   IF side=1 THEN old_rows:=normalized;
   ELSIF old_rows IS DISTINCT FROM normalized THEN RETURN false;
   END IF;
  END LOOP;
 END LOOP;
 FOR image IN SELECT value FROM jsonb_array_elements(p_physical->'images') LOOP
  IF coalesce(image->>'table','') NOT IN ('resource_mirror','resource_parent_edge','resource_registration_scope',
    'producer_source_receipt','resource_registration_pointer','fga_outbox') THEN
   RETURN false;
  END IF;
 END LOOP;
 FOR image IN SELECT value FROM jsonb_array_elements(p_physical->'fold_images') LOOP
  IF image->>'table' IS DISTINCT FROM 'relation_fact' OR jsonb_typeof(image->'required') IS DISTINCT FROM 'boolean' THEN
   RETURN false;
  END IF;
  IF image->'required'='true'::jsonb AND (
   image->>'operation' IS DISTINCT FROM 'UPDATE' OR jsonb_typeof(image->'old') IS DISTINCT FROM 'object'
   OR jsonb_typeof(image->'new') IS DISTINCT FROM 'object'
   OR ((image->'old')-ARRAY['source_version','updated_at']) IS DISTINCT FROM ((image->'new')-ARRAY['source_version','updated_at'])
  ) THEN RETURN false; END IF;
 END LOOP;
 RETURN true;
END;
$neutral$;

-- Project only the ordinary registration inputs held by the closed compiler.
-- This owner helper is called by the ordinary registration executor, never by LOGIN.
CREATE FUNCTION kaname._authority_ordinary_registration_held_program_v1(p_intent jsonb,p_rows integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $held_program$
DECLARE
 proof jsonb; manifest jsonb; certificate jsonb; before_state jsonb; program jsonb; physical jsonb;
 field text; rows_used integer:=4; result jsonb;
BEGIN
 IF p_rows IS NULL OR p_rows NOT BETWEEN 4 AND 100000 THEN
  RAISE EXCEPTION 'registration program read exceeds its budget' USING ERRCODE='54000';
 END IF;
 IF jsonb_typeof(p_intent) IS DISTINCT FROM 'object' OR p_intent->'Action' IS DISTINCT FROM '1'::jsonb
  OR p_intent ? 'InitialAccessLabels' OR octet_length(p_intent::text)>67108864 THEN
  RAISE EXCEPTION 'ordinary registration intent required' USING ERRCODE='42501';
 END IF;
 proof:=kaname.authority_protocol_attestation();
 IF kaname._authority_ordinary_registration_runtime_oid_v1(proof,'prewait') IS NULL
  OR current_setting('transaction_isolation')<>'read committed' THEN
  RAISE EXCEPTION 'ordinary registration requires the current pending resource writer' USING ERRCODE='42501';
 END IF;
 manifest:=kaname._authority_resource_manifest_v2();
 certificate:=manifest->'registration_certificate';
 before_state:=manifest#>'{registration_sources,before}';
 program:=manifest->'registration_program';
 physical:=manifest#>'{registration_body,physical}';
 IF manifest->>'state' IS DISTINCT FROM 'prepared' OR manifest->'intent' IS DISTINCT FROM p_intent
  OR manifest->>'object_command' IS DISTINCT FROM '0' OR certificate->>'action' IS DISTINCT FROM '1'
  OR jsonb_typeof(certificate->'tuple') IS DISTINCT FROM 'object'
  OR coalesce(certificate->>'model_type','')='' OR coalesce(certificate->>'object_type','')=''
  OR coalesce(certificate->>'object_id','')=''
  OR coalesce(certificate#>>'{tuple,Object}','') NOT IN (
   (certificate->>'model_type')||':'||(certificate->>'object_id'),(certificate->>'object_type')||':'||(certificate->>'object_id'))
  OR jsonb_typeof(before_state) IS DISTINCT FROM 'object' OR jsonb_typeof(program) IS DISTINCT FROM 'object'
  OR NOT (before_state ?& ARRAY['mirror','edges','binding','scopes','receipts','pointers','facts','retirements'])
  OR NOT (program ?& ARRAY['mirror','edges','binding','scopes','receipts','pointers'])
  OR jsonb_typeof(physical->'images') IS DISTINCT FROM 'array'
  OR jsonb_typeof(physical->'fold_images') IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION 'ordinary registration program differs from the held intent' USING ERRCODE='42501';
 END IF;
 FOREACH field IN ARRAY ARRAY['edges','scopes','receipts','pointers'] LOOP
  IF jsonb_typeof(before_state->field) IS DISTINCT FROM 'array' OR jsonb_typeof(program->field) IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'ordinary registration program is missing a held population' USING ERRCODE='42501';
  END IF;
  rows_used:=rows_used+jsonb_array_length(before_state->field)+jsonb_array_length(program->field);
 END LOOP;
 IF jsonb_typeof(before_state->'facts') IS DISTINCT FROM 'array'
  OR jsonb_typeof(before_state->'retirements') IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION 'ordinary registration program is missing held facts' USING ERRCODE='42501';
 END IF;
 rows_used:=rows_used+jsonb_array_length(before_state->'facts')+jsonb_array_length(before_state->'retirements')
  +jsonb_array_length(physical->'images')+jsonb_array_length(physical->'fold_images');
 IF rows_used>p_rows THEN
  RAISE EXCEPTION 'registration program read exceeds its budget' USING ERRCODE='54000';
 END IF;
 result:=jsonb_build_object('tuple',jsonb_set(certificate->'tuple','{Object}',
  to_jsonb((certificate->>'model_type')||':'||(certificate->>'object_id'))),'before',before_state,'after',jsonb_build_object(
  'mirror',program->'mirror','edges',program->'edges','binding',program->'binding','scopes',program->'scopes',
  'receipts',program->'receipts','pointers',program->'pointers'),
  'images',physical->'images','fold_images',physical->'fold_images','logical_rows',rows_used,
  'neutral',kaname._authority_ordinary_registration_neutral_v1(before_state,program,physical));
 IF octet_length(result::text)>67108864 THEN
  RAISE EXCEPTION 'registration program read exceeds its byte budget' USING ERRCODE='54000';
 END IF;
 RETURN result;
END;
$held_program$;

-- The installed seat begins the same resource attempt that holds the ordinary
-- compiler's complete account classification. No authority write is opened here.
CREATE FUNCTION kaname._authority_ordinary_registration_prepare_v1(
 p_mode text,p_accounts text[],p_refs jsonb,p_model text,p_catalog text,p_projector text,
 p_envelope jsonb,p_population jsonb,p_rows integer,p_reads integer,p_runtime oid,p_runtime_name text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE
 pair kaname.authority_role_actor_login%ROWTYPE; proof jsonb; compiled record; held jsonb; at_entry timestamptz;
 actual_population jsonb; population_rows integer:=0; observed_rows integer; grantee record;
 entry_rows constant integer:=12; entry_reads integer:=16;
BEGIN
 IF p_rows IS NULL OR p_rows NOT BETWEEN 17 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 17 AND 4096 THEN
  RAISE EXCEPTION 'ordinary registration preparation exceeds its budget' USING ERRCODE='54000';
 END IF;
 IF coalesce(p_mode,'') NOT IN ('global','accounts') OR p_accounts IS NULL
  OR (p_mode='global' AND cardinality(p_accounts)<>0) OR (p_mode='accounts' AND cardinality(p_accounts) NOT BETWEEN 1 AND 256)
  OR jsonb_typeof(p_refs) IS DISTINCT FROM 'array' OR jsonb_typeof(p_envelope) IS DISTINCT FROM 'object'
  OR p_envelope->'abi' IS DISTINCT FROM '2'::jsonb OR p_envelope#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb
  OR (p_envelope->'intent') ? 'InitialAccessLabels' OR octet_length(p_envelope::text)>67108864
  OR (p_mode='global' AND (jsonb_typeof(p_population) IS DISTINCT FROM 'object' OR octet_length(p_population::text)>4096))
  OR (p_mode='accounts' AND p_population IS NOT NULL)
  OR pg_trigger_depth()<>0 OR to_regclass('pg_temp.kaname_ordinary_registration_executor') IS NOT NULL
  OR to_regclass('pg_temp.kaname_authority_resource_manifest') IS NOT NULL
  OR kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ordinary registration requires the enrolled execution seat' USING ERRCODE='42501';
 END IF;
 IF (SELECT required_contract=2 FROM ONLY kaname.authority_writer_contract WHERE singleton) THEN
  at_entry:=kaname.authority_resource_enter_v3(p_mode,p_accounts,p_refs,p_model,p_catalog,p_projector);
 ELSE
  at_entry:=kaname.authority_resource_enter_v2(p_mode,p_accounts,p_refs,p_model,p_catalog,p_projector);
 END IF;
 proof:=kaname.authority_protocol_attestation();
 SELECT e.* INTO STRICT pair FROM ONLY kaname.authority_role_actor_login e WHERE e.singleton;
 IF (pair.runtime_oid,pair.runtime_name::text,pair.role_oid::text,pair.role_name) IS DISTINCT FROM
    (p_runtime,p_runtime_name,proof->>'invoker_oid',session_user)
  OR proof->>'mode' IS DISTINCT FROM p_mode OR proof->'accounts' IS DISTINCT FROM to_jsonb(p_accounts)
  OR kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ordinary registration seat changed under admission' USING ERRCODE='42501';
 END IF;
 IF p_mode='global' THEN
  -- Read the captured issuer population under the GLOBAL coordinator before
  -- the direct compiler can introduce new write epochs in this transaction.
  IF p_reads<18 THEN
   RAISE EXCEPTION 'ordinary registration population read exceeds its budget' USING ERRCODE='54000';
  END IF;
  SELECT jsonb_build_object('generation',p.generation,'count',p.row_count,'revision',p.revision_sum),p.row_count
   INTO STRICT actual_population,population_rows FROM kaname.authority_policy_population_read(p_rows-entry_rows-4) p;
  IF actual_population IS DISTINCT FROM p_population THEN
   RAISE EXCEPTION 'ordinary registration issuer population changed' USING ERRCODE='P1034';
  END IF;
  entry_reads:=entry_reads+1;
 END IF;
 CREATE TEMP TABLE pg_temp.kaname_ordinary_registration_executor(
  singleton boolean PRIMARY KEY CHECK(singleton),nonce uuid NOT NULL,backend integer NOT NULL,xid xid8 NOT NULL,
  seat_oid oid NOT NULL,seat_name name NOT NULL,runtime_oid oid NOT NULL,runtime_name name NOT NULL,
  mode text NOT NULL CHECK(mode IN ('global','accounts')),accounts jsonb NOT NULL,
  intent jsonb NOT NULL,actor text NOT NULL,decision_at timestamptz,
  phase text NOT NULL CHECK(phase IN ('prewait','held','clocked','body','journal','complete'))
 ) ON COMMIT DROP;
 FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_class c
  CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
  LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
  WHERE c.oid='pg_temp.kaname_ordinary_registration_executor'::regclass AND a.grantee<>c.relowner LOOP
  EXECUTE format('REVOKE ALL ON TABLE pg_temp.kaname_ordinary_registration_executor FROM %s',
   CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
 END LOOP;
 INSERT INTO pg_temp.kaname_ordinary_registration_executor(singleton,nonce,backend,xid,seat_oid,seat_name,
  runtime_oid,runtime_name,mode,accounts,intent,actor,phase)
 VALUES(true,(proof->>'nonce')::uuid,pg_backend_pid(),pg_current_xact_id_if_assigned(),pair.role_oid,pair.role_name,
  pair.runtime_oid,pair.runtime_name,p_mode,proof->'accounts',p_envelope->'intent',p_envelope->>'actor','prewait');
 -- The compiler independently derives the maximum and rejects any caller mode,
 -- account set, resource or scope that differs from the held source rows.
 SELECT * INTO STRICT compiled FROM kaname._authority_resource_registration_direct_prepare_v2(
  p_envelope,p_rows-entry_rows-population_rows-4,p_reads-entry_reads);
 held:=kaname._authority_ordinary_registration_held_program_v1(p_envelope->'intent',p_rows-entry_rows-population_rows-compiled.logical_rows);
 observed_rows:=(held->>'logical_rows')::integer;
 UPDATE ONLY pg_temp.kaname_ordinary_registration_executor e SET phase='held'
 WHERE e.singleton AND e.phase='prewait' AND e.intent=p_envelope->'intent' AND e.actor=p_envelope->>'actor'
  AND e.actor=(kaname._authority_resource_manifest_v2()#>>'{registration_certificate,actor}');
 IF NOT FOUND THEN RAISE EXCEPTION 'ordinary registration prepared frame changed' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object('entry_at',at_entry,'rows',entry_rows+population_rows+compiled.logical_rows+observed_rows,
  'reads',entry_reads+compiled.logical_reads,'program',held-'logical_rows');
END;
$prepare$;

CREATE FUNCTION kaname._authority_ordinary_registration_clock_v1(p_intent jsonb,p_rows integer,p_reads integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $clock$
DECLARE proof jsonb; frame record; closed record;
BEGIN
 IF p_rows IS NULL OR p_rows NOT BETWEEN 9 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 9 AND 4096 THEN
  RAISE EXCEPTION 'ordinary registration clock exceeds its budget' USING ERRCODE='54000';
 END IF;
 proof:=kaname.authority_protocol_attestation();
 IF pg_trigger_depth()<>0 OR kaname._authority_ordinary_registration_runtime_oid_v1(proof,'held') IS NULL THEN
  RAISE EXCEPTION 'ordinary registration clock requires the enrolled held attempt' USING ERRCODE='42501';
 END IF;
 SELECT e.nonce,e.actor INTO STRICT frame FROM ONLY pg_temp.kaname_ordinary_registration_executor e
 WHERE e.singleton AND e.phase='held' AND e.intent=p_intent;
 IF frame.actor IS DISTINCT FROM (kaname._authority_resource_manifest_v2()#>>'{registration_certificate,actor}') THEN
  RAISE EXCEPTION 'ordinary registration issuer changed before the clock' USING ERRCODE='42501';
 END IF;
 SELECT * INTO STRICT closed FROM kaname.authority_resource_finalize_v2(p_intent,p_rows-8,p_reads-8);
 IF closed.decision_at IS NULL OR NOT isfinite(closed.decision_at) THEN
  RAISE EXCEPTION 'ordinary registration final clock is missing' USING ERRCODE='42501';
 END IF;
 UPDATE ONLY pg_temp.kaname_ordinary_registration_executor e SET phase='clocked',decision_at=closed.decision_at
 WHERE e.singleton AND e.phase='held' AND e.nonce=frame.nonce AND e.intent=p_intent;
 IF NOT FOUND THEN RAISE EXCEPTION 'ordinary registration clocked frame changed' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object('at',closed.decision_at,'rows',8+closed.logical_rows,'reads',8+closed.logical_reads);
END;
$clock$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE port regprocedure; grantee record;
BEGIN
 FOREACH port IN ARRAY ARRAY[
  'kaname._authority_ordinary_registration_runtime_oid_v1(jsonb,text)'::regprocedure,
  'kaname._authority_ordinary_registration_neutral_v1(jsonb,jsonb,jsonb)'::regprocedure,
  'kaname._authority_ordinary_registration_held_program_v1(jsonb,integer)'::regprocedure,
  'kaname._authority_ordinary_registration_prepare_v1(text,text[],jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)'::regprocedure,
  'kaname._authority_ordinary_registration_clock_v1(jsonb,integer,integer)'::regprocedure
 ] LOOP
  FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
   CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
   LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=port AND a.grantee<>p.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',port,
    CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
  END LOOP;
 END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname._authority_ordinary_registration_clock_v1(jsonb,integer,integer);
DROP FUNCTION kaname._authority_ordinary_registration_prepare_v1(text,text[],jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text);
DROP FUNCTION kaname._authority_ordinary_registration_held_program_v1(jsonb,integer);
DROP FUNCTION kaname._authority_ordinary_registration_neutral_v1(jsonb,jsonb,jsonb);
DROP FUNCTION kaname._authority_ordinary_registration_runtime_oid_v1(jsonb,text);
