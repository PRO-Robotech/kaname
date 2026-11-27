-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Acceptance: docs/engineering/acceptance/account-scoped-registration-writer.md

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_resource_ordinary_registration_apply_v1(
 p_intent jsonb,p_decision_at timestamptz,p_actor text,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $apply$
BEGIN
 RETURN kaname._authority_ordinary_registration_body_v1(p_intent,p_decision_at,p_actor,p_rows,p_reads);
END;
$apply$;

CREATE FUNCTION kaname.authority_resource_ordinary_registration_ready_v1(p_runtime oid,p_runtime_name text)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE seat oid; port regprocedure;
BEGIN
 IF kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS DISTINCT FROM true
  OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN RETURN false; END IF;
 seat:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
 FOR port IN SELECT unnest(ARRAY[
  'kaname._authority_ordinary_registration_prepare_v1(text,text[],jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)'::regprocedure,
  'kaname._authority_ordinary_registration_clock_v1(jsonb,integer,integer)'::regprocedure,
  'kaname.authority_resource_ordinary_registration_apply_v1(jsonb,timestamptz,text,integer,integer)'::regprocedure,
  'kaname.authority_resource_ordinary_registration_ready_v1(oid,text)'::regprocedure]) LOOP
  IF has_function_privilege(seat,port,'EXECUTE') IS DISTINCT FROM true
   OR has_function_privilege(p_runtime,port,'EXECUTE') IS DISTINCT FROM false THEN RETURN false; END IF;
 END LOOP;
 RETURN EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
  WHERE c.singleton AND (c.required_contract,c.staged_contract) IN ((1,1),(2,2)));
END;
$ready$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE port regprocedure; grantee record; seat name;
BEGIN
 SELECT s.rolname INTO seat FROM ONLY kaname.authority_role_actor_login pair
 JOIN pg_catalog.pg_roles s ON (s.oid,s.rolname)=(pair.role_oid,pair.role_name)
 JOIN pg_catalog.pg_roles shared ON (shared.oid,shared.rolname)=(pair.runtime_oid,pair.runtime_name)
 WHERE pair.singleton AND pair.role_oid<>pair.runtime_oid
  AND kaname._authority_role_actor_ordinary_login_v1(pair.role_oid)
  AND kaname._authority_role_actor_ordinary_login_v1(pair.runtime_oid)
  AND NOT EXISTS(SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid=pair.role_oid);
 FOREACH port IN ARRAY ARRAY[
  'kaname._authority_ordinary_registration_prepare_v1(text,text[],jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)'::regprocedure,
  'kaname._authority_ordinary_registration_clock_v1(jsonb,integer,integer)'::regprocedure,
  'kaname.authority_resource_ordinary_registration_apply_v1(jsonb,timestamptz,text,integer,integer)'::regprocedure,
  'kaname.authority_resource_ordinary_registration_ready_v1(oid,text)'::regprocedure
 ] LOOP
  FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
   CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
   LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
   WHERE p.oid=port AND a.grantee<>p.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',port,
    CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
  END LOOP;
  IF seat IS NOT NULL THEN
   EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',port,seat);
  END IF;
 END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $admission$
DECLARE item record; edit jsonb; fn regprocedure; original text; definition text; body text; marker text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
  'b866035ecb28d8f0fdc5106324ef23257fb71d7731e6f18ae61a8fecf11887c2',
  '832f7d3b0af051166c864f9d969032b72f992ce5f850d22b184728b2d0baa966',
  $changes$[
   ["global_required boolean;requires_update boolean;publication_required boolean;", "global_required boolean;requires_update boolean;publication_required boolean;\n ordinary boolean;ordinary_enrolled boolean;ordinary_neutral boolean;"],
   [" global_required:=(maximum->>'global')::boolean OR (predicates->>'global')::boolean;", " ordinary:=action_value=1 AND NOT (certificate ? 'initial_access_labels');\n ordinary_enrolled:=ordinary AND kaname._authority_ordinary_registration_runtime_oid_v1(proof,'prewait') IS NOT NULL;\n IF ordinary_enrolled THEN\n  maximum:=jsonb_set(maximum,'{global}','true'::jsonb);\n END IF;\n global_required:=(maximum->>'global')::boolean OR (predicates->>'global')::boolean;"],
   [" IF program->'reconcile_required'='true'::jsonb THEN", " IF ordinary THEN\n  -- The reconcile identity does not participate in the authority effect.\n  -- Classify the complete program before the first sequence allocation.\n  reservations:=jsonb_build_object('audit_id',audit_id,'reconcile_ids',\n   CASE WHEN program->'reconcile_required'='true'::jsonb THEN '[1]'::jsonb ELSE '[]'::jsonb END);\n  materialized:=kaname._authority_resource_registration_materialize_v2(certificate,maximum,sources,program,reservations,transaction_timestamp());\n  ordinary_neutral:=kaname._authority_ordinary_registration_neutral_v1(sources->'before',program,materialized->'physical');\n  IF ordinary_enrolled AND ordinary_neutral IS DISTINCT FROM false THEN\n   RAISE EXCEPTION 'ordinary registration Grant classification changed' USING ERRCODE='P1034';\n  ELSIF NOT ordinary_enrolled AND ordinary_neutral IS DISTINCT FROM true THEN\n   RAISE EXCEPTION 'ordinary registration requires the enrolled Grant writer'\n    USING ERRCODE='42501',CONSTRAINT='resource_ordinary_registration_grant_required';\n  END IF;\n END IF;\n IF program->'reconcile_required'='true'::jsonb THEN\n  materialized:=NULL;"],
   [" materialized:=kaname._authority_resource_registration_materialize_v2(certificate,maximum,sources,program,reservations,transaction_timestamp());\n held_relations:=", " IF materialized IS NULL THEN\n  materialized:=kaname._authority_resource_registration_materialize_v2(certificate,maximum,sources,program,reservations,transaction_timestamp());\n END IF;\n held_relations:="]
  ]$changes$::jsonb),
 ('_authority_resource_first_registration_write_oid_v1(jsonb)',
  'b292cf8ca2f96941afa26e5f93faa02ad3f1cc3cf5625025b4f4f5783a460b43',
  '3a607776f7440dfa5ac4b78ec9d9176714f5b77b6f98dd00cb5bccb7581e1684',
  $changes$[
   [" IF storage IS NULL THEN RETURN coalesce(kaname._authority_resource_publication_executor_oid_v1(p_proof,'prewait'),invoker);END IF;", " IF storage IS NULL THEN\n  RETURN coalesce(kaname._authority_ordinary_registration_runtime_oid_v1(p_proof,'prewait'),\n   kaname._authority_resource_publication_executor_oid_v1(p_proof,'prewait'),invoker);\n END IF;"]
  ]$changes$::jsonb),
 ('_authority_resource_first_registration_journal_oid_v1(jsonb,boolean)',
  '48578e9b8038a21a98599a3219c0e3f273b99aa6f7a8e310c964cc9529a3c92b',
  '310be1c5ed5e246cb6dbed3339789b48f2325a87c476515f1a6b0fa2a0341548',
  $changes$[
   ["DECLARE invoker oid:=(p_proof->>'invoker_oid')::oid;linked oid;storage oid;", "DECLARE invoker oid:=(p_proof->>'invoker_oid')::oid;linked oid;storage oid;manifest jsonb;"],
   ["  linked:=kaname._authority_resource_publication_executor_oid_v1(p_proof,'body');", "  linked:=kaname._authority_ordinary_registration_runtime_oid_v1(p_proof,'journal');\n  IF linked IS NOT NULL THEN\n   manifest:=kaname._authority_resource_manifest_v2();\n   IF manifest->>'state' IS DISTINCT FROM 'body'\n    OR manifest->'registration_program_claimed' IS DISTINCT FROM 'true'::jsonb\n    OR manifest->'consumed_object_folds' IS DISTINCT FROM '[]'::jsonb\n    OR manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb\n    OR manifest->'intent' ?| ARRAY['kind','InitialAccessLabels']\n    OR manifest->'registration_certificate' ? 'initial_access_labels'\n    OR manifest->'registration_program'->'commands'->((manifest->>'object_command')::integer-1)->>'kind'\n        IS DISTINCT FROM 'registration_journal'\n    OR manifest#>'{registration_physical,outboxes,0,command}' IS DISTINCT FROM manifest->'object_command'\n    OR manifest#>>'{registration_physical,outboxes,0,row,event_type}' IS DISTINCT FROM 'fga.tuple.write'\n    OR NOT EXISTS(SELECT FROM ONLY pg_temp.kaname_ordinary_registration_executor e\n     WHERE e.singleton AND e.nonce::text=manifest->>'nonce' AND e.intent=manifest->'intent'\n      AND e.actor=manifest#>>'{registration_certificate,actor}' AND e.runtime_oid=linked AND e.phase='journal') THEN\n    RAISE EXCEPTION 'ordinary registration journal escaped its signed command' USING ERRCODE='42501';\n   END IF;\n   RETURN linked;\n  END IF;\n  linked:=kaname._authority_resource_publication_executor_oid_v1(p_proof,'body');"]
  ]$changes$::jsonb),
 ('_authority_sequence_default_v3(text)',
  '17d366cd272319d948e40e7aed67d38e16750b72f97ac4879f4c112ea7eab3bf',
  'e3fd1f8fd1d4e05f7b910421b52a72e23a5225934516e36c8002794ff6e2bb3b',
  $changes$[
   [" IF p_table='fga_outbox' AND proof->>'consumer_profile'='resource_pending'\n  AND to_regclass('pg_temp.kaname_authority_first_registration_executor') IS NOT NULL THEN", " IF p_table='fga_outbox' AND proof->>'consumer_profile'='resource_pending'\n  AND (to_regclass('pg_temp.kaname_authority_first_registration_executor') IS NOT NULL\n   OR to_regclass('pg_temp.kaname_ordinary_registration_executor') IS NOT NULL) THEN"]
  ]$changes$::jsonb),
 ('authority_resource_fold_body_v2(text,jsonb,timestamptz)',
  'f717315804f4ea2416e6cfc80f1392c9d5e8041081e9664b18d333f6632ab2aa',
  '09f123a5e078b9056093c369c50507d0c7886f48151c450a36f5e0ec1f83ca5a',
  $changes$[
   [" IF manifest->'registration_certificate' ? 'initial_access_labels' AND manifest->'object_command'='5'::jsonb THEN", " IF (manifest->'registration_certificate' ? 'initial_access_labels' AND manifest->'object_command'='5'::jsonb)\n  OR (manifest#>'{intent,Action}'='1'::jsonb AND to_regclass('pg_temp.kaname_ordinary_registration_executor') IS NOT NULL) THEN"]
  ]$changes$::jsonb),
 ('authority_role_actor_grant_v1(regrole)',
  '86776a63a203fd8e975fbea3ac0990ae1c2fdc010301edbd4dcef19f33630a9b',
  '1d6709c1b413a4612286b8a1b22141d91264e4a1bd93533c1607593e03110a37',
  $changes$[
   ["  'authority_resource_publication_apply_v1(jsonb,timestamptz,text,integer,integer)'", "  'authority_resource_publication_apply_v1(jsonb,timestamptz,text,integer,integer)',\n  '_authority_ordinary_registration_prepare_v1(text,text[],jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)',\n  '_authority_ordinary_registration_clock_v1(jsonb,integer,integer)',\n  'authority_resource_ordinary_registration_apply_v1(jsonb,timestamptz,text,integer,integer)',\n  'authority_resource_ordinary_registration_ready_v1(oid,text)'"]
  ]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
  '750c64f5abbe7b4133d3d28b6e71299a11e1e90ef299f3226d6de60ec4422a0e',
  '76501225a2c8f7c751896d73ad99df71e8f19c8843c93620b567f151ca303f12',
  $changes$[
   ["b866035ecb28d8f0fdc5106324ef23257fb71d7731e6f18ae61a8fecf11887c2", "832f7d3b0af051166c864f9d969032b72f992ce5f850d22b184728b2d0baa966"],
   ["b292cf8ca2f96941afa26e5f93faa02ad3f1cc3cf5625025b4f4f5783a460b43", "3a607776f7440dfa5ac4b78ec9d9176714f5b77b6f98dd00cb5bccb7581e1684"],
   ["48578e9b8038a21a98599a3219c0e3f273b99aa6f7a8e310c964cc9529a3c92b", "310be1c5ed5e246cb6dbed3339789b48f2325a87c476515f1a6b0fa2a0341548"],
   ["17d366cd272319d948e40e7aed67d38e16750b72f97ac4879f4c112ea7eab3bf", "e3fd1f8fd1d4e05f7b910421b52a72e23a5225934516e36c8002794ff6e2bb3b"],
   ["f717315804f4ea2416e6cfc80f1392c9d5e8041081e9664b18d333f6632ab2aa", "09f123a5e078b9056093c369c50507d0c7886f48151c450a36f5e0ec1f83ca5a"],
   ["86776a63a203fd8e975fbea3ac0990ae1c2fdc010301edbd4dcef19f33630a9b", "1d6709c1b413a4612286b8a1b22141d91264e4a1bd93533c1607593e03110a37"],
   [" IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;", " IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;\n IF EXISTS(SELECT FROM pg_catalog.pg_proc p\n  WHERE p.oid IN (\n  'kaname._authority_ordinary_registration_prepare_v1(text,text[],jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)'::regprocedure,\n  'kaname._authority_ordinary_registration_clock_v1(jsonb,integer,integer)'::regprocedure,\n  'kaname.authority_resource_ordinary_registration_apply_v1(jsonb,timestamptz,text,integer,integer)'::regprocedure,\n  'kaname.authority_resource_ordinary_registration_ready_v1(oid,text)'::regprocedure\n  ) AND (EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a\n   WHERE a.grantee<>owner_oid AND a.grantor<>owner_oid)\n   OR EXISTS(SELECT FROM pg_catalog.pg_proc overload\n    WHERE (overload.pronamespace,overload.proname)=(p.pronamespace,p.proname) AND overload.oid<>p.oid))) THEN RETURN false;END IF;"],
   ["\n ('_authority_resource_publication_expands_v1(jsonb,jsonb,jsonb)'", "\n ('_authority_ordinary_registration_runtime_oid_v1(jsonb,text)','33206ddde6dc40378a8f24c9a858d8f16f09755d0fd0429adbc3dc6c6906187c',false,'s',true,'private'),\n ('_authority_ordinary_registration_neutral_v1(jsonb,jsonb,jsonb)','981b845363e8147fe208ab1aea6597d0c748be3e9b210b0a86f2966c6c088612',false,'i',true,'private'),\n ('_authority_ordinary_registration_held_program_v1(jsonb,integer)','67fb1816ae2e84a5a3b5a3d70a7d7612761f0de6ce616abad0ebe1a900e7e955',true,'v',true,'private'),\n ('_authority_ordinary_registration_prepare_v1(text,text[],jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)','d3a6d136a2e61205089755c3b73bd94538cb4935f9836045973693e09253114f',true,'v',true,'role_login'),\n ('_authority_ordinary_registration_clock_v1(jsonb,integer,integer)','9075ab4a98e073364d572f9c692e8dc3a7f23a980f7566bb77818c11d02216c6',true,'v',true,'role_login'),\n ('_authority_ordinary_registration_body_v1(jsonb,timestamptz,text,integer,integer)','055aa0d1c4305bc75d8fdfd1720d31e59258f9ef190ead9e24434825398e9108',false,'v',true,'private'),\n ('authority_resource_ordinary_registration_apply_v1(jsonb,timestamptz,text,integer,integer)','c4895c6ae383b701cab21342fb5ce0466050142100e23712e4c1f04337a753ef',true,'v',true,'role_login'),\n ('authority_resource_ordinary_registration_ready_v1(oid,text)','9dace89aeba194721eebf0a6d0519bfb79fdd4f904eb96a89cdd84d529dca69b',true,'s',true,'role_login'),\n ('_authority_resource_publication_expands_v1(jsonb,jsonb,jsonb)'"],
   ["\n  ('_authority_resource_publication_expands_v1(jsonb,jsonb,jsonb)'", "\n  ('_authority_ordinary_registration_runtime_oid_v1(jsonb,text)','oid',2,ARRAY['p_proof','p_phase']),\n  ('_authority_ordinary_registration_neutral_v1(jsonb,jsonb,jsonb)','boolean',3,ARRAY['p_before','p_program','p_physical']),\n  ('_authority_ordinary_registration_held_program_v1(jsonb,integer)','jsonb',2,ARRAY['p_intent','p_rows']),\n  ('_authority_ordinary_registration_prepare_v1(text,text[],jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)','jsonb',12,ARRAY['p_mode','p_accounts','p_refs','p_model','p_catalog','p_projector','p_envelope','p_population','p_rows','p_reads','p_runtime','p_runtime_name']),\n  ('_authority_ordinary_registration_clock_v1(jsonb,integer,integer)','jsonb',3,ARRAY['p_intent','p_rows','p_reads']),\n  ('_authority_ordinary_registration_body_v1(jsonb,timestamptz,text,integer,integer)','jsonb',5,ARRAY['p_intent','p_decision_at','p_actor','p_rows','p_reads']),\n  ('authority_resource_ordinary_registration_apply_v1(jsonb,timestamptz,text,integer,integer)','jsonb',5,ARRAY['p_intent','p_decision_at','p_actor','p_rows','p_reads']),\n  ('authority_resource_ordinary_registration_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime','p_runtime_name']),\n  ('_authority_resource_publication_expands_v1(jsonb,jsonb,jsonb)'"]
  ]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
  'a7ab9b5c4c0969b96b37b16efe70d4420d64e48fcaa84216278a56bb8464e32d',
  '911761da76aa3701149449fc5399cfab72322d6ec11c8e5c463d8718307d15ae',
  $changes$[
   ["750c64f5abbe7b4133d3d28b6e71299a11e1e90ef299f3226d6de60ec4422a0e", "76501225a2c8f7c751896d73ad99df71e8f19c8843c93620b567f151ca303f12"]
  ]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
  'b271ba1986ba27892bc6784f06898a8b88e1828693fced7828987318b3b73080',
  '43c2f7636c85af9394219a52384d00534fe1fc68b28af1625489044def76c91d',
  $changes$[
   ["750c64f5abbe7b4133d3d28b6e71299a11e1e90ef299f3226d6de60ec4422a0e", "76501225a2c8f7c751896d73ad99df71e8f19c8843c93620b567f151ca303f12"],
   ["a7ab9b5c4c0969b96b37b16efe70d4420d64e48fcaa84216278a56bb8464e32d", "911761da76aa3701149449fc5399cfab72322d6ec11c8e5c463d8718307d15ae"]
  ]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '395921404d86f36e4260f77f24c42d72ea7f779c2de82a56b636413a500adcb2',
  '69ca343ac2d3ba2e6a5f4381e961577151c16badd5436ebc8fde2aaae0e17d98',
  $changes$[
   ["a7ab9b5c4c0969b96b37b16efe70d4420d64e48fcaa84216278a56bb8464e32d", "911761da76aa3701149449fc5399cfab72322d6ec11c8e5c463d8718307d15ae"]
  ]$changes$::jsonb),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  'f052f25f2bb96793fcc674cfa20c1184d792d83f5bcfa9bff9805ccd1808b5b9',
  'af04172f448eb4b87fac553384944b40e1e721e452fb06c754bb0196c67ea1e1',
  $changes$[
   ["395921404d86f36e4260f77f24c42d72ea7f779c2de82a56b636413a500adcb2", "69ca343ac2d3ba2e6a5f4381e961577151c16badd5436ebc8fde2aaae0e17d98"]
  ]$changes$::jsonb)
 ) AS x(signature,prior,installed,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'ordinary registration predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'ordinary registration replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
   OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'ordinary registration replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,marker||body||marker);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'ordinary registration installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ordinary registration storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$admission$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $admission$
DECLARE item record; edit jsonb; fn regprocedure; original text; definition text; body text; marker text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  'af04172f448eb4b87fac553384944b40e1e721e452fb06c754bb0196c67ea1e1',
  'f052f25f2bb96793fcc674cfa20c1184d792d83f5bcfa9bff9805ccd1808b5b9',
  $changes$[
   ["69ca343ac2d3ba2e6a5f4381e961577151c16badd5436ebc8fde2aaae0e17d98", "395921404d86f36e4260f77f24c42d72ea7f779c2de82a56b636413a500adcb2"]
  ]$changes$::jsonb),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '69ca343ac2d3ba2e6a5f4381e961577151c16badd5436ebc8fde2aaae0e17d98',
  '395921404d86f36e4260f77f24c42d72ea7f779c2de82a56b636413a500adcb2',
  $changes$[
   ["911761da76aa3701149449fc5399cfab72322d6ec11c8e5c463d8718307d15ae", "a7ab9b5c4c0969b96b37b16efe70d4420d64e48fcaa84216278a56bb8464e32d"]
  ]$changes$::jsonb),
 ('authority_metadata_service_account_access_label_ready_v1()',
  '43c2f7636c85af9394219a52384d00534fe1fc68b28af1625489044def76c91d',
  'b271ba1986ba27892bc6784f06898a8b88e1828693fced7828987318b3b73080',
  $changes$[
   ["911761da76aa3701149449fc5399cfab72322d6ec11c8e5c463d8718307d15ae", "a7ab9b5c4c0969b96b37b16efe70d4420d64e48fcaa84216278a56bb8464e32d"],
   ["76501225a2c8f7c751896d73ad99df71e8f19c8843c93620b567f151ca303f12", "750c64f5abbe7b4133d3d28b6e71299a11e1e90ef299f3226d6de60ec4422a0e"]
  ]$changes$::jsonb),
 ('_authority_full_contract_storage_v3()',
  '911761da76aa3701149449fc5399cfab72322d6ec11c8e5c463d8718307d15ae',
  'a7ab9b5c4c0969b96b37b16efe70d4420d64e48fcaa84216278a56bb8464e32d',
  $changes$[
   ["76501225a2c8f7c751896d73ad99df71e8f19c8843c93620b567f151ca303f12", "750c64f5abbe7b4133d3d28b6e71299a11e1e90ef299f3226d6de60ec4422a0e"]
  ]$changes$::jsonb),
 ('_authority_crud_storage_v3()',
  '76501225a2c8f7c751896d73ad99df71e8f19c8843c93620b567f151ca303f12',
  '750c64f5abbe7b4133d3d28b6e71299a11e1e90ef299f3226d6de60ec4422a0e',
  $changes$[
   ["\n  ('_authority_ordinary_registration_runtime_oid_v1(jsonb,text)','oid',2,ARRAY['p_proof','p_phase']),\n  ('_authority_ordinary_registration_neutral_v1(jsonb,jsonb,jsonb)','boolean',3,ARRAY['p_before','p_program','p_physical']),\n  ('_authority_ordinary_registration_held_program_v1(jsonb,integer)','jsonb',2,ARRAY['p_intent','p_rows']),\n  ('_authority_ordinary_registration_prepare_v1(text,text[],jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)','jsonb',12,ARRAY['p_mode','p_accounts','p_refs','p_model','p_catalog','p_projector','p_envelope','p_population','p_rows','p_reads','p_runtime','p_runtime_name']),\n  ('_authority_ordinary_registration_clock_v1(jsonb,integer,integer)','jsonb',3,ARRAY['p_intent','p_rows','p_reads']),\n  ('_authority_ordinary_registration_body_v1(jsonb,timestamptz,text,integer,integer)','jsonb',5,ARRAY['p_intent','p_decision_at','p_actor','p_rows','p_reads']),\n  ('authority_resource_ordinary_registration_apply_v1(jsonb,timestamptz,text,integer,integer)','jsonb',5,ARRAY['p_intent','p_decision_at','p_actor','p_rows','p_reads']),\n  ('authority_resource_ordinary_registration_ready_v1(oid,text)','boolean',2,ARRAY['p_runtime','p_runtime_name']),\n  ('_authority_resource_publication_expands_v1(jsonb,jsonb,jsonb)'", "\n  ('_authority_resource_publication_expands_v1(jsonb,jsonb,jsonb)'"],
   ["\n ('_authority_ordinary_registration_runtime_oid_v1(jsonb,text)','33206ddde6dc40378a8f24c9a858d8f16f09755d0fd0429adbc3dc6c6906187c',false,'s',true,'private'),\n ('_authority_ordinary_registration_neutral_v1(jsonb,jsonb,jsonb)','981b845363e8147fe208ab1aea6597d0c748be3e9b210b0a86f2966c6c088612',false,'i',true,'private'),\n ('_authority_ordinary_registration_held_program_v1(jsonb,integer)','67fb1816ae2e84a5a3b5a3d70a7d7612761f0de6ce616abad0ebe1a900e7e955',true,'v',true,'private'),\n ('_authority_ordinary_registration_prepare_v1(text,text[],jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)','d3a6d136a2e61205089755c3b73bd94538cb4935f9836045973693e09253114f',true,'v',true,'role_login'),\n ('_authority_ordinary_registration_clock_v1(jsonb,integer,integer)','9075ab4a98e073364d572f9c692e8dc3a7f23a980f7566bb77818c11d02216c6',true,'v',true,'role_login'),\n ('_authority_ordinary_registration_body_v1(jsonb,timestamptz,text,integer,integer)','055aa0d1c4305bc75d8fdfd1720d31e59258f9ef190ead9e24434825398e9108',false,'v',true,'private'),\n ('authority_resource_ordinary_registration_apply_v1(jsonb,timestamptz,text,integer,integer)','c4895c6ae383b701cab21342fb5ce0466050142100e23712e4c1f04337a753ef',true,'v',true,'role_login'),\n ('authority_resource_ordinary_registration_ready_v1(oid,text)','9dace89aeba194721eebf0a6d0519bfb79fdd4f904eb96a89cdd84d529dca69b',true,'s',true,'role_login'),\n ('_authority_resource_publication_expands_v1(jsonb,jsonb,jsonb)'", "\n ('_authority_resource_publication_expands_v1(jsonb,jsonb,jsonb)'"],
   [" IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;\n IF EXISTS(SELECT FROM pg_catalog.pg_proc p\n  WHERE p.oid IN (\n  'kaname._authority_ordinary_registration_prepare_v1(text,text[],jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)'::regprocedure,\n  'kaname._authority_ordinary_registration_clock_v1(jsonb,integer,integer)'::regprocedure,\n  'kaname.authority_resource_ordinary_registration_apply_v1(jsonb,timestamptz,text,integer,integer)'::regprocedure,\n  'kaname.authority_resource_ordinary_registration_ready_v1(oid,text)'::regprocedure\n  ) AND (EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a\n   WHERE a.grantee<>owner_oid AND a.grantor<>owner_oid)\n   OR EXISTS(SELECT FROM pg_catalog.pg_proc overload\n    WHERE (overload.pronamespace,overload.proname)=(p.pronamespace,p.proname) AND overload.oid<>p.oid))) THEN RETURN false;END IF;", " IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;"],
   ["1d6709c1b413a4612286b8a1b22141d91264e4a1bd93533c1607593e03110a37", "86776a63a203fd8e975fbea3ac0990ae1c2fdc010301edbd4dcef19f33630a9b"],
   ["09f123a5e078b9056093c369c50507d0c7886f48151c450a36f5e0ec1f83ca5a", "f717315804f4ea2416e6cfc80f1392c9d5e8041081e9664b18d333f6632ab2aa"],
   ["e3fd1f8fd1d4e05f7b910421b52a72e23a5225934516e36c8002794ff6e2bb3b", "17d366cd272319d948e40e7aed67d38e16750b72f97ac4879f4c112ea7eab3bf"],
   ["310be1c5ed5e246cb6dbed3339789b48f2325a87c476515f1a6b0fa2a0341548", "48578e9b8038a21a98599a3219c0e3f273b99aa6f7a8e310c964cc9529a3c92b"],
   ["3a607776f7440dfa5ac4b78ec9d9176714f5b77b6f98dd00cb5bccb7581e1684", "b292cf8ca2f96941afa26e5f93faa02ad3f1cc3cf5625025b4f4f5783a460b43"],
   ["832f7d3b0af051166c864f9d969032b72f992ce5f850d22b184728b2d0baa966", "b866035ecb28d8f0fdc5106324ef23257fb71d7731e6f18ae61a8fecf11887c2"]
  ]$changes$::jsonb),
 ('authority_role_actor_grant_v1(regrole)',
  '1d6709c1b413a4612286b8a1b22141d91264e4a1bd93533c1607593e03110a37',
  '86776a63a203fd8e975fbea3ac0990ae1c2fdc010301edbd4dcef19f33630a9b',
  $changes$[
   ["  'authority_resource_publication_apply_v1(jsonb,timestamptz,text,integer,integer)',\n  '_authority_ordinary_registration_prepare_v1(text,text[],jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)',\n  '_authority_ordinary_registration_clock_v1(jsonb,integer,integer)',\n  'authority_resource_ordinary_registration_apply_v1(jsonb,timestamptz,text,integer,integer)',\n  'authority_resource_ordinary_registration_ready_v1(oid,text)'", "  'authority_resource_publication_apply_v1(jsonb,timestamptz,text,integer,integer)'"]
  ]$changes$::jsonb),
 ('authority_resource_fold_body_v2(text,jsonb,timestamptz)',
  '09f123a5e078b9056093c369c50507d0c7886f48151c450a36f5e0ec1f83ca5a',
  'f717315804f4ea2416e6cfc80f1392c9d5e8041081e9664b18d333f6632ab2aa',
  $changes$[
   [" IF (manifest->'registration_certificate' ? 'initial_access_labels' AND manifest->'object_command'='5'::jsonb)\n  OR (manifest#>'{intent,Action}'='1'::jsonb AND to_regclass('pg_temp.kaname_ordinary_registration_executor') IS NOT NULL) THEN", " IF manifest->'registration_certificate' ? 'initial_access_labels' AND manifest->'object_command'='5'::jsonb THEN"]
  ]$changes$::jsonb),
 ('_authority_sequence_default_v3(text)',
  'e3fd1f8fd1d4e05f7b910421b52a72e23a5225934516e36c8002794ff6e2bb3b',
  '17d366cd272319d948e40e7aed67d38e16750b72f97ac4879f4c112ea7eab3bf',
  $changes$[
   [" IF p_table='fga_outbox' AND proof->>'consumer_profile'='resource_pending'\n  AND (to_regclass('pg_temp.kaname_authority_first_registration_executor') IS NOT NULL\n   OR to_regclass('pg_temp.kaname_ordinary_registration_executor') IS NOT NULL) THEN", " IF p_table='fga_outbox' AND proof->>'consumer_profile'='resource_pending'\n  AND to_regclass('pg_temp.kaname_authority_first_registration_executor') IS NOT NULL THEN"]
  ]$changes$::jsonb),
 ('_authority_resource_first_registration_journal_oid_v1(jsonb,boolean)',
  '310be1c5ed5e246cb6dbed3339789b48f2325a87c476515f1a6b0fa2a0341548',
  '48578e9b8038a21a98599a3219c0e3f273b99aa6f7a8e310c964cc9529a3c92b',
  $changes$[
   ["  linked:=kaname._authority_ordinary_registration_runtime_oid_v1(p_proof,'journal');\n  IF linked IS NOT NULL THEN\n   manifest:=kaname._authority_resource_manifest_v2();\n   IF manifest->>'state' IS DISTINCT FROM 'body'\n    OR manifest->'registration_program_claimed' IS DISTINCT FROM 'true'::jsonb\n    OR manifest->'consumed_object_folds' IS DISTINCT FROM '[]'::jsonb\n    OR manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb\n    OR manifest->'intent' ?| ARRAY['kind','InitialAccessLabels']\n    OR manifest->'registration_certificate' ? 'initial_access_labels'\n    OR manifest->'registration_program'->'commands'->((manifest->>'object_command')::integer-1)->>'kind'\n        IS DISTINCT FROM 'registration_journal'\n    OR manifest#>'{registration_physical,outboxes,0,command}' IS DISTINCT FROM manifest->'object_command'\n    OR manifest#>>'{registration_physical,outboxes,0,row,event_type}' IS DISTINCT FROM 'fga.tuple.write'\n    OR NOT EXISTS(SELECT FROM ONLY pg_temp.kaname_ordinary_registration_executor e\n     WHERE e.singleton AND e.nonce::text=manifest->>'nonce' AND e.intent=manifest->'intent'\n      AND e.actor=manifest#>>'{registration_certificate,actor}' AND e.runtime_oid=linked AND e.phase='journal') THEN\n    RAISE EXCEPTION 'ordinary registration journal escaped its signed command' USING ERRCODE='42501';\n   END IF;\n   RETURN linked;\n  END IF;\n  linked:=kaname._authority_resource_publication_executor_oid_v1(p_proof,'body');", "  linked:=kaname._authority_resource_publication_executor_oid_v1(p_proof,'body');"],
   ["DECLARE invoker oid:=(p_proof->>'invoker_oid')::oid;linked oid;storage oid;manifest jsonb;", "DECLARE invoker oid:=(p_proof->>'invoker_oid')::oid;linked oid;storage oid;"]
  ]$changes$::jsonb),
 ('_authority_resource_first_registration_write_oid_v1(jsonb)',
  '3a607776f7440dfa5ac4b78ec9d9176714f5b77b6f98dd00cb5bccb7581e1684',
  'b292cf8ca2f96941afa26e5f93faa02ad3f1cc3cf5625025b4f4f5783a460b43',
  $changes$[
   [" IF storage IS NULL THEN\n  RETURN coalesce(kaname._authority_ordinary_registration_runtime_oid_v1(p_proof,'prewait'),\n   kaname._authority_resource_publication_executor_oid_v1(p_proof,'prewait'),invoker);\n END IF;", " IF storage IS NULL THEN RETURN coalesce(kaname._authority_resource_publication_executor_oid_v1(p_proof,'prewait'),invoker);END IF;"]
  ]$changes$::jsonb),
 ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
  '832f7d3b0af051166c864f9d969032b72f992ce5f850d22b184728b2d0baa966',
  'b866035ecb28d8f0fdc5106324ef23257fb71d7731e6f18ae61a8fecf11887c2',
  $changes$[
   [" IF materialized IS NULL THEN\n  materialized:=kaname._authority_resource_registration_materialize_v2(certificate,maximum,sources,program,reservations,transaction_timestamp());\n END IF;\n held_relations:=", " materialized:=kaname._authority_resource_registration_materialize_v2(certificate,maximum,sources,program,reservations,transaction_timestamp());\n held_relations:="],
   [" IF ordinary THEN\n  -- The reconcile identity does not participate in the authority effect.\n  -- Classify the complete program before the first sequence allocation.\n  reservations:=jsonb_build_object('audit_id',audit_id,'reconcile_ids',\n   CASE WHEN program->'reconcile_required'='true'::jsonb THEN '[1]'::jsonb ELSE '[]'::jsonb END);\n  materialized:=kaname._authority_resource_registration_materialize_v2(certificate,maximum,sources,program,reservations,transaction_timestamp());\n  ordinary_neutral:=kaname._authority_ordinary_registration_neutral_v1(sources->'before',program,materialized->'physical');\n  IF ordinary_enrolled AND ordinary_neutral IS DISTINCT FROM false THEN\n   RAISE EXCEPTION 'ordinary registration Grant classification changed' USING ERRCODE='P1034';\n  ELSIF NOT ordinary_enrolled AND ordinary_neutral IS DISTINCT FROM true THEN\n   RAISE EXCEPTION 'ordinary registration requires the enrolled Grant writer'\n    USING ERRCODE='42501',CONSTRAINT='resource_ordinary_registration_grant_required';\n  END IF;\n END IF;\n IF program->'reconcile_required'='true'::jsonb THEN\n  materialized:=NULL;", " IF program->'reconcile_required'='true'::jsonb THEN"],
   [" ordinary:=action_value=1 AND NOT (certificate ? 'initial_access_labels');\n ordinary_enrolled:=ordinary AND kaname._authority_ordinary_registration_runtime_oid_v1(proof,'prewait') IS NOT NULL;\n IF ordinary_enrolled THEN\n  maximum:=jsonb_set(maximum,'{global}','true'::jsonb);\n END IF;\n global_required:=(maximum->>'global')::boolean OR (predicates->>'global')::boolean;", " global_required:=(maximum->>'global')::boolean OR (predicates->>'global')::boolean;"],
   ["global_required boolean;requires_update boolean;publication_required boolean;\n ordinary boolean;ordinary_enrolled boolean;ordinary_neutral boolean;", "global_required boolean;requires_update boolean;publication_required boolean;"]
  ]$changes$::jsonb)
 ) AS x(signature,prior,installed,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'ordinary registration predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'ordinary registration replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
   OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'ordinary registration replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,marker||body||marker);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'ordinary registration installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ordinary registration storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$admission$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE port regprocedure; grantee record;
BEGIN
 FOREACH port IN ARRAY ARRAY[
  'kaname._authority_ordinary_registration_prepare_v1(text,text[],jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)'::regprocedure,
  'kaname._authority_ordinary_registration_clock_v1(jsonb,integer,integer)'::regprocedure,
  'kaname.authority_resource_ordinary_registration_apply_v1(jsonb,timestamptz,text,integer,integer)'::regprocedure,
  'kaname.authority_resource_ordinary_registration_ready_v1(oid,text)'::regprocedure
 ] LOOP
  FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
   CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
   LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
   WHERE p.oid=port AND a.grantee<>p.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',port,
    CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
  END LOOP;
 END LOOP;
END;
$acl$;
-- +goose StatementEnd
DROP FUNCTION kaname.authority_resource_ordinary_registration_ready_v1(oid,text);
DROP FUNCTION kaname.authority_resource_ordinary_registration_apply_v1(jsonb,timestamptz,text,integer,integer);
