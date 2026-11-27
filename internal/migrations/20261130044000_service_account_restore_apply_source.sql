-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_sa_state_restore_apply_source_v1(
 p_target text,p_actor_type text,p_actor_id text,p_scope_kind text,p_scope_id text,p_definition uuid,
 p_at timestamptz,p_binding text,p_recipient_type text,p_recipient_id text,p_rule_fp text,p_role text,
 p_binding_xmin text,p_binding_ctid text,p_role_xmin text,p_role_ctid text,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $source$
DECLARE
 proof jsonb;header jsonb;program record;verdict jsonb;used_rows integer;
 fixed_rows constant integer:=9;fixed_reads constant integer:=8;
BEGIN
 IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
  OR p_at IS NULL OR NOT isfinite(p_at) OR coalesce(p_target,'')=''
  OR (p_actor_type='service_account' AND p_actor_id IS NOT DISTINCT FROM p_target)
  OR num_nonnulls(p_role,p_binding_xmin,p_binding_ctid,p_role_xmin,p_role_ctid)<>5 THEN
  RAISE EXCEPTION 'service account enable requires an exact OLD source' USING ERRCODE='42501';END IF;
 IF p_rows IS NULL OR p_rows NOT BETWEEN 17 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 10 AND 4096 THEN
  RAISE EXCEPTION 'service account enable apply source budget exhausted' USING ERRCODE='54000';END IF;
 SELECT q.proof,q.header INTO STRICT proof,header FROM kaname._authority_sequence_probe_v3() q;
 -- The v4 facade reserves sa_state only after its private preflight.
 -- For Gen1 the program witnesses the 1/1 check under the same signed row locks.
 IF proof->>'kind' IS DISTINCT FROM 'resource' OR header->>'family' IS DISTINCT FROM 'sa_state'
  OR NOT coalesce(
   (proof->>'writer_contract'='2' AND proof->>'purpose'='decision')
   OR (proof->>'writer_contract'='1' AND proof->>'purpose'='participant'
    AND proof->>'consumer_abi'='2' AND proof->>'consumer_profile'='full'
    AND proof->>'consumer_finalized'='true' AND proof->>'mode' IN ('accounts','global')),false)
  OR (header->>'selected_count')::integer IS DISTINCT FROM 1
  OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM p_at THEN
  RAISE EXCEPTION 'apply source requires a finalized service account enable decision' USING ERRCODE='42501';END IF;
 SELECT s.decision_at,s.staged_decision_at,e.origin INTO STRICT program
 FROM pg_temp.kaname_authority_sequence_program s JOIN pg_temp.kaname_authority_sequence_effects e ON e.nonce=s.nonce
 WHERE s.singleton AND s.nonce=(header->>'nonce')::uuid AND e.ordinal=1 AND e.selected
  AND NOT (e.registered OR e.claimed OR e.consumed) AND e.table_name='resource_journal';
 IF program.decision_at IS DISTINCT FROM p_at OR program.staged_decision_at IS NULL OR program.decision_at<=program.staged_decision_at
  OR program.origin->>'table' IS DISTINCT FROM 'service_accounts' OR program.origin->>'operation' IS DISTINCT FROM 'UPDATE'
  OR program.origin#>>'{old,id}' IS DISTINCT FROM p_target OR program.origin#>>'{new,id}' IS DISTINCT FROM p_target
  OR program.origin#>'{old,enabled}' IS DISTINCT FROM 'false'::jsonb OR program.origin#>'{new,enabled}' IS DISTINCT FROM 'true'::jsonb
  OR NOT EXISTS(SELECT FROM ONLY kaname.service_accounts s WHERE s.id=p_target AND NOT s.enabled
   AND (proof->>'writer_contract'='2' OR (to_jsonb(s)=program.origin->'old'
    AND (proof->>'mode'='global' OR (proof->'accounts') ? s.account_id)))) THEN
  RAISE EXCEPTION 'apply source requires the untouched disabled service account' USING ERRCODE='42501';END IF;
 -- Definition coordinates are immutable. The source role's stored origin
 -- references the definition by FK, and the policy fence holds that role.
 -- The capability is independent of the definition's current values.
 verdict:=kaname._authority_access_label_source_check_v2(
  p_actor_type,p_actor_id,p_scope_kind,p_scope_id,p_definition,p_binding,p_recipient_type,p_recipient_id,p_rule_fp,
  p_at,p_rows-fixed_rows,p_role,p_binding_xmin,p_binding_ctid,p_role_xmin,p_role_ctid);
 used_rows:=fixed_rows+(verdict->>'rows')::integer;
 IF jsonb_typeof(verdict->'allowed') IS DISTINCT FROM 'boolean' OR used_rows IS NULL
  OR used_rows NOT BETWEEN 17 AND p_rows OR (verdict->>'reads')::integer IS DISTINCT FROM 2 THEN
  RAISE EXCEPTION 'service account enable apply source budget differs' USING ERRCODE='54000';END IF;
 RETURN jsonb_build_object('allowed',verdict->'allowed','rows',used_rows,'reads',fixed_reads+2);
END;
$source$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE
 facade regprocedure:='kaname.authority_sa_state_restore_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)'::regprocedure;
 grantee record;
BEGIN
 FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
  CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
  LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=facade AND a.grantee<>p.proowner LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',facade,
   CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
 END LOOP;
 FOR grantee IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
  CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
  WHERE p.oid='kaname.authority_sa_state_preflight_v4(text,boolean,text)'::regprocedure
   AND a.grantee<>p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable LOOP
  EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',facade,grantee.rolname);
 END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- Reversible updates to the attested runtime registry.

-- +goose StatementBegin
DO $registry$
DECLARE
 item record;edit jsonb;fn regprocedure;before_body text;after_body text;definition text;needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'service account apply source requires an intact authority program' USING ERRCODE='55000';END IF;
 FOR item IN SELECT * FROM (VALUES
  ('_authority_sa_state_preflight_body_v4(text,boolean,text)','866552ed304b028241b3cf523869fa39104810a924ccb14661684689b76a95f5','bd3427b30ee46ce240a56790d5e5e9b1f2d112389b16854634851639d92e276a',
   jsonb_build_array(jsonb_build_array($old$ IF proof IS NULL OR proof->>'writer_contract' IS DISTINCT FROM '2'
 OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'kind' IS DISTINCT FROM 'resource'
 OR p_id IS NULL OR p_id='' OR p_enabled IS NULL OR p_audit IS NULL OR p_audit='' OR length(p_audit)>64 THEN
  RAISE EXCEPTION 'service account state preflight requires full decision entry' USING ERRCODE='42501';
 END IF;$old$,$new$ IF proof->>'kind' IS DISTINCT FROM 'resource'
 OR p_id IS NULL OR p_id='' OR p_enabled IS NULL OR p_audit IS NULL OR p_audit='' OR length(p_audit)>64
 OR NOT coalesce(
  (proof->>'writer_contract'='2' AND proof->>'purpose'='decision')
  OR (proof->>'writer_contract'='1' AND proof->>'purpose'='participant'
   AND proof->>'consumer_abi'='2' AND proof->>'consumer_profile'='full'
   AND proof->>'consumer_finalized'='true' AND proof->>'mode' IN ('accounts','global')
   AND pg_trigger_depth()=0),false) THEN
  RAISE EXCEPTION 'service account state preflight requires signed resource entry' USING ERRCODE='42501';
 END IF;
 -- The signed entry holds protocol, identity and contract rows through commit.
 -- Its coordinator barriers also pin the handoff checked at participant entry.
 IF proof->>'writer_contract'='1' AND NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract
  WHERE singleton AND required_contract=1 AND staged_contract=1) THEN
  RAISE EXCEPTION 'service account state staged contract unavailable' USING ERRCODE='P1036';
 END IF;$new$))),
  ('authority_protocol_grant_runtime(regrole)','9ca91aef7009c295cfc9601e1a19301177318a1001b1923b8c0a5b85746d2a8c','041ba309cb4e7d7e468984c7184103fbaaa49f553249fbfbfe27d052f31b2095',
   jsonb_build_array(jsonb_build_array($old$  'authority_sa_state_preflight_v4(text,boolean,text)',$old$,$new$  'authority_sa_state_preflight_v4(text,boolean,text)',
  'authority_sa_state_restore_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)',$new$))),
  ('_authority_crud_storage_v3()','62037f1943362f74ae3a1d20573084e5865ada68d53ce94e8d2d8f62ede63a1a','59b1a68a5b3b709f75134bf7210ca3463d2f2707387dd8057bd32b2876eda992',
   jsonb_build_array(jsonb_build_array($old$9ca91aef7009c295cfc9601e1a19301177318a1001b1923b8c0a5b85746d2a8c$old$,$new$041ba309cb4e7d7e468984c7184103fbaaa49f553249fbfbfe27d052f31b2095$new$),
   jsonb_build_array($old$ ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','bccb6bbf25a1e15c5da8bc5e385bf26bc33c42dcca7469ac6098d245b9fb8871',true,'v',true,'export'),$old$,$new$ ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','bccb6bbf25a1e15c5da8bc5e385bf26bc33c42dcca7469ac6098d245b9fb8871',true,'v',true,'export'),
 ('authority_sa_state_restore_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','70490e649c2ad8c7338c72e46964f0bb9108926c25612e6ac36247983aac5426',true,'v',true,'export'),$new$),
   jsonb_build_array($old$  ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','jsonb',18,ARRAY['p_mutation','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads']),$old$,$new$  ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','jsonb',18,ARRAY['p_mutation','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads']),
  ('authority_sa_state_restore_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','jsonb',18,ARRAY['p_target','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads']),$new$),
   jsonb_build_array($old$866552ed304b028241b3cf523869fa39104810a924ccb14661684689b76a95f5$old$,$new$bd3427b30ee46ce240a56790d5e5e9b1f2d112389b16854634851639d92e276a$new$))),
  ('_authority_full_contract_storage_v3()','72b777a8a8c71c93af3929c5c2ccac7b44235045d48bd2afd0c232f4890c9bc0','9378e0872d22fc72fb5238943642268727cbcb0fb8e8ea51a6fc15882253d819',
   jsonb_build_array(jsonb_build_array($old$62037f1943362f74ae3a1d20573084e5865ada68d53ce94e8d2d8f62ede63a1a$old$,$new$59b1a68a5b3b709f75134bf7210ca3463d2f2707387dd8057bd32b2876eda992$new$))),
  ('authority_metadata_service_account_access_label_ready_v1()','8079ed3646f68d02bbba35de6e3e2820d678f595a08412e7ef44aaab448dfbb3','b588e4a05376901dca080da1c6ba14876480d519988fab4e1880a00e888816f6',
   jsonb_build_array(jsonb_build_array($old$62037f1943362f74ae3a1d20573084e5865ada68d53ce94e8d2d8f62ede63a1a$old$,$new$59b1a68a5b3b709f75134bf7210ca3463d2f2707387dd8057bd32b2876eda992$new$),
   jsonb_build_array($old$72b777a8a8c71c93af3929c5c2ccac7b44235045d48bd2afd0c232f4890c9bc0$old$,$new$9378e0872d22fc72fb5238943642268727cbcb0fb8e8ea51a6fc15882253d819$new$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','59b21efe256cdd6b862abab4a10a96a6ff5228629eff7f84f137fb995af308a9','c03f505782395a94d2bec3fabb90b5f04e4469fa7c774addf84176e4689535a3',
   jsonb_build_array(jsonb_build_array($old$72b777a8a8c71c93af3929c5c2ccac7b44235045d48bd2afd0c232f4890c9bc0$old$,$new$9378e0872d22fc72fb5238943642268727cbcb0fb8e8ea51a6fc15882253d819$new$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','1890272d064d2d78bc4a9cdb5dfd557fa2fc07d40862352e77a9d072ffe9595c','73c319b60bec50daa6a8a4bdf7c7eab770dfcda203a8222cb3ec6b47bd14c6da',
   jsonb_build_array(jsonb_build_array($old$59b21efe256cdd6b862abab4a10a96a6ff5228629eff7f84f137fb995af308a9$old$,$new$c03f505782395a94d2bec3fabb90b5f04e4469fa7c774addf84176e4689535a3$new$)))
 ) AS changes(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
   OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'unexpected prior body for %',fn USING ERRCODE='55000';END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   needle:=edit->>0;
   IF octet_length(after_body)-octet_length(replace(after_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'ambiguous authority registry edit for %',fn USING ERRCODE='55000';END IF;
   after_body:=replace(after_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'unexpected authority registry replacement for %',fn USING ERRCODE='55000';END IF;
  EXECUTE replace(definition,before_body,after_body);
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn) IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'unexpected installed authority registry body for %',fn USING ERRCODE='55000';END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'service account apply source changed the authority registry unexpectedly' USING ERRCODE='55000';END IF;
END;
$registry$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registry$
DECLARE
 item record;edit jsonb;fn regprocedure;before_body text;after_body text;definition text;needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'service account apply source requires an intact authority program' USING ERRCODE='55000';END IF;
 FOR item IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','73c319b60bec50daa6a8a4bdf7c7eab770dfcda203a8222cb3ec6b47bd14c6da','1890272d064d2d78bc4a9cdb5dfd557fa2fc07d40862352e77a9d072ffe9595c',
   jsonb_build_array(jsonb_build_array($old$c03f505782395a94d2bec3fabb90b5f04e4469fa7c774addf84176e4689535a3$old$,$new$59b21efe256cdd6b862abab4a10a96a6ff5228629eff7f84f137fb995af308a9$new$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','c03f505782395a94d2bec3fabb90b5f04e4469fa7c774addf84176e4689535a3','59b21efe256cdd6b862abab4a10a96a6ff5228629eff7f84f137fb995af308a9',
   jsonb_build_array(jsonb_build_array($old$9378e0872d22fc72fb5238943642268727cbcb0fb8e8ea51a6fc15882253d819$old$,$new$72b777a8a8c71c93af3929c5c2ccac7b44235045d48bd2afd0c232f4890c9bc0$new$))),
  ('authority_metadata_service_account_access_label_ready_v1()','b588e4a05376901dca080da1c6ba14876480d519988fab4e1880a00e888816f6','8079ed3646f68d02bbba35de6e3e2820d678f595a08412e7ef44aaab448dfbb3',
   jsonb_build_array(jsonb_build_array($old$9378e0872d22fc72fb5238943642268727cbcb0fb8e8ea51a6fc15882253d819$old$,$new$72b777a8a8c71c93af3929c5c2ccac7b44235045d48bd2afd0c232f4890c9bc0$new$),
   jsonb_build_array($old$59b1a68a5b3b709f75134bf7210ca3463d2f2707387dd8057bd32b2876eda992$old$,$new$62037f1943362f74ae3a1d20573084e5865ada68d53ce94e8d2d8f62ede63a1a$new$))),
  ('_authority_full_contract_storage_v3()','9378e0872d22fc72fb5238943642268727cbcb0fb8e8ea51a6fc15882253d819','72b777a8a8c71c93af3929c5c2ccac7b44235045d48bd2afd0c232f4890c9bc0',
   jsonb_build_array(jsonb_build_array($old$59b1a68a5b3b709f75134bf7210ca3463d2f2707387dd8057bd32b2876eda992$old$,$new$62037f1943362f74ae3a1d20573084e5865ada68d53ce94e8d2d8f62ede63a1a$new$))),
  ('_authority_crud_storage_v3()','59b1a68a5b3b709f75134bf7210ca3463d2f2707387dd8057bd32b2876eda992','62037f1943362f74ae3a1d20573084e5865ada68d53ce94e8d2d8f62ede63a1a',
   jsonb_build_array(jsonb_build_array($old$bd3427b30ee46ce240a56790d5e5e9b1f2d112389b16854634851639d92e276a$old$,$new$866552ed304b028241b3cf523869fa39104810a924ccb14661684689b76a95f5$new$),
   jsonb_build_array($old$  ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','jsonb',18,ARRAY['p_mutation','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads']),
  ('authority_sa_state_restore_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','jsonb',18,ARRAY['p_target','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads']),$old$,$new$  ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','jsonb',18,ARRAY['p_mutation','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads']),$new$),
   jsonb_build_array($old$ ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','bccb6bbf25a1e15c5da8bc5e385bf26bc33c42dcca7469ac6098d245b9fb8871',true,'v',true,'export'),
 ('authority_sa_state_restore_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','70490e649c2ad8c7338c72e46964f0bb9108926c25612e6ac36247983aac5426',true,'v',true,'export'),$old$,$new$ ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','bccb6bbf25a1e15c5da8bc5e385bf26bc33c42dcca7469ac6098d245b9fb8871',true,'v',true,'export'),$new$),
   jsonb_build_array($old$041ba309cb4e7d7e468984c7184103fbaaa49f553249fbfbfe27d052f31b2095$old$,$new$9ca91aef7009c295cfc9601e1a19301177318a1001b1923b8c0a5b85746d2a8c$new$))),
  ('authority_protocol_grant_runtime(regrole)','041ba309cb4e7d7e468984c7184103fbaaa49f553249fbfbfe27d052f31b2095','9ca91aef7009c295cfc9601e1a19301177318a1001b1923b8c0a5b85746d2a8c',
   jsonb_build_array(jsonb_build_array($old$  'authority_sa_state_preflight_v4(text,boolean,text)',
  'authority_sa_state_restore_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)',$old$,$new$  'authority_sa_state_preflight_v4(text,boolean,text)',$new$))),
  ('_authority_sa_state_preflight_body_v4(text,boolean,text)','bd3427b30ee46ce240a56790d5e5e9b1f2d112389b16854634851639d92e276a','866552ed304b028241b3cf523869fa39104810a924ccb14661684689b76a95f5',
   jsonb_build_array(jsonb_build_array($old$ IF proof->>'kind' IS DISTINCT FROM 'resource'
 OR p_id IS NULL OR p_id='' OR p_enabled IS NULL OR p_audit IS NULL OR p_audit='' OR length(p_audit)>64
 OR NOT coalesce(
  (proof->>'writer_contract'='2' AND proof->>'purpose'='decision')
  OR (proof->>'writer_contract'='1' AND proof->>'purpose'='participant'
   AND proof->>'consumer_abi'='2' AND proof->>'consumer_profile'='full'
   AND proof->>'consumer_finalized'='true' AND proof->>'mode' IN ('accounts','global')
   AND pg_trigger_depth()=0),false) THEN
  RAISE EXCEPTION 'service account state preflight requires signed resource entry' USING ERRCODE='42501';
 END IF;
 -- The signed entry holds protocol, identity and contract rows through commit.
 -- Its coordinator barriers also pin the handoff checked at participant entry.
 IF proof->>'writer_contract'='1' AND NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract
  WHERE singleton AND required_contract=1 AND staged_contract=1) THEN
  RAISE EXCEPTION 'service account state staged contract unavailable' USING ERRCODE='P1036';
 END IF;$old$,$new$ IF proof IS NULL OR proof->>'writer_contract' IS DISTINCT FROM '2'
 OR proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'kind' IS DISTINCT FROM 'resource'
 OR p_id IS NULL OR p_id='' OR p_enabled IS NULL OR p_audit IS NULL OR p_audit='' OR length(p_audit)>64 THEN
  RAISE EXCEPTION 'service account state preflight requires full decision entry' USING ERRCODE='42501';
 END IF;$new$)))
 ) AS changes(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
   OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'unexpected prior body for %',fn USING ERRCODE='55000';END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   needle:=edit->>0;
   IF octet_length(after_body)-octet_length(replace(after_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'ambiguous authority registry edit for %',fn USING ERRCODE='55000';END IF;
   after_body:=replace(after_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'unexpected authority registry replacement for %',fn USING ERRCODE='55000';END IF;
  EXECUTE replace(definition,before_body,after_body);
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn) IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'unexpected installed authority registry body for %',fn USING ERRCODE='55000';END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'service account apply source changed the authority registry unexpectedly' USING ERRCODE='55000';END IF;
END;
$registry$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_sa_state_restore_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer);
