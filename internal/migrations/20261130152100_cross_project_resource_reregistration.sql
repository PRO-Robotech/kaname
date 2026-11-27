-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The signed ordinary writer can prove a withdrawn, movable project mirror.
-- Hold the private custody at capture and require that same row before apply.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registration$
DECLARE patch record; edit jsonb; fn regprocedure; previous text; definition text; current_body text; needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource re-registration requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR patch IN SELECT * FROM (VALUES
  ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
   '06d9361d93ddb4242737ce1837f6da2711d49063c51ecb936f9c433b94dafdec',
   'a0da2d08f06b80390ef5f977f49d6964a61d6eb5367f6d9823599d6dd0a77662',
   jsonb_build_array(jsonb_build_array($before$ ordinary boolean;ordinary_enrolled boolean;ordinary_neutral boolean;$before$,$after$ ordinary boolean;ordinary_enrolled boolean;ordinary_neutral boolean;
 custody jsonb;old_scope jsonb;destination_scope jsonb;incoming_version timestamptz;$after$),
    jsonb_build_array($before$ -- First FULL project registration requires the dedicated certificate
 -- even for an empty protected map. Withdrawal retains the canonical scope
 -- and tuple retirement. A newer registration with both rows can continue
 -- to ordinary classification, where recreating the mirror requires Grant.
 IF proof->>'writer_contract'='2' AND action_value=1
  AND certificate->>'module'<>'iam' AND certificate#>>'{tuple,Relation}'='project'
  AND split_part(certificate#>>'{tuple,User}',':',1)='project'
  AND sources#>'{before,mirror}'='null'::jsonb AND program->'changed'='true'::jsonb
  AND NOT (certificate ? 'initial_access_labels')
  AND (
   certificate->'versionless'='false'::jsonb AND program->'physical_applied'='true'::jsonb
   AND certificate#>>'{command,source_version}' NOT IN ('infinity','-infinity')
   AND EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,scopes}') AS saved(scope_row)
    JOIN jsonb_array_elements(certificate->'new_scopes') AS derived(new_scope)
     ON (scope_row->>'project_id',scope_row->>'account_id')=(new_scope->>'ProjectID',new_scope->>'AccountID')
    WHERE new_scope->'Registered'='true'::jsonb
     AND 'project:'||(scope_row->>'project_id')=certificate#>>'{tuple,User}'
   )
   AND EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,retirements}') AS retired(retirement_row)
    WHERE retirement_row->>'relation'='project'
     AND retirement_row->>'subject'=certificate#>>'{tuple,User}'
     AND kaname._authority_resource_registration_version_v2(certificate#>>'{command,source_version}')
      > kaname._authority_resource_registration_version_v2(retirement_row->>'delete_through')
   )
  ) IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'initial resource registration requires an enrolled Grant decision'
   USING ERRCODE='42501',CONSTRAINT='resource_registration_initial_grant_required';
 END IF;
$before$,$after$ -- A FULL request without the first-registration certificate may restore its
 -- signed scope or prove an exact withdrawal from a different project.
 -- Both the FULL routing probe and the enrolled ordinary writer can hold
 -- the receipt. Gen1 uses the enrolled seat but has no FULL first gate.
 IF (proof->>'writer_contract'='2' OR ordinary_enrolled)
  AND action_value=1 AND certificate->>'module'<>'iam'
  AND certificate#>>'{tuple,Relation}'='project'
  AND split_part(certificate#>>'{tuple,User}',':',1)='project'
  AND sources#>'{before,mirror}'='null'::jsonb AND program->'changed'='true'::jsonb
  AND NOT (certificate ? 'initial_access_labels')
  AND (
   certificate->'versionless'='false'::jsonb AND program->'physical_applied'='true'::jsonb
   AND certificate#>>'{command,source_version}' NOT IN ('infinity','-infinity')
   AND EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,scopes}') AS saved(scope_row)
    JOIN jsonb_array_elements(certificate->'new_scopes') AS derived(new_scope)
     ON (scope_row->>'project_id',scope_row->>'account_id')=(new_scope->>'ProjectID',new_scope->>'AccountID')
    WHERE new_scope->'Registered'='true'::jsonb
     AND 'project:'||(scope_row->>'project_id')=certificate#>>'{tuple,User}'
   )
   AND EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,retirements}') AS retired(retirement_row)
    WHERE retirement_row->>'relation'='project'
     AND retirement_row->>'subject'=certificate#>>'{tuple,User}'
     AND kaname._authority_resource_registration_version_v2(certificate#>>'{command,source_version}')
      > kaname._authority_resource_registration_version_v2(retirement_row->>'delete_through')
   )
  ) IS DISTINCT FROM true THEN
  old_scope:=sources#>'{before,scopes,0}';
  destination_scope:=certificate#>'{new_scopes,0}';
  incoming_version:=kaname._authority_resource_registration_version_v2(certificate#>>'{command,source_version}');
  IF certificate->'versionless'='false'::jsonb AND program->'physical_applied'='true'::jsonb
   AND certificate#>'{catalog,live}'='true'::jsonb
   AND certificate#>'{catalog,permanent_project}'='false'::jsonb
   AND certificate#>'{catalog,project_bindings_held}'='false'::jsonb AND isfinite(incoming_version)
   AND sources#>'{before,binding}'='null'::jsonb AND program->'binding'='null'::jsonb
   AND sources#>'{before,edges}'='[]'::jsonb
   AND jsonb_array_length(sources#>'{before,scopes}')=1 AND jsonb_array_length(certificate->'new_scopes')=1
   AND destination_scope->'Registered'='true'::jsonb
   AND coalesce(old_scope->>'project_id','')<>'' AND coalesce(old_scope->>'account_id','')<>''
   AND coalesce(destination_scope->>'ProjectID','')<>'' AND coalesce(destination_scope->>'AccountID','')<>''
   AND destination_scope->>'ProjectID'<>old_scope->>'project_id'
   AND 'project:'||(destination_scope->>'ProjectID')=certificate#>>'{tuple,User}'
   AND coalesce(program#>>'{mirror,parent_project_id}','') IN ('',destination_scope->>'ProjectID')
   AND coalesce(program#>>'{mirror,parent_account_id}','') IN ('',destination_scope->>'AccountID')
   AND NOT EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,facts}') AS prior(fact)
    WHERE fact->>'relation' IN ('project','parent')
     OR (fact->>'relation'='account' AND fact->>'subject'='account:'||(old_scope->>'account_id')
         AND destination_scope->>'AccountID'<>old_scope->>'account_id')
   )
   AND NOT EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,receipts}') AS prior(receipt)
    WHERE receipt->'active'='true'::jsonb AND receipt->'scopes' @> jsonb_build_array(
     jsonb_build_object('ProjectID',old_scope->>'project_id','AccountID',old_scope->>'account_id'))
   )
   AND NOT EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,pointers}') AS prior(pointer)
    WHERE pointer->'active'='true'::jsonb AND (pointer->>'subject'='project:'||(old_scope->>'project_id')
     OR (pointer->>'subject'='account:'||(old_scope->>'account_id') AND destination_scope->>'AccountID'<>old_scope->>'account_id'))
   ) THEN
   IF used_rows>=p_rows OR used_reads>=p_reads THEN
    RAISE EXCEPTION 'registration custody prewait exceeds its budget' USING ERRCODE='54000';
   END IF;
   -- The required reread already holds the old scope and both retirement
   -- predicates. The primary key bounds the private read to one root row.
   SELECT to_jsonb(w) INTO custody FROM ONLY kaname.authority_resource_withdrawal_custody w
   WHERE (w.object_type,w.object_id)=(certificate->>'model_type',certificate->>'object_id')
    AND (w.project_id,w.account_id,w.catalog_type)=(old_scope->>'project_id',old_scope->>'account_id',certificate->>'object_type')
    AND incoming_version>w.delete_through
    AND EXISTS (
     SELECT FROM jsonb_array_elements(sources#>'{before,retirements}') AS prior(retirement)
     WHERE retirement->>'relation'='project' AND retirement->>'subject'='project:'||w.project_id
      AND kaname._authority_resource_registration_version_v2(retirement->>'delete_through')=w.delete_through
    )
    AND NOT EXISTS (
     SELECT FROM jsonb_array_elements(sources#>'{before,retirements}') AS prior(retirement)
     WHERE retirement->>'relation'='project' AND retirement->>'subject'=certificate#>>'{tuple,User}'
      AND kaname._authority_resource_registration_version_v2(retirement->>'delete_through')>=incoming_version
    );
   used_reads:=used_reads+1;
   IF custody IS NOT NULL THEN
    used_rows:=used_rows+1;
    sources:=sources||jsonb_build_object('withdrawal_custody',custody);
   END IF;
  END IF;
  IF custody IS NULL AND proof->>'writer_contract'='2' THEN
   RAISE EXCEPTION 'initial resource registration requires an enrolled Grant decision'
    USING ERRCODE='42501',CONSTRAINT='resource_registration_initial_grant_required';
  END IF;
 END IF;
$after$))),
  ('_authority_ordinary_registration_held_program_v1(jsonb,integer)',
   '67fb1816ae2e84a5a3b5a3d70a7d7612761f0de6ce616abad0ebe1a900e7e955',
   '1290967d886cd1eb725954d9a19b688d030d268ae37e9daf5d9b43865ee5b606',
   jsonb_build_array(jsonb_build_array($before$ IF rows_used>p_rows THEN
  RAISE EXCEPTION 'registration program read exceeds its budget' USING ERRCODE='54000';
 END IF;
 result:=$before$,$after$ IF manifest#>'{registration_sources,withdrawal_custody}' IS NOT NULL THEN
  rows_used:=rows_used+1;
 END IF;
 IF rows_used>p_rows THEN
  RAISE EXCEPTION 'registration program read exceeds its budget' USING ERRCODE='54000';
 END IF;
 result:=$after$),
    jsonb_build_array($before$  'neutral',kaname._authority_ordinary_registration_neutral_v1(before_state,program,physical));$before$,$after$  'neutral',kaname._authority_ordinary_registration_neutral_v1(before_state,program,physical));
 IF manifest#>'{registration_sources,withdrawal_custody}' IS NOT NULL THEN
  result:=result||jsonb_build_object('withdrawal_custody',manifest#>'{registration_sources,withdrawal_custody}');
 END IF;$after$))),
  ('_authority_ordinary_registration_body_v1(jsonb,timestamptz,text,integer,integer)',
   '055aa0d1c4305bc75d8fdfd1720d31e59258f9ef190ead9e24434825398e9108',
   '5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8',
   jsonb_build_array(jsonb_build_array($before$ version_value timestamptz; versionless boolean;$before$,$after$ version_value timestamptz; versionless boolean; custody jsonb;$after$),
    jsonb_build_array($before$ FOREACH field IN ARRAY ARRAY['images','fold_images','bindings','audits','reconcile','outboxes'] LOOP$before$,$after$ custody:=manifest#>'{registration_sources,withdrawal_custody}';
 IF custody IS NOT NULL THEN
  rows_used:=rows_used+1; reads_used:=reads_used+1;
  IF rows_used>p_rows OR reads_used>p_reads THEN
   RAISE EXCEPTION 'registration custody application exceeds its budget' USING ERRCODE='54000';
  END IF;
  -- The old scope lock still protects the row read at prewait. Verify it
  -- before the first write; the exact scope_clear consumes it through the FK.
  IF versionless OR NOT isfinite(version_value) OR NOT EXISTS (
   SELECT FROM ONLY kaname.authority_resource_withdrawal_custody w
   WHERE (w.object_type,w.object_id,w.catalog_type)=(model,identifier,dotted)
    AND 'project:'||w.project_id<>subject_value AND version_value>w.delete_through
    AND to_jsonb(w)=custody
  ) THEN
   RAISE EXCEPTION 'registration withdrawal custody changed' USING ERRCODE='42501';
  END IF;
 END IF;
 FOREACH field IN ARRAY ARRAY['images','fold_images','bindings','audits','reconcile','outboxes'] LOOP$after$))),
  ('_authority_crud_storage_v3()',
   'ff690cbe77ae10a13e5250c5a97d17235157a51ee331bbd26967e89da39d722b',
   '1fd491e182b1d5fc14ef437d5a68e118cb1260e2695287c42437457301b3a4ce',
   jsonb_build_array(jsonb_build_array($before$06d9361d93ddb4242737ce1837f6da2711d49063c51ecb936f9c433b94dafdec$before$,$after$a0da2d08f06b80390ef5f977f49d6964a61d6eb5367f6d9823599d6dd0a77662$after$),
    jsonb_build_array($before$67fb1816ae2e84a5a3b5a3d70a7d7612761f0de6ce616abad0ebe1a900e7e955$before$,$after$1290967d886cd1eb725954d9a19b688d030d268ae37e9daf5d9b43865ee5b606$after$),
    jsonb_build_array($before$055aa0d1c4305bc75d8fdfd1720d31e59258f9ef190ead9e24434825398e9108$before$,$after$5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8$after$))),
  ('_authority_full_contract_storage_v3()',
   '1926fe6805faca7537bc35336600c5fa034cf3d51437aba2304e6df4cdf6809b',
   'efa86ff89e8f11ccb6a7174c28df0026657d1f66cbaf6392d4ea71f5563fb5e3',
   jsonb_build_array(jsonb_build_array($before$ff690cbe77ae10a13e5250c5a97d17235157a51ee331bbd26967e89da39d722b$before$,$after$1fd491e182b1d5fc14ef437d5a68e118cb1260e2695287c42437457301b3a4ce$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   'baf79df7955e01ea759d8887ff0c5e6c759dc9546e12de7808bb4b355c7a676c',
   'd06b92fd7c68c022164c1c24e4102a1ace68c39b58b9c356748a4ff2f8a7ae71',
   jsonb_build_array(jsonb_build_array($before$ff690cbe77ae10a13e5250c5a97d17235157a51ee331bbd26967e89da39d722b$before$,$after$1fd491e182b1d5fc14ef437d5a68e118cb1260e2695287c42437457301b3a4ce$after$),
    jsonb_build_array($before$1926fe6805faca7537bc35336600c5fa034cf3d51437aba2304e6df4cdf6809b$before$,$after$efa86ff89e8f11ccb6a7174c28df0026657d1f66cbaf6392d4ea71f5563fb5e3$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   '8f6d66611fe2f42e7c6489a10dfdf554f3f21b06a5b7127571007784d5661b9c',
   '869f9de920216746ac450e7f5f8a21f9f720232bd326896da86d08f47e405924',
   jsonb_build_array(jsonb_build_array($before$1926fe6805faca7537bc35336600c5fa034cf3d51437aba2304e6df4cdf6809b$before$,$after$efa86ff89e8f11ccb6a7174c28df0026657d1f66cbaf6392d4ea71f5563fb5e3$after$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
   'a11b5ed9b325b87b7cf117fb61d6ccfad9fef112f666f65d9c3933745cd95421',
   '594fc76ef1808a249b2814f86a1e608cfe7371da559b549109677b8bbc1a9b47',
   jsonb_build_array(jsonb_build_array($before$8f6d66611fe2f42e7c6489a10dfdf554f3f21b06a5b7127571007784d5661b9c$before$,$after$869f9de920216746ac450e7f5f8a21f9f720232bd326896da86d08f47e405924$after$)))
 ) AS rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'resource re-registration predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'resource re-registration edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'resource re-registration replacement differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'resource re-registration installed body differs for %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource re-registration FULL storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$registration$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registration$
DECLARE patch record; edit jsonb; fn regprocedure; previous text; definition text; current_body text; needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource re-registration requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR patch IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
   '594fc76ef1808a249b2814f86a1e608cfe7371da559b549109677b8bbc1a9b47',
   'a11b5ed9b325b87b7cf117fb61d6ccfad9fef112f666f65d9c3933745cd95421',
   jsonb_build_array(jsonb_build_array($before$869f9de920216746ac450e7f5f8a21f9f720232bd326896da86d08f47e405924$before$,$after$8f6d66611fe2f42e7c6489a10dfdf554f3f21b06a5b7127571007784d5661b9c$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   '869f9de920216746ac450e7f5f8a21f9f720232bd326896da86d08f47e405924',
   '8f6d66611fe2f42e7c6489a10dfdf554f3f21b06a5b7127571007784d5661b9c',
   jsonb_build_array(jsonb_build_array($before$efa86ff89e8f11ccb6a7174c28df0026657d1f66cbaf6392d4ea71f5563fb5e3$before$,$after$1926fe6805faca7537bc35336600c5fa034cf3d51437aba2304e6df4cdf6809b$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   'd06b92fd7c68c022164c1c24e4102a1ace68c39b58b9c356748a4ff2f8a7ae71',
   'baf79df7955e01ea759d8887ff0c5e6c759dc9546e12de7808bb4b355c7a676c',
   jsonb_build_array(jsonb_build_array($before$efa86ff89e8f11ccb6a7174c28df0026657d1f66cbaf6392d4ea71f5563fb5e3$before$,$after$1926fe6805faca7537bc35336600c5fa034cf3d51437aba2304e6df4cdf6809b$after$),
    jsonb_build_array($before$1fd491e182b1d5fc14ef437d5a68e118cb1260e2695287c42437457301b3a4ce$before$,$after$ff690cbe77ae10a13e5250c5a97d17235157a51ee331bbd26967e89da39d722b$after$))),
  ('_authority_full_contract_storage_v3()',
   'efa86ff89e8f11ccb6a7174c28df0026657d1f66cbaf6392d4ea71f5563fb5e3',
   '1926fe6805faca7537bc35336600c5fa034cf3d51437aba2304e6df4cdf6809b',
   jsonb_build_array(jsonb_build_array($before$1fd491e182b1d5fc14ef437d5a68e118cb1260e2695287c42437457301b3a4ce$before$,$after$ff690cbe77ae10a13e5250c5a97d17235157a51ee331bbd26967e89da39d722b$after$))),
  ('_authority_crud_storage_v3()',
   '1fd491e182b1d5fc14ef437d5a68e118cb1260e2695287c42437457301b3a4ce',
   'ff690cbe77ae10a13e5250c5a97d17235157a51ee331bbd26967e89da39d722b',
   jsonb_build_array(jsonb_build_array($before$5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8$before$,$after$055aa0d1c4305bc75d8fdfd1720d31e59258f9ef190ead9e24434825398e9108$after$),
    jsonb_build_array($before$1290967d886cd1eb725954d9a19b688d030d268ae37e9daf5d9b43865ee5b606$before$,$after$67fb1816ae2e84a5a3b5a3d70a7d7612761f0de6ce616abad0ebe1a900e7e955$after$),
    jsonb_build_array($before$a0da2d08f06b80390ef5f977f49d6964a61d6eb5367f6d9823599d6dd0a77662$before$,$after$06d9361d93ddb4242737ce1837f6da2711d49063c51ecb936f9c433b94dafdec$after$))),
  ('_authority_ordinary_registration_body_v1(jsonb,timestamptz,text,integer,integer)',
   '5ddcb4e2113b8485261005d6e7e9942ccd7fd65bd0a179dd92e736f2323761a8',
   '055aa0d1c4305bc75d8fdfd1720d31e59258f9ef190ead9e24434825398e9108',
   jsonb_build_array(jsonb_build_array($before$ custody:=manifest#>'{registration_sources,withdrawal_custody}';
 IF custody IS NOT NULL THEN
  rows_used:=rows_used+1; reads_used:=reads_used+1;
  IF rows_used>p_rows OR reads_used>p_reads THEN
   RAISE EXCEPTION 'registration custody application exceeds its budget' USING ERRCODE='54000';
  END IF;
  -- The old scope lock still protects the row read at prewait. Verify it
  -- before the first write; the exact scope_clear consumes it through the FK.
  IF versionless OR NOT isfinite(version_value) OR NOT EXISTS (
   SELECT FROM ONLY kaname.authority_resource_withdrawal_custody w
   WHERE (w.object_type,w.object_id,w.catalog_type)=(model,identifier,dotted)
    AND 'project:'||w.project_id<>subject_value AND version_value>w.delete_through
    AND to_jsonb(w)=custody
  ) THEN
   RAISE EXCEPTION 'registration withdrawal custody changed' USING ERRCODE='42501';
  END IF;
 END IF;
 FOREACH field IN ARRAY ARRAY['images','fold_images','bindings','audits','reconcile','outboxes'] LOOP$before$,$after$ FOREACH field IN ARRAY ARRAY['images','fold_images','bindings','audits','reconcile','outboxes'] LOOP$after$),
    jsonb_build_array($before$ version_value timestamptz; versionless boolean; custody jsonb;$before$,$after$ version_value timestamptz; versionless boolean;$after$))),
  ('_authority_ordinary_registration_held_program_v1(jsonb,integer)',
   '1290967d886cd1eb725954d9a19b688d030d268ae37e9daf5d9b43865ee5b606',
   '67fb1816ae2e84a5a3b5a3d70a7d7612761f0de6ce616abad0ebe1a900e7e955',
   jsonb_build_array(jsonb_build_array($before$  'neutral',kaname._authority_ordinary_registration_neutral_v1(before_state,program,physical));
 IF manifest#>'{registration_sources,withdrawal_custody}' IS NOT NULL THEN
  result:=result||jsonb_build_object('withdrawal_custody',manifest#>'{registration_sources,withdrawal_custody}');
 END IF;$before$,$after$  'neutral',kaname._authority_ordinary_registration_neutral_v1(before_state,program,physical));$after$),
    jsonb_build_array($before$ IF manifest#>'{registration_sources,withdrawal_custody}' IS NOT NULL THEN
  rows_used:=rows_used+1;
 END IF;
 IF rows_used>p_rows THEN
  RAISE EXCEPTION 'registration program read exceeds its budget' USING ERRCODE='54000';
 END IF;
 result:=$before$,$after$ IF rows_used>p_rows THEN
  RAISE EXCEPTION 'registration program read exceeds its budget' USING ERRCODE='54000';
 END IF;
 result:=$after$))),
  ('_authority_resource_registration_direct_prepare_v2(jsonb,integer,integer)',
   'a0da2d08f06b80390ef5f977f49d6964a61d6eb5367f6d9823599d6dd0a77662',
   '06d9361d93ddb4242737ce1837f6da2711d49063c51ecb936f9c433b94dafdec',
   jsonb_build_array(jsonb_build_array($before$ -- A FULL request without the first-registration certificate may restore its
 -- signed scope or prove an exact withdrawal from a different project.
 -- Both the FULL routing probe and the enrolled ordinary writer can hold
 -- the receipt. Gen1 uses the enrolled seat but has no FULL first gate.
 IF (proof->>'writer_contract'='2' OR ordinary_enrolled)
  AND action_value=1 AND certificate->>'module'<>'iam'
  AND certificate#>>'{tuple,Relation}'='project'
  AND split_part(certificate#>>'{tuple,User}',':',1)='project'
  AND sources#>'{before,mirror}'='null'::jsonb AND program->'changed'='true'::jsonb
  AND NOT (certificate ? 'initial_access_labels')
  AND (
   certificate->'versionless'='false'::jsonb AND program->'physical_applied'='true'::jsonb
   AND certificate#>>'{command,source_version}' NOT IN ('infinity','-infinity')
   AND EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,scopes}') AS saved(scope_row)
    JOIN jsonb_array_elements(certificate->'new_scopes') AS derived(new_scope)
     ON (scope_row->>'project_id',scope_row->>'account_id')=(new_scope->>'ProjectID',new_scope->>'AccountID')
    WHERE new_scope->'Registered'='true'::jsonb
     AND 'project:'||(scope_row->>'project_id')=certificate#>>'{tuple,User}'
   )
   AND EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,retirements}') AS retired(retirement_row)
    WHERE retirement_row->>'relation'='project'
     AND retirement_row->>'subject'=certificate#>>'{tuple,User}'
     AND kaname._authority_resource_registration_version_v2(certificate#>>'{command,source_version}')
      > kaname._authority_resource_registration_version_v2(retirement_row->>'delete_through')
   )
  ) IS DISTINCT FROM true THEN
  old_scope:=sources#>'{before,scopes,0}';
  destination_scope:=certificate#>'{new_scopes,0}';
  incoming_version:=kaname._authority_resource_registration_version_v2(certificate#>>'{command,source_version}');
  IF certificate->'versionless'='false'::jsonb AND program->'physical_applied'='true'::jsonb
   AND certificate#>'{catalog,live}'='true'::jsonb
   AND certificate#>'{catalog,permanent_project}'='false'::jsonb
   AND certificate#>'{catalog,project_bindings_held}'='false'::jsonb AND isfinite(incoming_version)
   AND sources#>'{before,binding}'='null'::jsonb AND program->'binding'='null'::jsonb
   AND sources#>'{before,edges}'='[]'::jsonb
   AND jsonb_array_length(sources#>'{before,scopes}')=1 AND jsonb_array_length(certificate->'new_scopes')=1
   AND destination_scope->'Registered'='true'::jsonb
   AND coalesce(old_scope->>'project_id','')<>'' AND coalesce(old_scope->>'account_id','')<>''
   AND coalesce(destination_scope->>'ProjectID','')<>'' AND coalesce(destination_scope->>'AccountID','')<>''
   AND destination_scope->>'ProjectID'<>old_scope->>'project_id'
   AND 'project:'||(destination_scope->>'ProjectID')=certificate#>>'{tuple,User}'
   AND coalesce(program#>>'{mirror,parent_project_id}','') IN ('',destination_scope->>'ProjectID')
   AND coalesce(program#>>'{mirror,parent_account_id}','') IN ('',destination_scope->>'AccountID')
   AND NOT EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,facts}') AS prior(fact)
    WHERE fact->>'relation' IN ('project','parent')
     OR (fact->>'relation'='account' AND fact->>'subject'='account:'||(old_scope->>'account_id')
         AND destination_scope->>'AccountID'<>old_scope->>'account_id')
   )
   AND NOT EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,receipts}') AS prior(receipt)
    WHERE receipt->'active'='true'::jsonb AND receipt->'scopes' @> jsonb_build_array(
     jsonb_build_object('ProjectID',old_scope->>'project_id','AccountID',old_scope->>'account_id'))
   )
   AND NOT EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,pointers}') AS prior(pointer)
    WHERE pointer->'active'='true'::jsonb AND (pointer->>'subject'='project:'||(old_scope->>'project_id')
     OR (pointer->>'subject'='account:'||(old_scope->>'account_id') AND destination_scope->>'AccountID'<>old_scope->>'account_id'))
   ) THEN
   IF used_rows>=p_rows OR used_reads>=p_reads THEN
    RAISE EXCEPTION 'registration custody prewait exceeds its budget' USING ERRCODE='54000';
   END IF;
   -- The required reread already holds the old scope and both retirement
   -- predicates. The primary key bounds the private read to one root row.
   SELECT to_jsonb(w) INTO custody FROM ONLY kaname.authority_resource_withdrawal_custody w
   WHERE (w.object_type,w.object_id)=(certificate->>'model_type',certificate->>'object_id')
    AND (w.project_id,w.account_id,w.catalog_type)=(old_scope->>'project_id',old_scope->>'account_id',certificate->>'object_type')
    AND incoming_version>w.delete_through
    AND EXISTS (
     SELECT FROM jsonb_array_elements(sources#>'{before,retirements}') AS prior(retirement)
     WHERE retirement->>'relation'='project' AND retirement->>'subject'='project:'||w.project_id
      AND kaname._authority_resource_registration_version_v2(retirement->>'delete_through')=w.delete_through
    )
    AND NOT EXISTS (
     SELECT FROM jsonb_array_elements(sources#>'{before,retirements}') AS prior(retirement)
     WHERE retirement->>'relation'='project' AND retirement->>'subject'=certificate#>>'{tuple,User}'
      AND kaname._authority_resource_registration_version_v2(retirement->>'delete_through')>=incoming_version
    );
   used_reads:=used_reads+1;
   IF custody IS NOT NULL THEN
    used_rows:=used_rows+1;
    sources:=sources||jsonb_build_object('withdrawal_custody',custody);
   END IF;
  END IF;
  IF custody IS NULL AND proof->>'writer_contract'='2' THEN
   RAISE EXCEPTION 'initial resource registration requires an enrolled Grant decision'
    USING ERRCODE='42501',CONSTRAINT='resource_registration_initial_grant_required';
  END IF;
 END IF;
$before$,$after$ -- First FULL project registration requires the dedicated certificate
 -- even for an empty protected map. Withdrawal retains the canonical scope
 -- and tuple retirement. A newer registration with both rows can continue
 -- to ordinary classification, where recreating the mirror requires Grant.
 IF proof->>'writer_contract'='2' AND action_value=1
  AND certificate->>'module'<>'iam' AND certificate#>>'{tuple,Relation}'='project'
  AND split_part(certificate#>>'{tuple,User}',':',1)='project'
  AND sources#>'{before,mirror}'='null'::jsonb AND program->'changed'='true'::jsonb
  AND NOT (certificate ? 'initial_access_labels')
  AND (
   certificate->'versionless'='false'::jsonb AND program->'physical_applied'='true'::jsonb
   AND certificate#>>'{command,source_version}' NOT IN ('infinity','-infinity')
   AND EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,scopes}') AS saved(scope_row)
    JOIN jsonb_array_elements(certificate->'new_scopes') AS derived(new_scope)
     ON (scope_row->>'project_id',scope_row->>'account_id')=(new_scope->>'ProjectID',new_scope->>'AccountID')
    WHERE new_scope->'Registered'='true'::jsonb
     AND 'project:'||(scope_row->>'project_id')=certificate#>>'{tuple,User}'
   )
   AND EXISTS (
    SELECT FROM jsonb_array_elements(sources#>'{before,retirements}') AS retired(retirement_row)
    WHERE retirement_row->>'relation'='project'
     AND retirement_row->>'subject'=certificate#>>'{tuple,User}'
     AND kaname._authority_resource_registration_version_v2(certificate#>>'{command,source_version}')
      > kaname._authority_resource_registration_version_v2(retirement_row->>'delete_through')
   )
  ) IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'initial resource registration requires an enrolled Grant decision'
   USING ERRCODE='42501',CONSTRAINT='resource_registration_initial_grant_required';
 END IF;
$after$),
    jsonb_build_array($before$ ordinary boolean;ordinary_enrolled boolean;ordinary_neutral boolean;
 custody jsonb;old_scope jsonb;destination_scope jsonb;incoming_version timestamptz;$before$,$after$ ordinary boolean;ordinary_enrolled boolean;ordinary_neutral boolean;$after$)))
 ) AS rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'resource re-registration predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'resource re-registration edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'resource re-registration replacement differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'resource re-registration installed body differs for %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource re-registration FULL storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$registration$;
-- +goose StatementEnd
