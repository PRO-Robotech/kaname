-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- #1043: avoid serializing the complete held resource manifest for selector
-- callbacks. Every callback still reads and validates fresh owner-private state.

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
-- Fixed read modes share the attestation, ownership, live witness and final clock checks.
-- full returns the original JSONB row. grant_pending always uses this mode for enrollment.
-- selector_statement returns write shape/count and only the current selector's operations.
-- selector_write returns raw writes, a small matcher header and the current program length.
-- required returns write shape/count and the one requested obligation.
-- Narrow projections apply to body-stage native resource withdrawals. Other intents use full.
CREATE FUNCTION kaname._authority_resource_manifest_projection_v1(IN p_mode text, IN p_ordinal integer,
 OUT selected_mode text, OUT header jsonb, OUT state text,
 OUT writes_type text, OUT writes_count integer, OUT writes jsonb,
 OUT statement_claimed boolean, OUT statement_operations jsonb,
 OUT command_count integer, OUT invalid_commands jsonb, OUT required_field jsonb) RETURNS record
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE proof jsonb; frame record; storage oid; relation_missing boolean; advisory_missing boolean;
 current_commands jsonb;
BEGIN
 proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'resource'
 OR proof->>'purpose' IS DISTINCT FROM 'participant'
 OR coalesce(proof->>'consumer_profile','') NOT IN ('resource_pending','resource_source_pending')
 OR proof->>'consumer_abi' IS DISTINCT FROM '2' THEN
  RAISE EXCEPTION 'resource private admission required' USING ERRCODE='42501';
 END IF;
 storage:=to_regclass('pg_temp.kaname_authority_resource_manifest');
 IF storage IS NULL OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c
  WHERE c.oid=storage AND c.relowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
  AND c.relpersistence='t' AND c.relkind='r') THEN
  RAISE EXCEPTION 'resource private manifest missing' USING ERRCODE='42501';
 END IF;
 IF p_mode IS NULL OR p_mode NOT IN ('full','selector_statement','selector_write','required') THEN
  RAISE EXCEPTION 'resource manifest projection mode invalid' USING ERRCODE='42501';
 END IF;
 SELECT m.abi,m.backend,m.transaction_id,m.invoker_oid,m.nonce,m.model_id,m.catalog_id,
        m.projector_version,m.mode,m.consumer_profile,m.accounts,m.state,m.decision_at,
        jsonb_typeof(m.intent) AS intent_type,m.held_relations,m.held_advisory,
        scope.mode AS projection,
        CASE WHEN scope.mode='full' THEN to_jsonb(m) END AS full_header,
        CASE WHEN scope.mode<>'full' THEN m.writes END AS projected_writes,
        CASE WHEN scope.mode IN ('selector_statement','selector_write') THEN m.registration_program END AS program,
        CASE WHEN scope.mode='selector_statement' THEN m.registration_program_claimed END AS claim,
        CASE WHEN scope.mode IN ('selector_statement','selector_write') THEN m.object_command END AS command,
        CASE WHEN scope.mode='selector_write' THEN jsonb_build_object(
          'object_command',m.object_command,'intent',jsonb_build_object('kind',m.intent->'kind'),
          'epoch_write_keys',m.epoch_write_keys,'epoch_share_keys',m.epoch_share_keys,
          'source_guard_write_keys',m.source_guard_write_keys,'source_guard_read_keys',m.source_guard_read_keys,
          'binding_epoch_write_scopes',m.binding_epoch_write_scopes,
          'binding_epoch_share_scopes',m.binding_epoch_share_scopes,
          'deferred_carrier_roles',m.deferred_carrier_roles) END AS write_header
 INTO STRICT frame
 FROM pg_temp.kaname_authority_resource_manifest m
 CROSS JOIN LATERAL (
  SELECT CASE WHEN p_mode<>'full' AND m.state='body'
               AND m.intent->'Action'='2'::jsonb AND NOT (m.intent ? 'kind') THEN p_mode
              ELSE 'full' END AS mode
  OFFSET 0
 ) scope;
 IF frame.abi IS DISTINCT FROM 2
 OR frame.backend IS DISTINCT FROM proof->>'backend'
 OR frame.transaction_id IS DISTINCT FROM proof->>'transaction_id'
 OR frame.invoker_oid::text IS DISTINCT FROM proof->>'invoker_oid'
 OR frame.nonce IS DISTINCT FROM proof->>'nonce'
 OR frame.model_id IS DISTINCT FROM proof->>'model_id'
 OR frame.catalog_id IS DISTINCT FROM proof->>'catalog_id'
 OR frame.projector_version IS DISTINCT FROM proof->>'projector_version'
 OR frame.mode IS DISTINCT FROM proof->>'mode'
 OR frame.consumer_profile IS DISTINCT FROM proof->>'consumer_profile'
 OR frame.accounts IS DISTINCT FROM proof->'accounts'
 OR frame.state IS NULL OR frame.state NOT IN ('prepared','grant_pending','final','body')
 OR frame.intent_type IS DISTINCT FROM 'object'
 OR jsonb_typeof(frame.held_relations) IS DISTINCT FROM 'array'
 OR jsonb_typeof(frame.held_advisory) IS DISTINCT FROM 'array'
 OR jsonb_array_length(frame.held_relations)>256
 OR jsonb_array_length(frame.held_advisory)>4096 THEN
  RAISE EXCEPTION 'resource private manifest mismatch' USING ERRCODE='42501';
 END IF;
 -- Проверяем все серверные свидетели по свежему снимку lock manager.
 -- MATERIALIZED читает pg_locks один раз на вызов этой функции.
 WITH held AS MATERIALIZED (
  SELECT l.locktype,l.relation,l.classid,l.objid,l.objsubid,l.mode
  FROM pg_catalog.pg_locks l
  WHERE l.pid=pg_backend_pid()
   AND l.database=(SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname=current_database())
   AND l.locktype IN ('relation','advisory') AND l.granted
 ), relation_check AS MATERIALIZED (
  SELECT EXISTS(SELECT FROM jsonb_array_elements(frame.held_relations) AS w(item)
   WHERE NOT EXISTS(SELECT FROM held h WHERE h.locktype='relation'
    AND h.relation=(w.item->>'oid')::oid AND h.mode=w.item->>'mode'
    OFFSET 0)) AS missing
 )
 -- Сначала проверяем relation. OFFSET 0 сохраняет проверку каждого
 -- свидетеля до перехода к следующему по уже материализованному набору.
 SELECT r.missing,CASE WHEN r.missing THEN false ELSE
  EXISTS(SELECT FROM jsonb_array_elements(frame.held_advisory) AS w(item)
   WHERE NOT EXISTS(SELECT FROM held h WHERE h.locktype='advisory'
    AND h.classid=(w.item->>'classid')::oid AND h.objid=(w.item->>'objid')::oid
    AND h.objsubid=(w.item->>'objsubid')::smallint AND h.mode=w.item->>'mode'
    OFFSET 0))
  END INTO relation_missing,advisory_missing FROM relation_check r;
 IF relation_missing THEN
  RAISE EXCEPTION 'resource preheld relation lock missing' USING ERRCODE='42501';
 END IF;
 IF advisory_missing THEN
  RAISE EXCEPTION 'resource preheld advisory lock missing' USING ERRCODE='42501';
 END IF;
 IF frame.state IN ('grant_pending','final','body') AND (
  coalesce(to_jsonb(frame.decision_at),'null'::jsonb) IS DISTINCT FROM proof->'decision_at'
  OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
 ) THEN RAISE EXCEPTION 'resource final clock mismatch' USING ERRCODE='42501'; END IF;
 IF frame.full_header->>'state'='grant_pending' AND (
  proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
  OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR NOT coalesce(isfinite((frame.full_header->>'decision_at')::timestamptz),false)
  OR frame.full_header#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb OR (frame.full_header->'intent') ? 'kind'
  OR jsonb_typeof(frame.full_header#>'{registration_certificate,initial_access_labels}') IS DISTINCT FROM 'object'
  OR frame.full_header#>'{intent,InitialAccessLabels}' IS DISTINCT FROM frame.full_header#>'{registration_certificate,initial_access_labels}'
  OR frame.full_header->'writes' IS DISTINCT FROM '[]'::jsonb
  OR frame.full_header->'registration_program' IS DISTINCT FROM 'null'::jsonb
  OR frame.full_header->'registration_program_claimed' IS DISTINCT FROM 'false'::jsonb
  OR frame.full_header->'object_command' IS DISTINCT FROM '0'::jsonb
  OR jsonb_typeof(frame.full_header#>'{registration_authority,initial_grant_enrollment}') IS DISTINCT FROM 'object'
  OR (frame.full_header#>>'{registration_authority,initial_grant_enrollment,nonce}',
      frame.full_header#>>'{registration_authority,initial_grant_enrollment,backend}',
      frame.full_header#>>'{registration_authority,initial_grant_enrollment,transaction_id}',
      frame.full_header#>>'{registration_authority,initial_grant_enrollment,invoker_oid}',
      frame.full_header#>>'{registration_authority,initial_grant_enrollment,invoker_name}')
    IS DISTINCT FROM (frame.full_header->>'nonce',frame.full_header->>'backend',frame.full_header->>'transaction_id',frame.full_header->>'invoker_oid',session_user::text)
 ) THEN RAISE EXCEPTION 'protected registration pending manifest differs' USING ERRCODE='42501';END IF;

 state:=frame.state;
 selected_mode:=frame.projection;
 IF selected_mode='full' THEN
  header:=frame.full_header;
  RETURN;
 END IF;
 writes_type:=jsonb_typeof(frame.projected_writes);
 IF writes_type='array' THEN writes_count:=jsonb_array_length(frame.projected_writes); END IF;
 IF selected_mode='required' THEN
  IF p_ordinal BETWEEN 1 AND writes_count AND state='body' THEN
   required_field:=frame.projected_writes->(p_ordinal-1)->'required';
  END IF;
 ELSIF selected_mode='selector_statement' THEN
  IF writes_type='array' AND writes_count<=100000 THEN
   statement_claimed:=frame.claim;
   statement_operations:=frame.program->'commands'->(frame.command-1)->'operations'->'role_rule_selectors';
  END IF;
 ELSE
  header:=frame.write_header;
  writes:=frame.projected_writes;
  current_commands:=frame.program->'commands';
  -- Preserve the matcher's original deferred handling of a non-array program.
  IF jsonb_typeof(current_commands)='array' THEN
   command_count:=jsonb_array_length(current_commands);
  ELSE
   invalid_commands:=current_commands;
  END IF;
 END IF;
END $fn$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_producer_projection_v1(IN p_mode text, OUT selected_mode text, OUT header jsonb, OUT writes jsonb,
 OUT statement_claimed boolean, OUT statement_operations jsonb,
 OUT command_count integer, OUT invalid_commands jsonb) RETURNS record
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE storage oid; consumer jsonb; manifest record;
BEGIN
 -- Чтение private selector не приобретает locks. Подлинность Resource proof
 -- проверяет manifest getter; обычная ветка ниже проверяет signed attestation.
 storage:=to_regclass('pg_temp.kaname_authority_consumer');
 IF storage IS NULL THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c WHERE c.oid=storage
  AND c.relowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
  AND c.relkind='r' AND c.relpersistence='t') THEN
  RAISE EXCEPTION 'untrusted producer consumer storage' USING ERRCODE='42501';
 END IF;
 SELECT to_jsonb(c) INTO consumer FROM pg_temp.kaname_authority_consumer c;
 IF consumer IS NULL THEN RETURN; END IF;
 IF consumer->>'profile' IN ('resource_pending','resource_source_pending') THEN
  SELECT p.* INTO STRICT manifest FROM kaname._authority_resource_manifest_projection_v1(p_mode,NULL) p;
  IF manifest.state IS DISTINCT FROM 'body' THEN
   RAISE EXCEPTION 'resource producer requires body state' USING ERRCODE='42501';
  END IF;
  header:=manifest.header;
  IF manifest.selected_mode='full' THEN
   manifest.writes_type:=jsonb_typeof(header->'writes');
  END IF;
  IF manifest.writes_type IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'resource producer writes missing' USING ERRCODE='42501';
  END IF;
  IF manifest.selected_mode='full' THEN
   manifest.writes_count:=jsonb_array_length(header->'writes');
  END IF;
  IF manifest.writes_count>100000 THEN
   RAISE EXCEPTION 'resource producer writes budget exceeded' USING ERRCODE='54000';
  END IF;
  selected_mode:=manifest.selected_mode;
  writes:=manifest.writes;
  statement_claimed:=manifest.statement_claimed;
  statement_operations:=manifest.statement_operations;
  command_count:=manifest.command_count;
  invalid_commands:=manifest.invalid_commands;
 END IF;
END $fn$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_validate_write_projection_v1(m jsonb,w jsonb,p_projected boolean,p_command_count integer,p_invalid_commands jsonb) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE field text; keys text[]; all_keys text[]; shared text[]; k text; image jsonb;
 required_key text; namespace integer; is_write boolean; empty_allowed boolean;
BEGIN
 IF jsonb_typeof(w) IS DISTINCT FROM 'object' OR w->>'operation' IS NULL
 OR w->>'operation' NOT IN ('INSERT','UPDATE','DELETE')
 OR w->>'class' IS NULL OR w->>'class' NOT IN ('source','output')
 OR NOT (w ?& ARRAY['old','new']) THEN
  RAISE EXCEPTION 'invalid resource producer write' USING ERRCODE='42501';
 END IF;
 IF (
  coalesce(w->>'command','') !~ '^[1-9][0-9]{0,5}$'
  OR w->'command' IS DISTINCT FROM m->'object_command'
  OR (w->>'command')::integer>CASE WHEN p_projected THEN
    CASE WHEN p_invalid_commands IS NULL THEN p_command_count ELSE jsonb_array_length(p_invalid_commands) END
   ELSE jsonb_array_length(CASE WHEN m->'intent'->>'kind'='object' THEN m#>'{object_program,commands}'
    ELSE m#>'{registration_program,commands}' END) END) THEN
  RAISE EXCEPTION 'resource write outside active object command' USING ERRCODE='42501';END IF;
 PERFORM kaname._authority_resource_row_image_v2(w->>'table',w->'old');
 PERFORM kaname._authority_resource_row_image_v2(w->>'table',w->'new');
 IF (w->>'operation'='INSERT' AND (w->'old'<>'null'::jsonb OR w->'new'='null'::jsonb))
 OR (w->>'operation'='DELETE' AND (w->'new'<>'null'::jsonb OR w->'old'='null'::jsonb))
 OR (w->>'operation'='UPDATE' AND (w->'old'='null'::jsonb OR w->'new'='null'::jsonb)) THEN
  RAISE EXCEPTION 'resource producer operation images mismatch' USING ERRCODE='42501';
 END IF;
 IF w->>'class'='output' AND w->>'table' NOT IN ('access_binding_target_members','access_binding_emitted_tuples','resource_mirror','resource_parent_edge','resource_registration_scope','resource_registration_pointer','resource_registration_retirement','producer_source_receipt','public_read_publication','relation_fact','fga_outbox') THEN
  RAISE EXCEPTION 'authored source cannot be resource output' USING ERRCODE='42501';
 END IF;
 FOREACH field IN ARRAY ARRAY['epoch_write_keys','epoch_share_keys','source_guard_write_keys','source_guard_read_keys','binding_epoch_write_scopes','binding_epoch_share_scopes'] LOOP
  empty_allowed:=field LIKE 'binding_epoch_%';
  keys:=kaname._authority_resource_key_array_v2(w->field,empty_allowed);
  all_keys:=kaname._authority_resource_key_array_v2(m->field,empty_allowed);
  -- A preheld exclusive lock also satisfies a read requirement. This does
  -- not promote the row's immediate epoch bumps or acquire another lock.
  IF field IN ('epoch_share_keys','source_guard_read_keys','binding_epoch_share_scopes') THEN
   all_keys:=all_keys||kaname._authority_resource_key_array_v2(m->(CASE field
    WHEN 'epoch_share_keys' THEN 'epoch_write_keys' WHEN 'source_guard_read_keys' THEN 'source_guard_write_keys'
    ELSE 'binding_epoch_write_scopes' END),empty_allowed);
  END IF;
  IF NOT keys<@all_keys THEN RAISE EXCEPTION 'resource row keys exceed private manifest' USING ERRCODE='42501'; END IF;
  is_write:=field IN ('epoch_write_keys','source_guard_write_keys','binding_epoch_write_scopes');
  namespace:=CASE WHEN field LIKE 'source_guard_%' THEN 1262569295 WHEN empty_allowed THEN 1262569297 ELSE 1262569296 END;
  FOREACH k IN ARRAY keys LOOP
   IF namespace=1262569295 AND k !~ '^(role|binding):.+$' THEN
    RAISE EXCEPTION 'invalid resource source guard key' USING ERRCODE='42501';
   END IF;
   PERFORM kaname._authority_resource_preheld_key_v2(namespace,k,is_write);
  END LOOP;
 END LOOP;
 IF cardinality(kaname._authority_resource_key_array_v2(m->'epoch_write_keys'))+
    cardinality(kaname._authority_resource_key_array_v2(m->'epoch_share_keys'))>4096
 OR cardinality(kaname._authority_resource_key_array_v2(m->'source_guard_write_keys'))+
    cardinality(kaname._authority_resource_key_array_v2(m->'source_guard_read_keys'))>4096
 OR cardinality(kaname._authority_resource_key_array_v2(m->'binding_epoch_write_scopes',true))+
    cardinality(kaname._authority_resource_key_array_v2(m->'binding_epoch_share_scopes',true))>4096 THEN
  RAISE EXCEPTION 'resource producer combined key budget exceeded' USING ERRCODE='54000';
 END IF;
 keys:=kaname._authority_resource_key_array_v2(w->'deferred_carrier_roles');
 all_keys:=kaname._authority_resource_key_array_v2(m->'deferred_carrier_roles');
 IF NOT keys<@all_keys THEN RAISE EXCEPTION 'resource deferred roles exceed manifest' USING ERRCODE='42501'; END IF;
 FOREACH k IN ARRAY keys LOOP
  IF NOT ((m->'epoch_write_keys') ? ('carriers:role:'||k))
   OR NOT ((w->'epoch_share_keys') ? ('carrier_latch:role:'||k)) THEN
   RAISE EXCEPTION 'resource deferred carrier keys missing' USING ERRCODE='42501';
  END IF;
  PERFORM kaname._authority_resource_preheld_key_v2(1262569296,'carriers:role:'||k,true);
 END LOOP;
 IF w->>'class'='output' THEN
  IF jsonb_array_length(w->'epoch_write_keys')=0 OR jsonb_array_length(w->'deferred_carrier_roles')<>0
   OR EXISTS(SELECT 1 FROM jsonb_array_elements_text(w->'epoch_write_keys') AS output_epoch(value) WHERE output_epoch.value NOT LIKE 'object:%' AND output_epoch.value NOT LIKE 'scope:%')
   OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements_text(w->'epoch_write_keys') AS output_epoch(value) WHERE output_epoch.value LIKE 'object:%')
   OR (w->'binding_epoch_write_scopes') ? '' THEN
   RAISE EXCEPTION 'resource output requires exact object and scoped epochs' USING ERRCODE='42501';
  END IF;
 ELSE
  -- Минимальные SOURCE guards выводятся из самой строки, без lookup.
  FOR image IN SELECT value FROM jsonb_array_elements(jsonb_build_array(w->'old',w->'new')) WHERE value<>'null'::jsonb LOOP
   required_key:=CASE w->>'table'
    WHEN 'roles' THEN 'role:'||(image->>'id')
    WHEN 'access_bindings' THEN 'binding:'||(image->>'id')
    WHEN 'access_binding_subjects' THEN 'binding:'||(image->>'binding_id')
    WHEN 'access_binding_target_members' THEN 'binding:'||(image->>'binding_id')
    WHEN 'access_binding_emitted_tuples' THEN 'binding:'||(image->>'binding_id')
    WHEN 'role_rule_selectors' THEN 'role:'||(image->>'role_id')
    WHEN 'role_selector_verbs_pending' THEN 'role:'||(image->>'role_id')
    WHEN 'role_verb' THEN 'role:'||(image->>'role_id')
    WHEN 'role_rule_ref' THEN 'role:'||(image->>'role_id')
    WHEN 'role_create_binding_rule' THEN 'role:'||(image->>'role_id')
    WHEN 'role_bind_role_rule' THEN 'role:'||(image->>'role_id')
    ELSE NULL END;
   IF required_key IS NOT NULL AND NOT ((w->'source_guard_write_keys') ? required_key) THEN
    RAISE EXCEPTION 'resource source exclusive identity guard missing' USING ERRCODE='42501';
   END IF;
  END LOOP;
 END IF;
END $fn$;
-- +goose StatementEnd

-- +goose StatementBegin
-- The selector has no table-specific BEFORE image exception. Apply the same exact
-- row or transition-side predicates, write/key checks and ambiguity rules.
CREATE FUNCTION kaname._authority_resource_match_selector_v1(m jsonb,p_writes jsonb,p_command_count integer,p_invalid_commands jsonb,
 p_op text,p_side text,p_old jsonb,p_new jsonb) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE w jsonb; candidate jsonb; selected jsonb;
BEGIN
 IF p_side IS NOT NULL AND p_side NOT IN ('old','new') THEN
  RAISE EXCEPTION 'invalid resource transition side' USING ERRCODE='42501';
 END IF;
 p_old:=kaname._authority_resource_row_image_v2('role_rule_selectors',p_old);
 IF p_side IS NULL THEN
  p_new:=kaname._authority_resource_row_image_v2('role_rule_selectors',p_new);
 END IF;
 FOR w IN SELECT value FROM jsonb_array_elements(p_writes)
 WHERE value->>'table'='role_rule_selectors' AND value->>'operation'=p_op
 AND (CASE WHEN p_side IS NULL THEN value->'old'=p_old AND value->'new'=p_new
           ELSE value->p_side=p_old END)
 AND value->'command'=m->'object_command' LOOP
  PERFORM kaname._authority_resource_validate_write_projection_v1(m,w,true,p_command_count,p_invalid_commands);
  candidate:=CASE WHEN p_side IS NULL THEN w ELSE w-ARRAY['old','new'] END;
  IF selected IS NOT NULL AND selected IS DISTINCT FROM candidate THEN
   IF p_side IS NULL THEN
    RAISE EXCEPTION 'ambiguous resource producer write' USING ERRCODE='42501';
   END IF;
   RAISE EXCEPTION 'ambiguous resource transition epoch keys' USING ERRCODE='42501';
  END IF;
  selected:=candidate;
 END LOOP;
 IF selected IS NULL THEN
  IF p_side IS NULL THEN
   RAISE EXCEPTION 'resource row absent from private manifest' USING ERRCODE='42501';
  END IF;
  RAISE EXCEPTION 'resource transition absent from private manifest' USING ERRCODE='42501';
 END IF;
 RETURN selected;
END $fn$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE signature text; fn regprocedure; grantee record;
BEGIN
 FOREACH signature IN ARRAY ARRAY[
   '_authority_resource_manifest_projection_v1(text,integer)',
   '_authority_resource_producer_projection_v1(text)',
   '_authority_resource_validate_write_projection_v1(jsonb,jsonb,boolean,integer,jsonb)',
   '_authority_resource_match_selector_v1(jsonb,jsonb,integer,jsonb,text,text,jsonb,jsonb)'
 ] LOOP
  fn:=to_regprocedure('kaname.'||signature);
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',fn);
  FOR grantee IN SELECT r.rolname FROM pg_catalog.pg_proc p
   CROSS JOIN LATERAL aclexplode(p.proacl) a
   JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
   WHERE p.oid=fn AND a.grantee<>p.proowner
  LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',fn,grantee.rolname);
  END LOOP;
 END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $repin$
DECLARE item record; change jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource manifest projection predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('_authority_resource_manifest_v2()','5f1ae33ca6f16c501858aaedfa13ed39cc44a89611641e7cfdbb23da5335e2e9','27ab08452bc8b5ba859822d6c896b232007ab623dd4edcd90fa1e31365ef67f1',to_jsonb($body$
DECLARE manifest jsonb;
BEGIN
 SELECT p.header INTO STRICT manifest FROM kaname._authority_resource_manifest_projection_v1('full',NULL) p;
 RETURN manifest;
END $body$::text)),
        ('_authority_producer_resource_v2()','eb65f305291505ff8cd3400b5aa9257d86613f97a71aa83326524e82ee3b151b','253224c60e5e78f0c262098f431f96b70000b84d5c184b71f7e00e0a674f0491',to_jsonb($body$
DECLARE manifest jsonb;
BEGIN
 SELECT p.header INTO STRICT manifest FROM kaname._authority_resource_producer_projection_v1('full') p;
 RETURN manifest;
END $body$::text)),
        ('_authority_resource_validate_write_v2(jsonb,jsonb)','5822cc5ce9bb836e9537eae96472a55918d99d9f66a48ebea277320d7f661dd6','5c23474b0f22450ecdba09471ca712f00c0af395fae5910470e38ea7f79ea443',to_jsonb($body$
BEGIN
 PERFORM kaname._authority_resource_validate_write_projection_v1(m,w,false,NULL,NULL);
END $body$::text)),
        ('authority_protocol_statement_guard()','045e79b520dac37f179f133a8f93bca7d29dd0e29a38db5dea469c8327d071e7','0c202656993fe696377665ee91157ff47babd158e8e60ef575b56b70ab80f159',jsonb_build_array(
   jsonb_build_array($before$DECLARE proof jsonb; manifest jsonb;$before$,$after$DECLARE proof jsonb; manifest jsonb; resource_projection record;$after$),
   jsonb_build_array($before$manifest:=kaname._authority_producer_resource_v2();$before$,$after$SELECT p.* INTO STRICT resource_projection
  FROM kaname._authority_resource_producer_projection_v1(CASE WHEN TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='role_rule_selectors' AND TG_OP IN ('INSERT','UPDATE')
   THEN 'selector_statement' ELSE 'full' END) p;
  manifest:=resource_projection.header;$after$),
   jsonb_build_array($before$ IF manifest IS NOT NULL THEN
  allowed:=false;
  IF $before$,$after$ IF resource_projection.selected_mode IS NOT NULL THEN
  allowed:=false;
  IF resource_projection.selected_mode='selector_statement' THEN
   allowed:=resource_projection.statement_claimed
    AND coalesce(resource_projection.statement_operations,'[]'::jsonb) ? TG_OP;
  ELSIF $after$))),
        ('authority_protocol_row_guard()','43bf452261ebb05360cd97b73603d8d728b3be85135f881b2d0767e99169222d','f231ee57493649e350fa753a82678eb190d444360e701b8cf82eff1f92570023',jsonb_build_array(
   jsonb_build_array($before$manifest jsonb; old_image jsonb;$before$,$after$manifest jsonb; resource_projection record; old_image jsonb;$after$),
   jsonb_build_array($before$manifest:=kaname._authority_producer_resource_v2();$before$,$after$SELECT p.* INTO STRICT resource_projection
   FROM kaname._authority_resource_producer_projection_v1(CASE WHEN TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='role_rule_selectors' AND TG_OP IN ('INSERT','UPDATE')
    THEN 'selector_write' ELSE 'full' END) p;
   manifest:=resource_projection.header;$after$),
   jsonb_build_array($before$matched:=kaname._authority_resource_before_write_v3(manifest,TG_TABLE_NAME,TG_OP,old_image,new_image);$before$,$after$IF resource_projection.selected_mode='selector_write' THEN
   matched:=kaname._authority_resource_match_selector_v1(manifest,resource_projection.writes,resource_projection.command_count,resource_projection.invalid_commands,
    TG_OP,NULL,old_image,new_image);
  ELSE
   matched:=kaname._authority_resource_before_write_v3(manifest,TG_TABLE_NAME,TG_OP,old_image,new_image);
  END IF;$after$))),
        ('_authority_resource_effect_applied_v2()','9eb1f42576415d94593b6ca5888d1deefe050941b576549c0a0f34cfbc543fc8','b78a870316c97b80e7e06d88e772932cb125949053654e3f5b861518fba5873e',jsonb_build_array(
   jsonb_build_array($before$manifest jsonb; old_image jsonb;$before$,$after$manifest jsonb; resource_projection record; old_image jsonb;$after$),
   jsonb_build_array($before$manifest:=kaname._authority_producer_resource_v2();$before$,$after$SELECT p.* INTO STRICT resource_projection
   FROM kaname._authority_resource_producer_projection_v1(CASE WHEN TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='role_rule_selectors' AND TG_OP IN ('INSERT','UPDATE')
    THEN 'selector_write' ELSE 'full' END) p;
   manifest:=resource_projection.header;$after$),
   jsonb_build_array($before$matched:=kaname._authority_resource_write_v2(manifest,TG_TABLE_NAME,TG_OP,old_image,new_image);$before$,$after$IF resource_projection.selected_mode='selector_write' THEN
   matched:=kaname._authority_resource_match_selector_v1(manifest,resource_projection.writes,resource_projection.command_count,resource_projection.invalid_commands,
    TG_OP,NULL,old_image,new_image);
  ELSE
   matched:=kaname._authority_resource_write_v2(manifest,TG_TABLE_NAME,TG_OP,old_image,new_image);
  END IF;$after$))),
        ('authority_binding_epoch_changed()','bcf0e606baaa81d738d99f2dfb8882f9723c37ccb59f70fb0785e2507119ccef','f155923dcc24d4a1fdb5f6525ba0f48fe3e473330891f9149bff7c12198fa8db',jsonb_build_array(
   jsonb_build_array($before$manifest jsonb; image jsonb;$before$,$after$manifest jsonb; resource_projection record; image jsonb;$after$),
   jsonb_build_array($before$manifest:=kaname._authority_producer_resource_v2();$before$,$after$SELECT p.* INTO STRICT resource_projection
  FROM kaname._authority_resource_producer_projection_v1(CASE WHEN TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='role_rule_selectors' AND TG_OP IN ('INSERT','UPDATE')
   THEN 'selector_write' ELSE 'full' END) p;
  manifest:=resource_projection.header;$after$),
   jsonb_build_array($before$metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'old',image);$before$,$after$IF resource_projection.selected_mode='selector_write' THEN
     metadata:=kaname._authority_resource_match_selector_v1(manifest,resource_projection.writes,resource_projection.command_count,resource_projection.invalid_commands,
      TG_OP,'old',image,NULL);
    ELSE
     metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'old',image);
    END IF;$after$),
   jsonb_build_array($before$metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'new',image);$before$,$after$IF resource_projection.selected_mode='selector_write' THEN
     metadata:=kaname._authority_resource_match_selector_v1(manifest,resource_projection.writes,resource_projection.command_count,resource_projection.invalid_commands,
      TG_OP,'new',image,NULL);
    ELSE
     metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'new',image);
    END IF;$after$))),
        ('authority_policy_changed()','46a479262309d1ab8cd6efd41ea519921eb57c13ca7b5054ce6550aba366371d','1839f4a303bb74f635d1808b6913199681902bc16f1a1ab60238caa0c8d6f6ae',jsonb_build_array(
   jsonb_build_array($before$manifest jsonb; image jsonb;$before$,$after$manifest jsonb; resource_projection record; image jsonb;$after$),
   jsonb_build_array($before$manifest:=kaname._authority_producer_resource_v2();$before$,$after$SELECT p.* INTO STRICT resource_projection
  FROM kaname._authority_resource_producer_projection_v1(CASE WHEN TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='role_rule_selectors' AND TG_OP IN ('INSERT','UPDATE')
   THEN 'selector_write' ELSE 'full' END) p;
  manifest:=resource_projection.header;$after$),
   jsonb_build_array($before$metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'old',image);$before$,$after$IF resource_projection.selected_mode='selector_write' THEN
     metadata:=kaname._authority_resource_match_selector_v1(manifest,resource_projection.writes,resource_projection.command_count,resource_projection.invalid_commands,
      TG_OP,'old',image,NULL);
    ELSE
     metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'old',image);
    END IF;$after$),
   jsonb_build_array($before$metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'new',image);$before$,$after$IF resource_projection.selected_mode='selector_write' THEN
     metadata:=kaname._authority_resource_match_selector_v1(manifest,resource_projection.writes,resource_projection.command_count,resource_projection.invalid_commands,
      TG_OP,'new',image,NULL);
    ELSE
     metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'new',image);
    END IF;$after$))),
        ('_authority_resource_consume_required_v2(integer)','3072f2d4cb1c9b0991af2998f7317fd710f9ad86886b02ee146e3a74eefc51ba','bd7a01d98ea43352b70a5118140e93c04a0a4914f6526b054a1b85c220b13fe8',jsonb_build_array(
   jsonb_build_array($before$DECLARE manifest jsonb; entry jsonb; consumed integer[];$before$,$after$DECLARE manifest record; required_field jsonb; consumed integer[];$after$),
   jsonb_build_array($before$ manifest:=kaname._authority_resource_manifest_v2();
 IF manifest->>'state' IS DISTINCT FROM 'body' OR p_ordinal IS NULL OR p_ordinal<1
 OR jsonb_typeof(manifest->'writes') IS DISTINCT FROM 'array'
 OR p_ordinal>jsonb_array_length(manifest->'writes') THEN
  RAISE EXCEPTION 'resource required effect index is invalid' USING ERRCODE='42501';
 END IF;
 entry:=manifest->'writes'->(p_ordinal-1);
 IF jsonb_typeof(entry->'required') IS DISTINCT FROM 'boolean' THEN
  RAISE EXCEPTION 'resource effect obligation is missing' USING ERRCODE='42501';
 END IF;
 IF entry->>'required'='false' THEN RETURN; END IF;
$before$,$after$ SELECT p.* INTO STRICT manifest FROM kaname._authority_resource_manifest_projection_v1('required',p_ordinal) p;
 IF manifest.state IS DISTINCT FROM 'body' OR p_ordinal IS NULL OR p_ordinal<1
 OR (CASE WHEN manifest.selected_mode='full' THEN
      jsonb_typeof(manifest.header->'writes') IS DISTINCT FROM 'array'
      OR p_ordinal>jsonb_array_length(manifest.header->'writes')
     ELSE manifest.writes_type IS DISTINCT FROM 'array' OR p_ordinal>manifest.writes_count END) THEN
  RAISE EXCEPTION 'resource required effect index is invalid' USING ERRCODE='42501';
 END IF;
 required_field:=CASE WHEN manifest.selected_mode='full' THEN
                    manifest.header->'writes'->(p_ordinal-1)->'required'
                    ELSE manifest.required_field END;
 IF jsonb_typeof(required_field) IS DISTINCT FROM 'boolean' THEN
  RAISE EXCEPTION 'resource effect obligation is missing' USING ERRCODE='42501';
 END IF;
 IF required_field='false'::jsonb THEN RETURN; END IF;
$after$))),
        ('_authority_access_label_generation_lifecycle_plan_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,integer,integer,integer)','9601cc9c6a923c5d6fc03bf211aa3daea6e28840efb2c1c24979f670ffd346f7','6b17e6d90094b6045df0b27c909c06fd30d43100d396beb7cbc08af73199981d',jsonb_build_array(
   jsonb_build_array($before$46a479262309d1ab8cd6efd41ea519921eb57c13ca7b5054ce6550aba366371d$before$,$after$1839f4a303bb74f635d1808b6913199681902bc16f1a1ab60238caa0c8d6f6ae$after$))),
        ('_authority_metadata_user_target_hold_v1(text,text,integer,integer)','b1c6025919f43fc45a66ed40504fcdf4466cc58f946fd2bb69cf9b8d2822b988','43dadff934cec1cace29008ffeaeebe909e925ddfcabf944dcefc8eb2522212e',jsonb_build_array(
   jsonb_build_array($before$46a479262309d1ab8cd6efd41ea519921eb57c13ca7b5054ce6550aba366371d$before$,$after$1839f4a303bb74f635d1808b6913199681902bc16f1a1ab60238caa0c8d6f6ae$after$))),
        ('_authority_crud_storage_v3()','7502a15164f2ef1fcccedcdf7948c1815643cda5090ddd64d76684c99206b0be','612e5306c14a3d4f57614f254cd1007021a39c07f71a02f1a5b3d03b4e4e03c8',jsonb_build_array(
   jsonb_build_array($before$5f1ae33ca6f16c501858aaedfa13ed39cc44a89611641e7cfdbb23da5335e2e9$before$,$after$27ab08452bc8b5ba859822d6c896b232007ab623dd4edcd90fa1e31365ef67f1$after$),
   jsonb_build_array($before$045e79b520dac37f179f133a8f93bca7d29dd0e29a38db5dea469c8327d071e7$before$,$after$0c202656993fe696377665ee91157ff47babd158e8e60ef575b56b70ab80f159$after$),
   jsonb_build_array($before$9eb1f42576415d94593b6ca5888d1deefe050941b576549c0a0f34cfbc543fc8$before$,$after$b78a870316c97b80e7e06d88e772932cb125949053654e3f5b861518fba5873e$after$),
   jsonb_build_array($before$bcf0e606baaa81d738d99f2dfb8882f9723c37ccb59f70fb0785e2507119ccef$before$,$after$f155923dcc24d4a1fdb5f6525ba0f48fe3e473330891f9149bff7c12198fa8db$after$),
   jsonb_build_array($before$46a479262309d1ab8cd6efd41ea519921eb57c13ca7b5054ce6550aba366371d$before$,$after$1839f4a303bb74f635d1808b6913199681902bc16f1a1ab60238caa0c8d6f6ae$after$),
   jsonb_build_array($before$9601cc9c6a923c5d6fc03bf211aa3daea6e28840efb2c1c24979f670ffd346f7$before$,$after$6b17e6d90094b6045df0b27c909c06fd30d43100d396beb7cbc08af73199981d$after$),
   jsonb_build_array($before$ ('_authority_resource_manifest_v2()','27ab08452bc8b5ba859822d6c896b232007ab623dd4edcd90fa1e31365ef67f1',true,'v',true,'preserve'),$before$,$after$ ('_authority_resource_manifest_v2()','27ab08452bc8b5ba859822d6c896b232007ab623dd4edcd90fa1e31365ef67f1',true,'v',true,'preserve'),
 ('_authority_resource_manifest_projection_v1(text,integer)','43e4a6e24a8466fa3e120b316a0d2c37fe49b2eb966859cfca6b7e9a1abcf750',true,'v',true,'private'),
 ('_authority_resource_producer_projection_v1(text)','ae7c519c17008cc1b509729d41251152180a17948b77c81290f822cebfcf02c5',true,'v',true,'private'),
 ('_authority_resource_validate_write_projection_v1(jsonb,jsonb,boolean,integer,jsonb)','90ae833648360b5bc15c603ab0e2a66c21d9248eb76380f53b29af955ab8f7a7',true,'v',true,'private'),
 ('_authority_resource_match_selector_v1(jsonb,jsonb,integer,jsonb,text,text,jsonb,jsonb)','19b7dc0be8c2f1bf9b52942baf08f4d796fd308324f785b67e9b61d4c35178f9',true,'v',true,'private'),
 ('_authority_producer_resource_v2()','253224c60e5e78f0c262098f431f96b70000b84d5c184b71f7e00e0a674f0491',true,'v',true,'private'),
 ('_authority_resource_consume_required_v2(integer)','bd7a01d98ea43352b70a5118140e93c04a0a4914f6526b054a1b85c220b13fe8',true,'v',true,'private'),
 ('_authority_resource_validate_write_v2(jsonb,jsonb)','5c23474b0f22450ecdba09471ca712f00c0af395fae5910470e38ea7f79ea443',true,'v',true,'private'),$after$))),
        ('_authority_full_contract_storage_v3()','579c24e2a8a7602c06d417ea3a28ff3578c643302c655b600a16117632d6d771','20e3e10fe1f9259f19feeb6ec14e6b495a0750b34a8fe76865d125a599100183',jsonb_build_array(
   jsonb_build_array($before$7502a15164f2ef1fcccedcdf7948c1815643cda5090ddd64d76684c99206b0be$before$,$after$612e5306c14a3d4f57614f254cd1007021a39c07f71a02f1a5b3d03b4e4e03c8$after$),
   jsonb_build_array($before$43bf452261ebb05360cd97b73603d8d728b3be85135f881b2d0767e99169222d$before$,$after$f231ee57493649e350fa753a82678eb190d444360e701b8cf82eff1f92570023$after$),
   jsonb_build_array($before$045e79b520dac37f179f133a8f93bca7d29dd0e29a38db5dea469c8327d071e7$before$,$after$0c202656993fe696377665ee91157ff47babd158e8e60ef575b56b70ab80f159$after$))),
        ('authority_metadata_service_account_access_label_ready_v1()','a88bdf4e0e314c73822b6ff1e9091771c707e2af948ff5e821078b06656c1477','83648efa4e777dc098e782a80b8fe38ddd57bcf72406a6229ca3547995679fba',jsonb_build_array(
   jsonb_build_array($before$7502a15164f2ef1fcccedcdf7948c1815643cda5090ddd64d76684c99206b0be$before$,$after$612e5306c14a3d4f57614f254cd1007021a39c07f71a02f1a5b3d03b4e4e03c8$after$),
   jsonb_build_array($before$579c24e2a8a7602c06d417ea3a28ff3578c643302c655b600a16117632d6d771$before$,$after$20e3e10fe1f9259f19feeb6ec14e6b495a0750b34a8fe76865d125a599100183$after$),
   jsonb_build_array($before$43bf452261ebb05360cd97b73603d8d728b3be85135f881b2d0767e99169222d$before$,$after$f231ee57493649e350fa753a82678eb190d444360e701b8cf82eff1f92570023$after$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','b8604e46d7949f405f576370215d1b2a396f7d5e5269cba443f5f417551ddde1','ca23e24bcf9b16ae8509eac3aae3a7f432c99553f72628f78fbb2b08418a2460',jsonb_build_array(
   jsonb_build_array($before$579c24e2a8a7602c06d417ea3a28ff3578c643302c655b600a16117632d6d771$before$,$after$20e3e10fe1f9259f19feeb6ec14e6b495a0750b34a8fe76865d125a599100183$after$),
   jsonb_build_array($before$b1c6025919f43fc45a66ed40504fcdf4466cc58f946fd2bb69cf9b8d2822b988$before$,$after$43dadff934cec1cace29008ffeaeebe909e925ddfcabf944dcefc8eb2522212e$after$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','4ce89be393195395631932e419709f5fe4ffbb22b4d15e7a17ac2318038fa2ec','f4658f07b4971c2b837246a4b247eaf734efb6f517940c0e834dde814b8b70df',jsonb_build_array(
   jsonb_build_array($before$b8604e46d7949f405f576370215d1b2a396f7d5e5269cba443f5f417551ddde1$before$,$after$ca23e24bcf9b16ae8509eac3aae3a7f432c99553f72628f78fbb2b08418a2460$after$)))
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'resource manifest projection predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        IF jsonb_typeof(item.body_edits)='string' THEN
            body:=item.body_edits#>>'{}';
        ELSE
            body:=original;
            FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
                ORDER BY e.position
            LOOP
                needle:=change->>0;
                IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                    RAISE EXCEPTION 'resource manifest projection edit differs for %',fn USING ERRCODE='55000';
                END IF;
                body:=replace(body,needle,change->>1);
            END LOOP;
        END IF;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'resource manifest projection intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'resource manifest projection installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource manifest projection installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE item record; change jsonb; fn regprocedure; original text; body text; definition text; marker text; needle text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource manifest projection predecessor storage differs' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','f4658f07b4971c2b837246a4b247eaf734efb6f517940c0e834dde814b8b70df','4ce89be393195395631932e419709f5fe4ffbb22b4d15e7a17ac2318038fa2ec',jsonb_build_array(
   jsonb_build_array($before$ca23e24bcf9b16ae8509eac3aae3a7f432c99553f72628f78fbb2b08418a2460$before$,$after$b8604e46d7949f405f576370215d1b2a396f7d5e5269cba443f5f417551ddde1$after$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)','ca23e24bcf9b16ae8509eac3aae3a7f432c99553f72628f78fbb2b08418a2460','b8604e46d7949f405f576370215d1b2a396f7d5e5269cba443f5f417551ddde1',jsonb_build_array(
   jsonb_build_array($before$43dadff934cec1cace29008ffeaeebe909e925ddfcabf944dcefc8eb2522212e$before$,$after$b1c6025919f43fc45a66ed40504fcdf4466cc58f946fd2bb69cf9b8d2822b988$after$),
   jsonb_build_array($before$20e3e10fe1f9259f19feeb6ec14e6b495a0750b34a8fe76865d125a599100183$before$,$after$579c24e2a8a7602c06d417ea3a28ff3578c643302c655b600a16117632d6d771$after$))),
        ('authority_metadata_service_account_access_label_ready_v1()','83648efa4e777dc098e782a80b8fe38ddd57bcf72406a6229ca3547995679fba','a88bdf4e0e314c73822b6ff1e9091771c707e2af948ff5e821078b06656c1477',jsonb_build_array(
   jsonb_build_array($before$f231ee57493649e350fa753a82678eb190d444360e701b8cf82eff1f92570023$before$,$after$43bf452261ebb05360cd97b73603d8d728b3be85135f881b2d0767e99169222d$after$),
   jsonb_build_array($before$20e3e10fe1f9259f19feeb6ec14e6b495a0750b34a8fe76865d125a599100183$before$,$after$579c24e2a8a7602c06d417ea3a28ff3578c643302c655b600a16117632d6d771$after$),
   jsonb_build_array($before$612e5306c14a3d4f57614f254cd1007021a39c07f71a02f1a5b3d03b4e4e03c8$before$,$after$7502a15164f2ef1fcccedcdf7948c1815643cda5090ddd64d76684c99206b0be$after$))),
        ('_authority_full_contract_storage_v3()','20e3e10fe1f9259f19feeb6ec14e6b495a0750b34a8fe76865d125a599100183','579c24e2a8a7602c06d417ea3a28ff3578c643302c655b600a16117632d6d771',jsonb_build_array(
   jsonb_build_array($before$0c202656993fe696377665ee91157ff47babd158e8e60ef575b56b70ab80f159$before$,$after$045e79b520dac37f179f133a8f93bca7d29dd0e29a38db5dea469c8327d071e7$after$),
   jsonb_build_array($before$f231ee57493649e350fa753a82678eb190d444360e701b8cf82eff1f92570023$before$,$after$43bf452261ebb05360cd97b73603d8d728b3be85135f881b2d0767e99169222d$after$),
   jsonb_build_array($before$612e5306c14a3d4f57614f254cd1007021a39c07f71a02f1a5b3d03b4e4e03c8$before$,$after$7502a15164f2ef1fcccedcdf7948c1815643cda5090ddd64d76684c99206b0be$after$))),
        ('_authority_crud_storage_v3()','612e5306c14a3d4f57614f254cd1007021a39c07f71a02f1a5b3d03b4e4e03c8','7502a15164f2ef1fcccedcdf7948c1815643cda5090ddd64d76684c99206b0be',jsonb_build_array(
   jsonb_build_array($before$ ('_authority_resource_manifest_v2()','27ab08452bc8b5ba859822d6c896b232007ab623dd4edcd90fa1e31365ef67f1',true,'v',true,'preserve'),
 ('_authority_resource_manifest_projection_v1(text,integer)','43e4a6e24a8466fa3e120b316a0d2c37fe49b2eb966859cfca6b7e9a1abcf750',true,'v',true,'private'),
 ('_authority_resource_producer_projection_v1(text)','ae7c519c17008cc1b509729d41251152180a17948b77c81290f822cebfcf02c5',true,'v',true,'private'),
 ('_authority_resource_validate_write_projection_v1(jsonb,jsonb,boolean,integer,jsonb)','90ae833648360b5bc15c603ab0e2a66c21d9248eb76380f53b29af955ab8f7a7',true,'v',true,'private'),
 ('_authority_resource_match_selector_v1(jsonb,jsonb,integer,jsonb,text,text,jsonb,jsonb)','19b7dc0be8c2f1bf9b52942baf08f4d796fd308324f785b67e9b61d4c35178f9',true,'v',true,'private'),
 ('_authority_producer_resource_v2()','253224c60e5e78f0c262098f431f96b70000b84d5c184b71f7e00e0a674f0491',true,'v',true,'private'),
 ('_authority_resource_consume_required_v2(integer)','bd7a01d98ea43352b70a5118140e93c04a0a4914f6526b054a1b85c220b13fe8',true,'v',true,'private'),
 ('_authority_resource_validate_write_v2(jsonb,jsonb)','5c23474b0f22450ecdba09471ca712f00c0af395fae5910470e38ea7f79ea443',true,'v',true,'private'),$before$,$after$ ('_authority_resource_manifest_v2()','27ab08452bc8b5ba859822d6c896b232007ab623dd4edcd90fa1e31365ef67f1',true,'v',true,'preserve'),$after$),
   jsonb_build_array($before$6b17e6d90094b6045df0b27c909c06fd30d43100d396beb7cbc08af73199981d$before$,$after$9601cc9c6a923c5d6fc03bf211aa3daea6e28840efb2c1c24979f670ffd346f7$after$),
   jsonb_build_array($before$1839f4a303bb74f635d1808b6913199681902bc16f1a1ab60238caa0c8d6f6ae$before$,$after$46a479262309d1ab8cd6efd41ea519921eb57c13ca7b5054ce6550aba366371d$after$),
   jsonb_build_array($before$f155923dcc24d4a1fdb5f6525ba0f48fe3e473330891f9149bff7c12198fa8db$before$,$after$bcf0e606baaa81d738d99f2dfb8882f9723c37ccb59f70fb0785e2507119ccef$after$),
   jsonb_build_array($before$b78a870316c97b80e7e06d88e772932cb125949053654e3f5b861518fba5873e$before$,$after$9eb1f42576415d94593b6ca5888d1deefe050941b576549c0a0f34cfbc543fc8$after$),
   jsonb_build_array($before$0c202656993fe696377665ee91157ff47babd158e8e60ef575b56b70ab80f159$before$,$after$045e79b520dac37f179f133a8f93bca7d29dd0e29a38db5dea469c8327d071e7$after$),
   jsonb_build_array($before$27ab08452bc8b5ba859822d6c896b232007ab623dd4edcd90fa1e31365ef67f1$before$,$after$5f1ae33ca6f16c501858aaedfa13ed39cc44a89611641e7cfdbb23da5335e2e9$after$))),
        ('_authority_metadata_user_target_hold_v1(text,text,integer,integer)','43dadff934cec1cace29008ffeaeebe909e925ddfcabf944dcefc8eb2522212e','b1c6025919f43fc45a66ed40504fcdf4466cc58f946fd2bb69cf9b8d2822b988',jsonb_build_array(
   jsonb_build_array($before$1839f4a303bb74f635d1808b6913199681902bc16f1a1ab60238caa0c8d6f6ae$before$,$after$46a479262309d1ab8cd6efd41ea519921eb57c13ca7b5054ce6550aba366371d$after$))),
        ('_authority_access_label_generation_lifecycle_plan_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,integer,integer,integer)','6b17e6d90094b6045df0b27c909c06fd30d43100d396beb7cbc08af73199981d','9601cc9c6a923c5d6fc03bf211aa3daea6e28840efb2c1c24979f670ffd346f7',jsonb_build_array(
   jsonb_build_array($before$1839f4a303bb74f635d1808b6913199681902bc16f1a1ab60238caa0c8d6f6ae$before$,$after$46a479262309d1ab8cd6efd41ea519921eb57c13ca7b5054ce6550aba366371d$after$))),
        ('_authority_resource_consume_required_v2(integer)','bd7a01d98ea43352b70a5118140e93c04a0a4914f6526b054a1b85c220b13fe8','3072f2d4cb1c9b0991af2998f7317fd710f9ad86886b02ee146e3a74eefc51ba',jsonb_build_array(
   jsonb_build_array($before$ SELECT p.* INTO STRICT manifest FROM kaname._authority_resource_manifest_projection_v1('required',p_ordinal) p;
 IF manifest.state IS DISTINCT FROM 'body' OR p_ordinal IS NULL OR p_ordinal<1
 OR (CASE WHEN manifest.selected_mode='full' THEN
      jsonb_typeof(manifest.header->'writes') IS DISTINCT FROM 'array'
      OR p_ordinal>jsonb_array_length(manifest.header->'writes')
     ELSE manifest.writes_type IS DISTINCT FROM 'array' OR p_ordinal>manifest.writes_count END) THEN
  RAISE EXCEPTION 'resource required effect index is invalid' USING ERRCODE='42501';
 END IF;
 required_field:=CASE WHEN manifest.selected_mode='full' THEN
                    manifest.header->'writes'->(p_ordinal-1)->'required'
                    ELSE manifest.required_field END;
 IF jsonb_typeof(required_field) IS DISTINCT FROM 'boolean' THEN
  RAISE EXCEPTION 'resource effect obligation is missing' USING ERRCODE='42501';
 END IF;
 IF required_field='false'::jsonb THEN RETURN; END IF;
$before$,$after$ manifest:=kaname._authority_resource_manifest_v2();
 IF manifest->>'state' IS DISTINCT FROM 'body' OR p_ordinal IS NULL OR p_ordinal<1
 OR jsonb_typeof(manifest->'writes') IS DISTINCT FROM 'array'
 OR p_ordinal>jsonb_array_length(manifest->'writes') THEN
  RAISE EXCEPTION 'resource required effect index is invalid' USING ERRCODE='42501';
 END IF;
 entry:=manifest->'writes'->(p_ordinal-1);
 IF jsonb_typeof(entry->'required') IS DISTINCT FROM 'boolean' THEN
  RAISE EXCEPTION 'resource effect obligation is missing' USING ERRCODE='42501';
 END IF;
 IF entry->>'required'='false' THEN RETURN; END IF;
$after$),
   jsonb_build_array($before$DECLARE manifest record; required_field jsonb; consumed integer[];$before$,$after$DECLARE manifest jsonb; entry jsonb; consumed integer[];$after$))),
        ('authority_policy_changed()','1839f4a303bb74f635d1808b6913199681902bc16f1a1ab60238caa0c8d6f6ae','46a479262309d1ab8cd6efd41ea519921eb57c13ca7b5054ce6550aba366371d',jsonb_build_array(
   jsonb_build_array($before$IF resource_projection.selected_mode='selector_write' THEN
     metadata:=kaname._authority_resource_match_selector_v1(manifest,resource_projection.writes,resource_projection.command_count,resource_projection.invalid_commands,
      TG_OP,'new',image,NULL);
    ELSE
     metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'new',image);
    END IF;$before$,$after$metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'new',image);$after$),
   jsonb_build_array($before$IF resource_projection.selected_mode='selector_write' THEN
     metadata:=kaname._authority_resource_match_selector_v1(manifest,resource_projection.writes,resource_projection.command_count,resource_projection.invalid_commands,
      TG_OP,'old',image,NULL);
    ELSE
     metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'old',image);
    END IF;$before$,$after$metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'old',image);$after$),
   jsonb_build_array($before$SELECT p.* INTO STRICT resource_projection
  FROM kaname._authority_resource_producer_projection_v1(CASE WHEN TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='role_rule_selectors' AND TG_OP IN ('INSERT','UPDATE')
   THEN 'selector_write' ELSE 'full' END) p;
  manifest:=resource_projection.header;$before$,$after$manifest:=kaname._authority_producer_resource_v2();$after$),
   jsonb_build_array($before$manifest jsonb; resource_projection record; image jsonb;$before$,$after$manifest jsonb; image jsonb;$after$))),
        ('authority_binding_epoch_changed()','f155923dcc24d4a1fdb5f6525ba0f48fe3e473330891f9149bff7c12198fa8db','bcf0e606baaa81d738d99f2dfb8882f9723c37ccb59f70fb0785e2507119ccef',jsonb_build_array(
   jsonb_build_array($before$IF resource_projection.selected_mode='selector_write' THEN
     metadata:=kaname._authority_resource_match_selector_v1(manifest,resource_projection.writes,resource_projection.command_count,resource_projection.invalid_commands,
      TG_OP,'new',image,NULL);
    ELSE
     metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'new',image);
    END IF;$before$,$after$metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'new',image);$after$),
   jsonb_build_array($before$IF resource_projection.selected_mode='selector_write' THEN
     metadata:=kaname._authority_resource_match_selector_v1(manifest,resource_projection.writes,resource_projection.command_count,resource_projection.invalid_commands,
      TG_OP,'old',image,NULL);
    ELSE
     metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'old',image);
    END IF;$before$,$after$metadata:=kaname._authority_resource_side_v2(manifest,TG_TABLE_NAME,TG_OP,'old',image);$after$),
   jsonb_build_array($before$SELECT p.* INTO STRICT resource_projection
  FROM kaname._authority_resource_producer_projection_v1(CASE WHEN TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='role_rule_selectors' AND TG_OP IN ('INSERT','UPDATE')
   THEN 'selector_write' ELSE 'full' END) p;
  manifest:=resource_projection.header;$before$,$after$manifest:=kaname._authority_producer_resource_v2();$after$),
   jsonb_build_array($before$manifest jsonb; resource_projection record; image jsonb;$before$,$after$manifest jsonb; image jsonb;$after$))),
        ('_authority_resource_effect_applied_v2()','b78a870316c97b80e7e06d88e772932cb125949053654e3f5b861518fba5873e','9eb1f42576415d94593b6ca5888d1deefe050941b576549c0a0f34cfbc543fc8',jsonb_build_array(
   jsonb_build_array($before$IF resource_projection.selected_mode='selector_write' THEN
   matched:=kaname._authority_resource_match_selector_v1(manifest,resource_projection.writes,resource_projection.command_count,resource_projection.invalid_commands,
    TG_OP,NULL,old_image,new_image);
  ELSE
   matched:=kaname._authority_resource_write_v2(manifest,TG_TABLE_NAME,TG_OP,old_image,new_image);
  END IF;$before$,$after$matched:=kaname._authority_resource_write_v2(manifest,TG_TABLE_NAME,TG_OP,old_image,new_image);$after$),
   jsonb_build_array($before$SELECT p.* INTO STRICT resource_projection
   FROM kaname._authority_resource_producer_projection_v1(CASE WHEN TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='role_rule_selectors' AND TG_OP IN ('INSERT','UPDATE')
    THEN 'selector_write' ELSE 'full' END) p;
   manifest:=resource_projection.header;$before$,$after$manifest:=kaname._authority_producer_resource_v2();$after$),
   jsonb_build_array($before$manifest jsonb; resource_projection record; old_image jsonb;$before$,$after$manifest jsonb; old_image jsonb;$after$))),
        ('authority_protocol_row_guard()','f231ee57493649e350fa753a82678eb190d444360e701b8cf82eff1f92570023','43bf452261ebb05360cd97b73603d8d728b3be85135f881b2d0767e99169222d',jsonb_build_array(
   jsonb_build_array($before$IF resource_projection.selected_mode='selector_write' THEN
   matched:=kaname._authority_resource_match_selector_v1(manifest,resource_projection.writes,resource_projection.command_count,resource_projection.invalid_commands,
    TG_OP,NULL,old_image,new_image);
  ELSE
   matched:=kaname._authority_resource_before_write_v3(manifest,TG_TABLE_NAME,TG_OP,old_image,new_image);
  END IF;$before$,$after$matched:=kaname._authority_resource_before_write_v3(manifest,TG_TABLE_NAME,TG_OP,old_image,new_image);$after$),
   jsonb_build_array($before$SELECT p.* INTO STRICT resource_projection
   FROM kaname._authority_resource_producer_projection_v1(CASE WHEN TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='role_rule_selectors' AND TG_OP IN ('INSERT','UPDATE')
    THEN 'selector_write' ELSE 'full' END) p;
   manifest:=resource_projection.header;$before$,$after$manifest:=kaname._authority_producer_resource_v2();$after$),
   jsonb_build_array($before$manifest jsonb; resource_projection record; old_image jsonb;$before$,$after$manifest jsonb; old_image jsonb;$after$))),
        ('authority_protocol_statement_guard()','0c202656993fe696377665ee91157ff47babd158e8e60ef575b56b70ab80f159','045e79b520dac37f179f133a8f93bca7d29dd0e29a38db5dea469c8327d071e7',jsonb_build_array(
   jsonb_build_array($before$ IF resource_projection.selected_mode IS NOT NULL THEN
  allowed:=false;
  IF resource_projection.selected_mode='selector_statement' THEN
   allowed:=resource_projection.statement_claimed
    AND coalesce(resource_projection.statement_operations,'[]'::jsonb) ? TG_OP;
  ELSIF $before$,$after$ IF manifest IS NOT NULL THEN
  allowed:=false;
  IF $after$),
   jsonb_build_array($before$SELECT p.* INTO STRICT resource_projection
  FROM kaname._authority_resource_producer_projection_v1(CASE WHEN TG_TABLE_SCHEMA='kaname' AND TG_TABLE_NAME='role_rule_selectors' AND TG_OP IN ('INSERT','UPDATE')
   THEN 'selector_statement' ELSE 'full' END) p;
  manifest:=resource_projection.header;$before$,$after$manifest:=kaname._authority_producer_resource_v2();$after$),
   jsonb_build_array($before$DECLARE proof jsonb; manifest jsonb; resource_projection record;$before$,$after$DECLARE proof jsonb; manifest jsonb;$after$))),
        ('_authority_resource_validate_write_v2(jsonb,jsonb)','5c23474b0f22450ecdba09471ca712f00c0af395fae5910470e38ea7f79ea443','5822cc5ce9bb836e9537eae96472a55918d99d9f66a48ebea277320d7f661dd6',to_jsonb($body$
DECLARE field text; keys text[]; all_keys text[]; shared text[]; k text; image jsonb;
 required_key text; namespace integer; is_write boolean; empty_allowed boolean;
BEGIN
 IF jsonb_typeof(w) IS DISTINCT FROM 'object' OR w->>'operation' IS NULL
 OR w->>'operation' NOT IN ('INSERT','UPDATE','DELETE')
 OR w->>'class' IS NULL OR w->>'class' NOT IN ('source','output')
 OR NOT (w ?& ARRAY['old','new']) THEN
  RAISE EXCEPTION 'invalid resource producer write' USING ERRCODE='42501';
 END IF;
 IF (
  coalesce(w->>'command','') !~ '^[1-9][0-9]{0,5}$'
  OR w->'command' IS DISTINCT FROM m->'object_command'
  OR (w->>'command')::integer>jsonb_array_length(CASE WHEN m->'intent'->>'kind'='object' THEN m#>'{object_program,commands}'
   ELSE m#>'{registration_program,commands}' END)) THEN
  RAISE EXCEPTION 'resource write outside active object command' USING ERRCODE='42501';END IF;
 PERFORM kaname._authority_resource_row_image_v2(w->>'table',w->'old');
 PERFORM kaname._authority_resource_row_image_v2(w->>'table',w->'new');
 IF (w->>'operation'='INSERT' AND (w->'old'<>'null'::jsonb OR w->'new'='null'::jsonb))
 OR (w->>'operation'='DELETE' AND (w->'new'<>'null'::jsonb OR w->'old'='null'::jsonb))
 OR (w->>'operation'='UPDATE' AND (w->'old'='null'::jsonb OR w->'new'='null'::jsonb)) THEN
  RAISE EXCEPTION 'resource producer operation images mismatch' USING ERRCODE='42501';
 END IF;
 IF w->>'class'='output' AND w->>'table' NOT IN ('access_binding_target_members','access_binding_emitted_tuples','resource_mirror','resource_parent_edge','resource_registration_scope','resource_registration_pointer','resource_registration_retirement','producer_source_receipt','public_read_publication','relation_fact','fga_outbox') THEN
  RAISE EXCEPTION 'authored source cannot be resource output' USING ERRCODE='42501';
 END IF;
 FOREACH field IN ARRAY ARRAY['epoch_write_keys','epoch_share_keys','source_guard_write_keys','source_guard_read_keys','binding_epoch_write_scopes','binding_epoch_share_scopes'] LOOP
  empty_allowed:=field LIKE 'binding_epoch_%';
  keys:=kaname._authority_resource_key_array_v2(w->field,empty_allowed);
  all_keys:=kaname._authority_resource_key_array_v2(m->field,empty_allowed);
  -- A preheld exclusive lock also satisfies a read requirement. This does
  -- not promote the row's immediate epoch bumps or acquire another lock.
  IF field IN ('epoch_share_keys','source_guard_read_keys','binding_epoch_share_scopes') THEN
   all_keys:=all_keys||kaname._authority_resource_key_array_v2(m->(CASE field
    WHEN 'epoch_share_keys' THEN 'epoch_write_keys' WHEN 'source_guard_read_keys' THEN 'source_guard_write_keys'
    ELSE 'binding_epoch_write_scopes' END),empty_allowed);
  END IF;
  IF NOT keys<@all_keys THEN RAISE EXCEPTION 'resource row keys exceed private manifest' USING ERRCODE='42501'; END IF;
  is_write:=field IN ('epoch_write_keys','source_guard_write_keys','binding_epoch_write_scopes');
  namespace:=CASE WHEN field LIKE 'source_guard_%' THEN 1262569295 WHEN empty_allowed THEN 1262569297 ELSE 1262569296 END;
  FOREACH k IN ARRAY keys LOOP
   IF namespace=1262569295 AND k !~ '^(role|binding):.+$' THEN
    RAISE EXCEPTION 'invalid resource source guard key' USING ERRCODE='42501';
   END IF;
   PERFORM kaname._authority_resource_preheld_key_v2(namespace,k,is_write);
  END LOOP;
 END LOOP;
 IF cardinality(kaname._authority_resource_key_array_v2(m->'epoch_write_keys'))+
    cardinality(kaname._authority_resource_key_array_v2(m->'epoch_share_keys'))>4096
 OR cardinality(kaname._authority_resource_key_array_v2(m->'source_guard_write_keys'))+
    cardinality(kaname._authority_resource_key_array_v2(m->'source_guard_read_keys'))>4096
 OR cardinality(kaname._authority_resource_key_array_v2(m->'binding_epoch_write_scopes',true))+
    cardinality(kaname._authority_resource_key_array_v2(m->'binding_epoch_share_scopes',true))>4096 THEN
  RAISE EXCEPTION 'resource producer combined key budget exceeded' USING ERRCODE='54000';
 END IF;
 keys:=kaname._authority_resource_key_array_v2(w->'deferred_carrier_roles');
 all_keys:=kaname._authority_resource_key_array_v2(m->'deferred_carrier_roles');
 IF NOT keys<@all_keys THEN RAISE EXCEPTION 'resource deferred roles exceed manifest' USING ERRCODE='42501'; END IF;
 FOREACH k IN ARRAY keys LOOP
  IF NOT ((m->'epoch_write_keys') ? ('carriers:role:'||k))
   OR NOT ((w->'epoch_share_keys') ? ('carrier_latch:role:'||k)) THEN
   RAISE EXCEPTION 'resource deferred carrier keys missing' USING ERRCODE='42501';
  END IF;
  PERFORM kaname._authority_resource_preheld_key_v2(1262569296,'carriers:role:'||k,true);
 END LOOP;
 IF w->>'class'='output' THEN
  IF jsonb_array_length(w->'epoch_write_keys')=0 OR jsonb_array_length(w->'deferred_carrier_roles')<>0
   OR EXISTS(SELECT 1 FROM jsonb_array_elements_text(w->'epoch_write_keys') AS output_epoch(value) WHERE output_epoch.value NOT LIKE 'object:%' AND output_epoch.value NOT LIKE 'scope:%')
   OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements_text(w->'epoch_write_keys') AS output_epoch(value) WHERE output_epoch.value LIKE 'object:%')
   OR (w->'binding_epoch_write_scopes') ? '' THEN
   RAISE EXCEPTION 'resource output requires exact object and scoped epochs' USING ERRCODE='42501';
  END IF;
 ELSE
  -- Минимальные SOURCE guards выводятся из самой строки, без lookup.
  FOR image IN SELECT value FROM jsonb_array_elements(jsonb_build_array(w->'old',w->'new')) WHERE value<>'null'::jsonb LOOP
   required_key:=CASE w->>'table'
    WHEN 'roles' THEN 'role:'||(image->>'id')
    WHEN 'access_bindings' THEN 'binding:'||(image->>'id')
    WHEN 'access_binding_subjects' THEN 'binding:'||(image->>'binding_id')
    WHEN 'access_binding_target_members' THEN 'binding:'||(image->>'binding_id')
    WHEN 'access_binding_emitted_tuples' THEN 'binding:'||(image->>'binding_id')
    WHEN 'role_rule_selectors' THEN 'role:'||(image->>'role_id')
    WHEN 'role_selector_verbs_pending' THEN 'role:'||(image->>'role_id')
    WHEN 'role_verb' THEN 'role:'||(image->>'role_id')
    WHEN 'role_rule_ref' THEN 'role:'||(image->>'role_id')
    WHEN 'role_create_binding_rule' THEN 'role:'||(image->>'role_id')
    WHEN 'role_bind_role_rule' THEN 'role:'||(image->>'role_id')
    ELSE NULL END;
   IF required_key IS NOT NULL AND NOT ((w->'source_guard_write_keys') ? required_key) THEN
    RAISE EXCEPTION 'resource source exclusive identity guard missing' USING ERRCODE='42501';
   END IF;
  END LOOP;
 END IF;
END $body$::text)),
        ('_authority_producer_resource_v2()','253224c60e5e78f0c262098f431f96b70000b84d5c184b71f7e00e0a674f0491','eb65f305291505ff8cd3400b5aa9257d86613f97a71aa83326524e82ee3b151b',to_jsonb($body$
DECLARE storage oid; consumer jsonb; manifest jsonb;
BEGIN
 -- Чтение private selector не приобретает locks. Подлинность Resource proof
 -- проверяет manifest getter; обычная ветка ниже проверяет signed attestation.
 storage:=to_regclass('pg_temp.kaname_authority_consumer');
 IF storage IS NULL THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c WHERE c.oid=storage
  AND c.relowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
  AND c.relkind='r' AND c.relpersistence='t') THEN
  RAISE EXCEPTION 'untrusted producer consumer storage' USING ERRCODE='42501';
 END IF;
 SELECT to_jsonb(c) INTO consumer FROM pg_temp.kaname_authority_consumer c;
 IF consumer IS NULL THEN RETURN NULL; END IF;
 IF consumer->>'profile' IN ('resource_pending','resource_source_pending') THEN
  manifest:=kaname._authority_resource_manifest_v2();
  IF manifest->>'state' IS DISTINCT FROM 'body' THEN
   RAISE EXCEPTION 'resource producer requires body state' USING ERRCODE='42501';
  END IF;
  IF jsonb_typeof(manifest->'writes') IS DISTINCT FROM 'array' THEN
   RAISE EXCEPTION 'resource producer writes missing' USING ERRCODE='42501';
  END IF;
  IF jsonb_array_length(manifest->'writes')>100000 THEN
   RAISE EXCEPTION 'resource producer writes budget exceeded' USING ERRCODE='54000';
  END IF;
  RETURN manifest;
 END IF;
 RETURN NULL;
END $body$::text)),
        ('_authority_resource_manifest_v2()','27ab08452bc8b5ba859822d6c896b232007ab623dd4edcd90fa1e31365ef67f1','5f1ae33ca6f16c501858aaedfa13ed39cc44a89611641e7cfdbb23da5335e2e9',to_jsonb($body$
DECLARE proof jsonb; manifest jsonb; storage oid; relation_missing boolean; advisory_missing boolean;
BEGIN
 proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'resource'
 OR proof->>'purpose' IS DISTINCT FROM 'participant'
 OR coalesce(proof->>'consumer_profile','') NOT IN ('resource_pending','resource_source_pending')
 OR proof->>'consumer_abi' IS DISTINCT FROM '2' THEN
  RAISE EXCEPTION 'resource private admission required' USING ERRCODE='42501';
 END IF;
 storage:=to_regclass('pg_temp.kaname_authority_resource_manifest');
 IF storage IS NULL OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c
  WHERE c.oid=storage AND c.relowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
  AND c.relpersistence='t' AND c.relkind='r') THEN
  RAISE EXCEPTION 'resource private manifest missing' USING ERRCODE='42501';
 END IF;
 SELECT to_jsonb(m) INTO STRICT manifest FROM pg_temp.kaname_authority_resource_manifest m;
 IF manifest->>'abi' IS DISTINCT FROM '2'
 OR manifest->>'backend' IS DISTINCT FROM proof->>'backend'
 OR manifest->>'transaction_id' IS DISTINCT FROM proof->>'transaction_id'
 OR manifest->>'invoker_oid' IS DISTINCT FROM proof->>'invoker_oid'
 OR manifest->>'nonce' IS DISTINCT FROM proof->>'nonce'
 OR manifest->>'model_id' IS DISTINCT FROM proof->>'model_id'
 OR manifest->>'catalog_id' IS DISTINCT FROM proof->>'catalog_id'
 OR manifest->>'projector_version' IS DISTINCT FROM proof->>'projector_version'
 OR manifest->>'mode' IS DISTINCT FROM proof->>'mode'
 OR manifest->>'consumer_profile' IS DISTINCT FROM proof->>'consumer_profile'
 OR manifest->'accounts' IS DISTINCT FROM proof->'accounts'
 OR manifest->>'state' IS NULL OR manifest->>'state' NOT IN ('prepared','grant_pending','final','body')
 OR jsonb_typeof(manifest->'intent') IS DISTINCT FROM 'object'
 OR jsonb_typeof(manifest->'held_relations') IS DISTINCT FROM 'array'
 OR jsonb_typeof(manifest->'held_advisory') IS DISTINCT FROM 'array'
 OR jsonb_array_length(manifest->'held_relations')>256
 OR jsonb_array_length(manifest->'held_advisory')>4096 THEN
  RAISE EXCEPTION 'resource private manifest mismatch' USING ERRCODE='42501';
 END IF;
 -- Проверяем все серверные свидетели по свежему снимку lock manager.
 -- MATERIALIZED читает pg_locks один раз на вызов этой функции.
 WITH held AS MATERIALIZED (
  SELECT l.locktype,l.relation,l.classid,l.objid,l.objsubid,l.mode
  FROM pg_catalog.pg_locks l
  WHERE l.pid=pg_backend_pid()
   AND l.database=(SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname=current_database())
   AND l.locktype IN ('relation','advisory') AND l.granted
 ), relation_check AS MATERIALIZED (
  SELECT EXISTS(SELECT FROM jsonb_array_elements(manifest->'held_relations') AS w(item)
   WHERE NOT EXISTS(SELECT FROM held h WHERE h.locktype='relation'
    AND h.relation=(w.item->>'oid')::oid AND h.mode=w.item->>'mode'
    OFFSET 0)) AS missing
 )
 -- Сначала проверяем relation. OFFSET 0 сохраняет проверку каждого
 -- свидетеля до перехода к следующему по уже материализованному набору.
 SELECT r.missing,CASE WHEN r.missing THEN false ELSE
  EXISTS(SELECT FROM jsonb_array_elements(manifest->'held_advisory') AS w(item)
   WHERE NOT EXISTS(SELECT FROM held h WHERE h.locktype='advisory'
    AND h.classid=(w.item->>'classid')::oid AND h.objid=(w.item->>'objid')::oid
    AND h.objsubid=(w.item->>'objsubid')::smallint AND h.mode=w.item->>'mode'
    OFFSET 0))
  END INTO relation_missing,advisory_missing FROM relation_check r;
 IF relation_missing THEN
  RAISE EXCEPTION 'resource preheld relation lock missing' USING ERRCODE='42501';
 END IF;
 IF advisory_missing THEN
  RAISE EXCEPTION 'resource preheld advisory lock missing' USING ERRCODE='42501';
 END IF;
 IF manifest->>'state' IN ('grant_pending','final','body') AND (
  manifest->'decision_at' IS DISTINCT FROM proof->'decision_at'
  OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
 ) THEN RAISE EXCEPTION 'resource final clock mismatch' USING ERRCODE='42501'; END IF;
 IF manifest->>'state'='grant_pending' AND (
  proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'writer_contract' IS DISTINCT FROM '2'
  OR proof->>'consumer_profile' IS DISTINCT FROM 'resource_pending'
  OR NOT coalesce(isfinite((manifest->>'decision_at')::timestamptz),false)
  OR manifest#>'{intent,Action}' IS DISTINCT FROM '1'::jsonb OR (manifest->'intent') ? 'kind'
  OR jsonb_typeof(manifest#>'{registration_certificate,initial_access_labels}') IS DISTINCT FROM 'object'
  OR manifest#>'{intent,InitialAccessLabels}' IS DISTINCT FROM manifest#>'{registration_certificate,initial_access_labels}'
  OR manifest->'writes' IS DISTINCT FROM '[]'::jsonb
  OR manifest->'registration_program' IS DISTINCT FROM 'null'::jsonb
  OR manifest->'registration_program_claimed' IS DISTINCT FROM 'false'::jsonb
  OR manifest->'object_command' IS DISTINCT FROM '0'::jsonb
  OR jsonb_typeof(manifest#>'{registration_authority,initial_grant_enrollment}') IS DISTINCT FROM 'object'
  OR (manifest#>>'{registration_authority,initial_grant_enrollment,nonce}',
      manifest#>>'{registration_authority,initial_grant_enrollment,backend}',
      manifest#>>'{registration_authority,initial_grant_enrollment,transaction_id}',
      manifest#>>'{registration_authority,initial_grant_enrollment,invoker_oid}',
      manifest#>>'{registration_authority,initial_grant_enrollment,invoker_name}')
    IS DISTINCT FROM (manifest->>'nonce',manifest->>'backend',manifest->>'transaction_id',manifest->>'invoker_oid',session_user::text)
 ) THEN RAISE EXCEPTION 'protected registration pending manifest differs' USING ERRCODE='42501';END IF;
 RETURN manifest;
END $body$::text))
    ) AS edits(signature,prior,installed,body_edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'resource manifest projection predecessor differs for %',fn USING ERRCODE='55000';
        END IF;
        IF jsonb_typeof(item.body_edits)='string' THEN
            body:=item.body_edits#>>'{}';
        ELSE
            body:=original;
            FOR change IN SELECT e.value FROM jsonb_array_elements(item.body_edits) WITH ORDINALITY e(value,position)
                ORDER BY e.position
            LOOP
                needle:=change->>0;
                IF octet_length(needle)=0 OR octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
                    RAISE EXCEPTION 'resource manifest projection edit differs for %',fn USING ERRCODE='55000';
                END IF;
                body:=replace(body,needle,change->>1);
            END LOOP;
        END IF;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
           OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'resource manifest projection intended body differs for %',fn USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
           IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'resource manifest projection installed body differs for %',fn USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
       OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'resource manifest projection installed storage differs' USING ERRCODE='55000';
    END IF;
END;
$repin$;
-- +goose StatementEnd

DROP FUNCTION kaname._authority_resource_match_selector_v1(jsonb,jsonb,integer,jsonb,text,text,jsonb,jsonb);
DROP FUNCTION kaname._authority_resource_validate_write_projection_v1(jsonb,jsonb,boolean,integer,jsonb);
DROP FUNCTION kaname._authority_resource_producer_projection_v1(text);
DROP FUNCTION kaname._authority_resource_manifest_projection_v1(text,integer);
