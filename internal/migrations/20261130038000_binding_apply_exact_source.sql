-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_binding_access_label_source_v1(
 p_mutation text,p_actor_type text,p_actor_id text,p_scope_kind text,p_scope_id text,p_definition uuid,
 p_at timestamptz,p_binding text,p_recipient_type text,p_recipient_id text,p_rule_fp text,p_role text,
 p_binding_xmin text,p_binding_ctid text,p_role_xmin text,p_role_ctid text,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $source$
DECLARE
 proof jsonb;header jsonb;program record;definition jsonb;verdict jsonb;
 fixed_rows constant integer:=9;fixed_reads constant integer:=8;used_rows integer;
BEGIN
 IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
  OR p_at IS NULL OR NOT isfinite(p_at) OR p_binding IS NOT DISTINCT FROM p_mutation
  OR num_nonnulls(p_role,p_binding_xmin,p_binding_ctid,p_role_xmin,p_role_ctid)<>5 THEN
  RAISE EXCEPTION 'binding apply lacks an exact OLD source' USING ERRCODE='42501';END IF;
 IF p_rows IS NULL OR p_rows NOT BETWEEN 17 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 10 AND 4096 THEN
  RAISE EXCEPTION 'binding apply source read budget exhausted' USING ERRCODE='54000';END IF;
 SELECT q.proof,q.header INTO STRICT proof,header FROM kaname._authority_sequence_probe_v3() q;
 IF proof->>'writer_contract' IS DISTINCT FROM '2' OR proof->>'kind' IS DISTINCT FROM 'binding'
  OR proof->>'purpose' IS DISTINCT FROM 'decision' OR header->>'family' IS DISTINCT FROM 'binding'
  OR header#>>'{frozen,mode}' NOT IN ('authorize','create')
  OR jsonb_typeof(header->'selected') IS DISTINCT FROM 'array'
  OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM p_at THEN
  RAISE EXCEPTION 'binding apply requires its finalized decision' USING ERRCODE='42501';END IF;
 SELECT s.frozen,s.decision_at,s.staged_decision_at INTO STRICT program
 FROM pg_temp.kaname_authority_sequence_program s WHERE s.singleton AND s.nonce=(header->>'nonce')::uuid;
 IF program.frozen->>'id' IS DISTINCT FROM p_mutation OR program.decision_at IS DISTINCT FROM p_at
  OR program.staged_decision_at IS NULL OR program.decision_at<=program.staged_decision_at
  OR program.frozen->'access_label_actor' IS DISTINCT FROM jsonb_build_object('type',p_actor_type,'id',p_actor_id)
  OR program.frozen#>>'{access_label_definition_holds,scope_kind}' IS DISTINCT FROM p_scope_kind
  OR program.frozen#>>'{access_label_definition_holds,scope_id}' IS DISTINCT FROM p_scope_id THEN
  RAISE EXCEPTION 'binding apply source differs from the held request' USING ERRCODE='42501';END IF;
 IF header#>>'{frozen,mode}'='create' AND NOT EXISTS(
   SELECT FROM pg_temp.kaname_authority_sequence_effects e WHERE e.nonce=(header->>'nonce')::uuid
    AND e.ordinal=1 AND e.selected AND NOT (e.registered OR e.claimed OR e.consumed)) THEN
  RAISE EXCEPTION 'binding apply source requires pre-write state' USING ERRCODE='42501';END IF;
 definition:=program.frozen#>ARRAY['access_label_definition_index',p_definition::text];
 IF definition IS NULL OR definition->'applicable' IS DISTINCT FROM 'true'::jsonb THEN
  RETURN jsonb_build_object('allowed',false,'rows',17,'reads',10);
 END IF;
 IF NOT EXISTS(SELECT FROM ONLY kaname.authority_access_label_definition d
   WHERE d.id=p_definition AND d.scope_kind=p_scope_kind AND d.scope_id=p_scope_id
     AND d.xmin::text=definition->>'xmin' AND d.ctid::text=definition->>'ctid'
     AND d.revision=(definition->>'revision')::bigint) THEN
  RAISE EXCEPTION 'binding apply definition changed under the hold' USING ERRCODE='40001';END IF;
 verdict:=kaname._authority_access_label_source_check_v2(
  p_actor_type,p_actor_id,p_scope_kind,p_scope_id,p_definition,p_binding,p_recipient_type,p_recipient_id,p_rule_fp,
  p_at,p_rows-fixed_rows,p_role,p_binding_xmin,p_binding_ctid,p_role_xmin,p_role_ctid);
 used_rows:=fixed_rows+(verdict->>'rows')::integer;
 IF jsonb_typeof(verdict->'allowed') IS DISTINCT FROM 'boolean' OR used_rows IS NULL
  OR used_rows NOT BETWEEN 17 AND p_rows OR (verdict->>'reads')::integer IS DISTINCT FROM 2 THEN
  RAISE EXCEPTION 'binding apply source budget differs' USING ERRCODE='54000';END IF;
 RETURN jsonb_build_object('allowed',verdict->'allowed','rows',used_rows,'reads',fixed_reads+2);
END;
$source$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure:='kaname.authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)'::regprocedure;grantee record;
BEGIN
 FOR grantee IN SELECT DISTINCT a.grantee,r.rolname FROM pg_catalog.pg_proc p
  CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
  LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s',fn,
   CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE format('%I',grantee.rolname) END);
 END LOOP;
 FOR grantee IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
  CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
  WHERE p.oid='kaname.authority_binding_sequence_prepare_v3(text,jsonb)'::regprocedure
   AND a.grantee<>p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable LOOP
  EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,grantee.rolname);
 END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding_apply$
DECLARE
    item record;
    edit jsonb;
    fn regprocedure;
    original text;
    updated text;
    definition text;
    needle text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding apply storage is incompatible before migration' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_binding_sequence_prepare_v3(text,jsonb)',
         '5968d1c7ce66f4a753aa0fa25fb05de0e3b96bdc4c864695d9ef19e2f2c799a3',
         '709cd8ba5f44dba69b801c14acd0f0f534597721b03e3067b150a335791b3f99',
         jsonb_build_array(
          jsonb_build_array($body$definition_holds jsonb;frozen jsonb;$body$,$body$definition_holds jsonb;frozen jsonb;actor jsonb;definition_index jsonb;$body$),
          jsonb_build_array($body$ IF p_mode='authorize' THEN
  IF p_input-ARRAY['id']<>'{}' THEN RAISE EXCEPTION 'authorization cannot carry mutation fields' USING ERRCODE='42501';END IF;$body$,$body$ -- Только оба пути Apply принимают общий prepaid budget и actor.
 IF p_mode IN ('authorize','create') AND p_input ? '_access_label_prepaid' THEN
   prepaid:=p_input->'_access_label_prepaid';
   IF jsonb_typeof(prepaid) IS DISTINCT FROM 'object'
    OR prepaid-ARRAY['rows','reads']<>'{}'::jsonb
    OR jsonb_typeof(prepaid->'rows') IS DISTINCT FROM 'number'
    OR jsonb_typeof(prepaid->'reads') IS DISTINCT FROM 'number' THEN
    RAISE EXCEPTION 'binding access label budget envelope is not closed' USING ERRCODE='23514';END IF;
   prepaid_rows:=(prepaid->>'rows')::integer;prepaid_reads:=(prepaid->>'reads')::integer;
   IF prepaid_rows NOT BETWEEN 0 AND 100000 OR prepaid_reads NOT BETWEEN 0 AND 4096 THEN
    RAISE EXCEPTION 'binding access label prepaid cap exceeded' USING ERRCODE='54000';END IF;
   p_input:=p_input-'_access_label_prepaid';
 END IF;
 IF p_mode IN ('authorize','create') AND p_input ? '_access_label_actor' THEN
  actor:=p_input->'_access_label_actor';
  IF jsonb_typeof(actor) IS DISTINCT FROM 'object' OR actor-ARRAY['type','id']<>'{}'::jsonb
   OR actor->>'type' IS NULL OR actor->>'type' NOT IN ('user','service_account')
   OR coalesce(actor->>'id','')='' OR (actor->>'id')~'[:#*[:space:][:cntrl:]]' THEN
   RAISE EXCEPTION 'binding apply actor is invalid' USING ERRCODE='23514';END IF;
  p_input:=p_input-'_access_label_actor';
 END IF;
 IF p_mode='authorize' THEN
  IF actor IS NULL OR prepaid_rows=0 THEN
   IF p_input-ARRAY['id']<>'{}' OR actor IS NOT NULL OR prepaid IS NOT NULL THEN
    RAISE EXCEPTION 'authorization cannot carry mutation fields' USING ERRCODE='42501';END IF;
  ELSE
   IF p_input-ARRAY['id','role_id','resource_type','resource_id']<>'{}'::jsonb THEN
    RAISE EXCEPTION 'binding apply authorization input is not closed' USING ERRCODE='42501';END IF;
   SELECT to_jsonb(r),r.xmin::text,r.ctid::text INTO STRICT role_row,role_xmin,role_ctid
    FROM kaname.roles r WHERE r.id=p_input->>'role_id' FOR SHARE;
   definition_holds:=kaname.authority_access_label_binding_definitions_prepare_v1(
    role_row,role_xmin,role_ctid,p_input->>'resource_type',p_input->>'resource_id',prepaid_rows,prepaid_reads);
  END IF;$body$),
          jsonb_build_array($body$  -- Только create принимает отдельный budget envelope. Он не становится
  -- полем access_bindings и не ослабляет прежнюю закрытую mutation mask.
  IF p_input ? '_access_label_prepaid' THEN
   prepaid:=p_input->'_access_label_prepaid';
   IF jsonb_typeof(prepaid) IS DISTINCT FROM 'object'
    OR prepaid-ARRAY['rows','reads']<>'{}'::jsonb
    OR jsonb_typeof(prepaid->'rows') IS DISTINCT FROM 'number'
    OR jsonb_typeof(prepaid->'reads') IS DISTINCT FROM 'number' THEN
    RAISE EXCEPTION 'binding access label budget envelope is not closed' USING ERRCODE='23514';END IF;
   prepaid_rows:=(prepaid->>'rows')::integer;prepaid_reads:=(prepaid->>'reads')::integer;
   IF prepaid_rows NOT BETWEEN 0 AND 100000 OR prepaid_reads NOT BETWEEN 0 AND 4096 THEN
    RAISE EXCEPTION 'binding access label prepaid cap exceeded' USING ERRCODE='54000';END IF;
   p_input:=p_input-'_access_label_prepaid';
  END IF;
  IF p_input-ARRAY['id','subject_type'$body$,$body$  IF p_input-ARRAY['id','subject_type'$body$),
          jsonb_build_array($body$ IF definition_holds->'definitions'<>'[]'::jsonb THEN
  frozen:=frozen||jsonb_build_object('access_label_definition_holds',definition_holds);
 END IF;$body$,$body$ IF definition_holds->'definitions'<>'[]'::jsonb THEN
  frozen:=frozen||jsonb_build_object('access_label_definition_holds',definition_holds);
  IF actor IS NOT NULL THEN
   SELECT jsonb_object_agg(d.value->>'id',d.value) INTO definition_index
    FROM jsonb_array_elements(definition_holds->'definitions') d;
   frozen:=frozen||jsonb_build_object('access_label_actor',actor,'access_label_definition_index',definition_index);
  END IF;
 END IF;$body$))),
        ('authority_protocol_grant_runtime(regrole)',
         '524976d0f58dff2732037db4f65291423b7e2129e384f8892176be24503c2e62',
         '9ca91aef7009c295cfc9601e1a19301177318a1001b1923b8c0a5b85746d2a8c',
         jsonb_build_array(
          jsonb_build_array($body$  'authority_binding_sequence_finalize_v3()',$body$,$body$  'authority_binding_sequence_finalize_v3()',
  'authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)',$body$))),
        ('_authority_crud_storage_v3()',
         'e5f2f30db395a6d9cfd996aa43e0f6011236239a650963ca58ae112e0c16bda9',
         '0cae96997b446da329f599e7c6374a209bc8232417769f0915d713f8eb5812d4',
         jsonb_build_array(
          jsonb_build_array($body$5968d1c7ce66f4a753aa0fa25fb05de0e3b96bdc4c864695d9ef19e2f2c799a3$body$,$body$709cd8ba5f44dba69b801c14acd0f0f534597721b03e3067b150a335791b3f99$body$),
          jsonb_build_array($body$524976d0f58dff2732037db4f65291423b7e2129e384f8892176be24503c2e62$body$,$body$9ca91aef7009c295cfc9601e1a19301177318a1001b1923b8c0a5b85746d2a8c$body$),
          jsonb_build_array($body$ ('authority_binding_sequence_finalize_v3()','51e4b66f099b3b7c0a5f144af2ae540b5dbe72d00c52a170cfc7ec2e43f87fdb',true,'v',true,'export'),$body$,$body$ ('authority_binding_sequence_finalize_v3()','51e4b66f099b3b7c0a5f144af2ae540b5dbe72d00c52a170cfc7ec2e43f87fdb',true,'v',true,'export'),
 ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','357cf67b2575b60fc3d76c653ca56e63fff376265c46db85ce0fa2768c94e923',true,'v',true,'export'),$body$),
          jsonb_build_array($body$  ('authority_access_label_role_checkpoint_read_v1(text,text,text,integer)','jsonb',4,ARRAY['p_role_id','p_xmin','p_ctid','p_rows']),$body$,$body$  ('authority_access_label_role_checkpoint_read_v1(text,text,text,integer)','jsonb',4,ARRAY['p_role_id','p_xmin','p_ctid','p_rows']),
  ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','jsonb',18,ARRAY['p_mutation','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads']),$body$))),
        ('_authority_full_contract_storage_v3()',
         '22b2a2a736e8e9ab7af5eaeffcfd67cffef7a3c7193af27079dbe602bbd894f1',
         '0ea1176fedc877e5f90c298080c557ab99dbce77a9e5f39f3e2a1987b51b8ed6',
         jsonb_build_array(
          jsonb_build_array($body$e5f2f30db395a6d9cfd996aa43e0f6011236239a650963ca58ae112e0c16bda9$body$,$body$0cae96997b446da329f599e7c6374a209bc8232417769f0915d713f8eb5812d4$body$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'f8058cfe8b88aa3ca9d729359211bae3c7c0df41d4d301f353617b99323162e4',
         'f4dc8b25061050e2f76a9e3db0ff2e832a67c0764cc3f6c102c665f711f90f35',
         jsonb_build_array(
          jsonb_build_array($body$e5f2f30db395a6d9cfd996aa43e0f6011236239a650963ca58ae112e0c16bda9$body$,$body$0cae96997b446da329f599e7c6374a209bc8232417769f0915d713f8eb5812d4$body$),
          jsonb_build_array($body$22b2a2a736e8e9ab7af5eaeffcfd67cffef7a3c7193af27079dbe602bbd894f1$body$,$body$0ea1176fedc877e5f90c298080c557ab99dbce77a9e5f39f3e2a1987b51b8ed6$body$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'b99d1dad0ccf95a6b985b5c1fb4cff53e348b9b5aa181868dd044930c78cec92',
         '49418e7450b8fd20bdd9950b23983ef2f84ea9556fd613d6505cac74e15ee4d1',
         jsonb_build_array(
          jsonb_build_array($body$22b2a2a736e8e9ab7af5eaeffcfd67cffef7a3c7193af27079dbe602bbd894f1$body$,$body$0ea1176fedc877e5f90c298080c557ab99dbce77a9e5f39f3e2a1987b51b8ed6$body$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '2b15dd9927a9402fbfd594b08b6d572bf8767c3165782210ad78367a1e85ea90',
         '7643a3ec43b283254fdee050e01318cec7cee2e34bb3018317ccb8a95b11e0f9',
         jsonb_build_array(
          jsonb_build_array($body$b99d1dad0ccf95a6b985b5c1fb4cff53e348b9b5aa181868dd044930c78cec92$body$,$body$49418e7450b8fd20bdd9950b23983ef2f84ea9556fd613d6505cac74e15ee4d1$body$)))
    ) AS patches(signature,old_hash,new_hash,edits) LOOP
        fn:=pg_catalog.to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.old_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding apply source % changed', item.signature USING ERRCODE='55000';
        END IF;
        updated:=original;
        FOR edit IN SELECT value FROM pg_catalog.jsonb_array_elements(item.edits) LOOP
            needle:=edit->>0;
            IF octet_length(updated)-octet_length(replace(updated,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'binding apply source edit is ambiguous for %', item.signature USING ERRCODE='55000';
            END IF;
            updated:=replace(updated,needle,edit->>1);
        END LOOP;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'binding apply body does not match its hash for %', item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,updated);
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn) IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'installed binding apply body differs for %', item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding apply storage is incompatible after migration' USING ERRCODE='55000';
    END IF;
END;
$binding_apply$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $binding_apply$
DECLARE
    item record;
    edit jsonb;
    fn regprocedure;
    original text;
    updated text;
    definition text;
    needle text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_drain();
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding apply storage is incompatible before migration' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '7643a3ec43b283254fdee050e01318cec7cee2e34bb3018317ccb8a95b11e0f9',
         '2b15dd9927a9402fbfd594b08b6d572bf8767c3165782210ad78367a1e85ea90',
         jsonb_build_array(
          jsonb_build_array($body$49418e7450b8fd20bdd9950b23983ef2f84ea9556fd613d6505cac74e15ee4d1$body$,$body$b99d1dad0ccf95a6b985b5c1fb4cff53e348b9b5aa181868dd044930c78cec92$body$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '49418e7450b8fd20bdd9950b23983ef2f84ea9556fd613d6505cac74e15ee4d1',
         'b99d1dad0ccf95a6b985b5c1fb4cff53e348b9b5aa181868dd044930c78cec92',
         jsonb_build_array(
          jsonb_build_array($body$0ea1176fedc877e5f90c298080c557ab99dbce77a9e5f39f3e2a1987b51b8ed6$body$,$body$22b2a2a736e8e9ab7af5eaeffcfd67cffef7a3c7193af27079dbe602bbd894f1$body$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'f4dc8b25061050e2f76a9e3db0ff2e832a67c0764cc3f6c102c665f711f90f35',
         'f8058cfe8b88aa3ca9d729359211bae3c7c0df41d4d301f353617b99323162e4',
         jsonb_build_array(
          jsonb_build_array($body$0ea1176fedc877e5f90c298080c557ab99dbce77a9e5f39f3e2a1987b51b8ed6$body$,$body$22b2a2a736e8e9ab7af5eaeffcfd67cffef7a3c7193af27079dbe602bbd894f1$body$),
          jsonb_build_array($body$0cae96997b446da329f599e7c6374a209bc8232417769f0915d713f8eb5812d4$body$,$body$e5f2f30db395a6d9cfd996aa43e0f6011236239a650963ca58ae112e0c16bda9$body$))),
        ('_authority_full_contract_storage_v3()',
         '0ea1176fedc877e5f90c298080c557ab99dbce77a9e5f39f3e2a1987b51b8ed6',
         '22b2a2a736e8e9ab7af5eaeffcfd67cffef7a3c7193af27079dbe602bbd894f1',
         jsonb_build_array(
          jsonb_build_array($body$0cae96997b446da329f599e7c6374a209bc8232417769f0915d713f8eb5812d4$body$,$body$e5f2f30db395a6d9cfd996aa43e0f6011236239a650963ca58ae112e0c16bda9$body$))),
        ('_authority_crud_storage_v3()',
         '0cae96997b446da329f599e7c6374a209bc8232417769f0915d713f8eb5812d4',
         'e5f2f30db395a6d9cfd996aa43e0f6011236239a650963ca58ae112e0c16bda9',
         jsonb_build_array(
          jsonb_build_array($body$  ('authority_access_label_role_checkpoint_read_v1(text,text,text,integer)','jsonb',4,ARRAY['p_role_id','p_xmin','p_ctid','p_rows']),
  ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','jsonb',18,ARRAY['p_mutation','p_actor_type','p_actor_id','p_scope_kind','p_scope_id','p_definition','p_at','p_binding','p_recipient_type','p_recipient_id','p_rule_fp','p_role','p_binding_xmin','p_binding_ctid','p_role_xmin','p_role_ctid','p_rows','p_reads']),$body$,$body$  ('authority_access_label_role_checkpoint_read_v1(text,text,text,integer)','jsonb',4,ARRAY['p_role_id','p_xmin','p_ctid','p_rows']),$body$),
          jsonb_build_array($body$ ('authority_binding_sequence_finalize_v3()','51e4b66f099b3b7c0a5f144af2ae540b5dbe72d00c52a170cfc7ec2e43f87fdb',true,'v',true,'export'),
 ('authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)','357cf67b2575b60fc3d76c653ca56e63fff376265c46db85ce0fa2768c94e923',true,'v',true,'export'),$body$,$body$ ('authority_binding_sequence_finalize_v3()','51e4b66f099b3b7c0a5f144af2ae540b5dbe72d00c52a170cfc7ec2e43f87fdb',true,'v',true,'export'),$body$),
          jsonb_build_array($body$9ca91aef7009c295cfc9601e1a19301177318a1001b1923b8c0a5b85746d2a8c$body$,$body$524976d0f58dff2732037db4f65291423b7e2129e384f8892176be24503c2e62$body$),
          jsonb_build_array($body$709cd8ba5f44dba69b801c14acd0f0f534597721b03e3067b150a335791b3f99$body$,$body$5968d1c7ce66f4a753aa0fa25fb05de0e3b96bdc4c864695d9ef19e2f2c799a3$body$))),
        ('authority_protocol_grant_runtime(regrole)',
         '9ca91aef7009c295cfc9601e1a19301177318a1001b1923b8c0a5b85746d2a8c',
         '524976d0f58dff2732037db4f65291423b7e2129e384f8892176be24503c2e62',
         jsonb_build_array(
          jsonb_build_array($body$  'authority_binding_sequence_finalize_v3()',
  'authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer)',$body$,$body$  'authority_binding_sequence_finalize_v3()',$body$))),
        ('authority_binding_sequence_prepare_v3(text,jsonb)',
         '709cd8ba5f44dba69b801c14acd0f0f534597721b03e3067b150a335791b3f99',
         '5968d1c7ce66f4a753aa0fa25fb05de0e3b96bdc4c864695d9ef19e2f2c799a3',
         jsonb_build_array(
          jsonb_build_array($body$ IF definition_holds->'definitions'<>'[]'::jsonb THEN
  frozen:=frozen||jsonb_build_object('access_label_definition_holds',definition_holds);
  IF actor IS NOT NULL THEN
   SELECT jsonb_object_agg(d.value->>'id',d.value) INTO definition_index
    FROM jsonb_array_elements(definition_holds->'definitions') d;
   frozen:=frozen||jsonb_build_object('access_label_actor',actor,'access_label_definition_index',definition_index);
  END IF;
 END IF;$body$,$body$ IF definition_holds->'definitions'<>'[]'::jsonb THEN
  frozen:=frozen||jsonb_build_object('access_label_definition_holds',definition_holds);
 END IF;$body$),
          jsonb_build_array($body$  IF p_input-ARRAY['id','subject_type'$body$,$body$  -- Только create принимает отдельный budget envelope. Он не становится
  -- полем access_bindings и не ослабляет прежнюю закрытую mutation mask.
  IF p_input ? '_access_label_prepaid' THEN
   prepaid:=p_input->'_access_label_prepaid';
   IF jsonb_typeof(prepaid) IS DISTINCT FROM 'object'
    OR prepaid-ARRAY['rows','reads']<>'{}'::jsonb
    OR jsonb_typeof(prepaid->'rows') IS DISTINCT FROM 'number'
    OR jsonb_typeof(prepaid->'reads') IS DISTINCT FROM 'number' THEN
    RAISE EXCEPTION 'binding access label budget envelope is not closed' USING ERRCODE='23514';END IF;
   prepaid_rows:=(prepaid->>'rows')::integer;prepaid_reads:=(prepaid->>'reads')::integer;
   IF prepaid_rows NOT BETWEEN 0 AND 100000 OR prepaid_reads NOT BETWEEN 0 AND 4096 THEN
    RAISE EXCEPTION 'binding access label prepaid cap exceeded' USING ERRCODE='54000';END IF;
   p_input:=p_input-'_access_label_prepaid';
  END IF;
  IF p_input-ARRAY['id','subject_type'$body$),
          jsonb_build_array($body$ -- Только оба пути Apply принимают общий prepaid budget и actor.
 IF p_mode IN ('authorize','create') AND p_input ? '_access_label_prepaid' THEN
   prepaid:=p_input->'_access_label_prepaid';
   IF jsonb_typeof(prepaid) IS DISTINCT FROM 'object'
    OR prepaid-ARRAY['rows','reads']<>'{}'::jsonb
    OR jsonb_typeof(prepaid->'rows') IS DISTINCT FROM 'number'
    OR jsonb_typeof(prepaid->'reads') IS DISTINCT FROM 'number' THEN
    RAISE EXCEPTION 'binding access label budget envelope is not closed' USING ERRCODE='23514';END IF;
   prepaid_rows:=(prepaid->>'rows')::integer;prepaid_reads:=(prepaid->>'reads')::integer;
   IF prepaid_rows NOT BETWEEN 0 AND 100000 OR prepaid_reads NOT BETWEEN 0 AND 4096 THEN
    RAISE EXCEPTION 'binding access label prepaid cap exceeded' USING ERRCODE='54000';END IF;
   p_input:=p_input-'_access_label_prepaid';
 END IF;
 IF p_mode IN ('authorize','create') AND p_input ? '_access_label_actor' THEN
  actor:=p_input->'_access_label_actor';
  IF jsonb_typeof(actor) IS DISTINCT FROM 'object' OR actor-ARRAY['type','id']<>'{}'::jsonb
   OR actor->>'type' IS NULL OR actor->>'type' NOT IN ('user','service_account')
   OR coalesce(actor->>'id','')='' OR (actor->>'id')~'[:#*[:space:][:cntrl:]]' THEN
   RAISE EXCEPTION 'binding apply actor is invalid' USING ERRCODE='23514';END IF;
  p_input:=p_input-'_access_label_actor';
 END IF;
 IF p_mode='authorize' THEN
  IF actor IS NULL OR prepaid_rows=0 THEN
   IF p_input-ARRAY['id']<>'{}' OR actor IS NOT NULL OR prepaid IS NOT NULL THEN
    RAISE EXCEPTION 'authorization cannot carry mutation fields' USING ERRCODE='42501';END IF;
  ELSE
   IF p_input-ARRAY['id','role_id','resource_type','resource_id']<>'{}'::jsonb THEN
    RAISE EXCEPTION 'binding apply authorization input is not closed' USING ERRCODE='42501';END IF;
   SELECT to_jsonb(r),r.xmin::text,r.ctid::text INTO STRICT role_row,role_xmin,role_ctid
    FROM kaname.roles r WHERE r.id=p_input->>'role_id' FOR SHARE;
   definition_holds:=kaname.authority_access_label_binding_definitions_prepare_v1(
    role_row,role_xmin,role_ctid,p_input->>'resource_type',p_input->>'resource_id',prepaid_rows,prepaid_reads);
  END IF;$body$,$body$ IF p_mode='authorize' THEN
  IF p_input-ARRAY['id']<>'{}' THEN RAISE EXCEPTION 'authorization cannot carry mutation fields' USING ERRCODE='42501';END IF;$body$),
          jsonb_build_array($body$definition_holds jsonb;frozen jsonb;actor jsonb;definition_index jsonb;$body$,$body$definition_holds jsonb;frozen jsonb;$body$)))
    ) AS patches(signature,old_hash,new_hash,edits) LOOP
        fn:=pg_catalog.to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.old_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding apply source % changed', item.signature USING ERRCODE='55000';
        END IF;
        updated:=original;
        FOR edit IN SELECT value FROM pg_catalog.jsonb_array_elements(item.edits) LOOP
            needle:=edit->>0;
            IF octet_length(updated)-octet_length(replace(updated,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'binding apply source edit is ambiguous for %', item.signature USING ERRCODE='55000';
            END IF;
            updated:=replace(updated,needle,edit->>1);
        END LOOP;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'binding apply body does not match its hash for %', item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,updated);
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn) IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'installed binding apply body differs for %', item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding apply storage is incompatible after migration' USING ERRCODE='55000';
    END IF;
END;
$binding_apply$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_binding_access_label_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer);
