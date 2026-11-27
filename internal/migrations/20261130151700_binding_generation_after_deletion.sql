-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The physical DELETE trigger witnesses a signed Binding withdrawal or
-- prepared ownership-scope removal. The generation worker uses that receipt
-- even after journal retention and still closes the exact facts and holder fold.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
CREATE TABLE kaname.authority_binding_generation_deletion (
 root_type text NOT NULL,
 root_id text NOT NULL,
 generation uuid NOT NULL,
 journal_id bigint NOT NULL,
 CONSTRAINT authority_binding_generation_deletion_pkey PRIMARY KEY(root_type,root_id,generation),
 CONSTRAINT authority_binding_generation_deletion_type CHECK(root_type='iam.accessBinding'),
 CONSTRAINT authority_binding_generation_deletion_journal CHECK(journal_id>0),
 CONSTRAINT authority_binding_generation_deletion_root FOREIGN KEY(root_type,root_id,generation)
  REFERENCES kaname.authority_access_label_dirty_root(root_type,root_id,generation) ON DELETE CASCADE
);
REVOKE ALL ON kaname.authority_binding_generation_deletion FROM PUBLIC;
-- +goose StatementBegin
DO $witness_acl$
DECLARE grantee record;
BEGIN
 FOR grantee IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_class c
  CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) a JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
  WHERE c.oid='kaname.authority_binding_generation_deletion'::regclass AND a.grantee<>c.relowner LOOP
  EXECUTE format('REVOKE ALL ON kaname.authority_binding_generation_deletion FROM %I',grantee.rolname);
 END LOOP;
END;
$witness_acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding_generation_deletion$
DECLARE patch record; fn regprocedure; previous text; definition text; current_body text; edit jsonb; needle text;
BEGIN
 FOR patch IN SELECT * FROM (VALUES
  ('authority_sequence_origin_v3()','5967a2d8acb0d1dc2dc6efea8124479bdc105c5c8cb59a689809974e7439a244','ac51b64c573842e4bb8ff517e80c6de65923729eaaa33a8abfebf01140d61afd',
   jsonb_build_array(jsonb_build_array($old$DECLARE proof jsonb;program jsonb;actual_origin jsonb;entry jsonb;matched_ordinal integer;matches integer;$old$,$new$DECLARE proof jsonb;program jsonb;actual_origin jsonb;entry jsonb;matched_ordinal integer;matches integer;
 withdrawal jsonb;manifest jsonb;step jsonb;scope_kind text;journal_id bigint;
 dirty_generation uuid;dirty_labels jsonb;$new$),
    jsonb_build_array($old$ IF TG_OP='DELETE' THEN RETURN OLD;END IF;RETURN NEW;$old$,$new$ IF TG_RELID='kaname.access_bindings'::regclass AND TG_OP='DELETE' AND TG_WHEN='BEFORE' THEN
  -- This trigger receives physical OLD. Other writers cannot mint a receipt
  -- merely by supplying JSON to the journal port. The Binding row is already
  -- held for DELETE, so a concurrent protected Update cannot install another
  -- generation after this point.
  BEGIN
   SELECT r.generation,r.new_labels INTO dirty_generation,dirty_labels
   FROM ONLY kaname.authority_access_label_dirty_root r
   WHERE r.root_type='iam.accessBinding' AND r.root_id=OLD.id FOR UPDATE NOWAIT;
  EXCEPTION WHEN lock_not_available THEN
   RAISE EXCEPTION 'binding deletion generation is busy' USING ERRCODE='40001';
  END;
  IF FOUND THEN
   IF dirty_labels IS DISTINCT FROM OLD.access_labels THEN
    RAISE EXCEPTION 'deleted binding differs from its pending label generation' USING ERRCODE='42501';END IF;
   IF program->>'family'='binding' AND matches=1
    AND proof->>'kind'='binding' AND proof->>'purpose'='participant' AND proof->>'mode'='global' THEN
    withdrawal:=kaname._authority_sequence_store_v3();
    IF withdrawal#>>'{frozen,kind}'='binding.withdrawal' AND withdrawal#>>'{frozen,mode}'='delete'
     AND withdrawal#>>'{frozen,id}'=OLD.id
     AND withdrawal#>'{frozen,bindings,0,old}'=actual_origin->'old' THEN
     SELECT e.reserved_id INTO STRICT journal_id
     FROM pg_temp.kaname_authority_sequence_effects e
     WHERE e.nonce=(program->>'nonce')::uuid AND e.ordinal=matched_ordinal AND e.selected AND e.registered;
    END IF;
   ELSIF program IS NULL AND proof->>'kind'='resource' AND proof->>'purpose'='participant'
    AND proof->>'writer_contract'='2' AND proof->>'mode'='global'
    AND proof->>'consumer_profile'='resource_source_pending' AND proof->>'consumer_finalized'='true'
    AND OLD.resource_type IN ('account','project') THEN
    manifest:=kaname._authority_producer_resource_v2();
    scope_kind:=OLD.resource_type;
    IF manifest#>>'{intent,kind}'='crud' AND manifest#>>'{intent,command}'=scope_kind||'.delete'
     AND manifest#>>'{intent,input}'=OLD.resource_id
     AND manifest->>'registration_program_claimed'='true' THEN
     step:=manifest#>'{registration_program,commands}'->((manifest->>'object_command')::integer-1);
     IF step->>'kind'='binding.delete' AND step->>'request'=OLD.id THEN
      actual_origin:=jsonb_build_object('table',TG_TABLE_NAME,'operation',TG_OP,'when',TG_WHEN,
       'old',to_jsonb(OLD),'new',NULL);
      -- Use the exact unconsumed side journal origin for this prepared step.
      -- The ordinary emitter still has to claim and apply it, and deferred
      -- CRUD completion requires both the side deletion and its journal row.
      SELECT count(*)::integer,min(id) INTO matches,journal_id FROM (
       SELECT (e.value#>>'{row,sequence_no}')::bigint AS id
       FROM jsonb_array_elements(manifest#>'{registration_physical,journal}') e
       WHERE e.value->'command'=manifest->'object_command' AND e.value->'origin'=actual_origin
        AND e.value#>>'{row,resource_kind}'='iam_access_binding'
        AND e.value#>>'{row,resource_id}'=OLD.id AND e.value#>>'{row,event_type}'='DELETED'
        AND NOT (manifest#>'{registration_body,claimed_journal_ids}') @> jsonb_build_array(e.value#>'{row,sequence_no}')
       LIMIT 2
      ) exact_origin;
      IF matches<>1 THEN journal_id:=NULL;END IF;
     END IF;
    END IF;
   END IF;
   IF journal_id IS NULL OR journal_id<=0 THEN
    RAISE EXCEPTION 'binding must reconcile pending access labels before this deletion' USING ERRCODE='40001';END IF;
   PERFORM kaname._authority_resource_preheld_key_v2(1262569304,journal_id::text,true);
   INSERT INTO kaname.authority_binding_generation_deletion(root_type,root_id,generation,journal_id)
   VALUES('iam.accessBinding',OLD.id,dirty_generation,journal_id);
  END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD;END IF;RETURN NEW;$new$))),
  ('_authority_resource_object_certificate_v2(jsonb,jsonb,jsonb,jsonb)','498f8f3d70299dd153fa447a9897595da33d1f10d5568b788166ac1e1115f967','f2a010ad50db8f3b31ad67a9b98ee117c5692e6d2aca29895ffcdef6b5f89af1',
   jsonb_build_array(jsonb_build_array($old$'global',route=5 OR (carrier_scopes->>'global')::boolean,'bindings',proofs$old$,$new$'global',route=5 OR (carrier_scopes->>'global')::boolean OR
   (root_type='iam.accessBinding' AND root_graph#>>'{projection,resource_type}' IS NOT DISTINCT FROM 'cluster'
    AND root_graph#>>'{projection,resource_id}' IS NOT DISTINCT FROM 'cluster_root'
    AND root_graph#>>'{projection,scope}' IS NOT DISTINCT FROM '1'),'bindings',proofs$new$))),
  ('_authority_access_label_generation_graphs_v1(jsonb,jsonb,jsonb,jsonb)','47e8f4581e50580a40721d167eb861829e75da55b35d050d83d95e64702432f8','2ed7f8e7bff5aac952f6b24968d443dc76a0467caed26e8f797fd324706c2927',
   jsonb_build_array(jsonb_build_array($old$  IF entry.lifecycle AND entry.dotted='iam.role' THEN$old$,$new$  IF entry.lifecycle AND entry.dotted='iam.accessBinding' THEN
   lifecycle_source:=kaname._authority_resource_require_capture_v2(p_index,30,entry.dotted,entry.id);
   work:=work+1;
   IF lifecycle_source->'states'='[]'::jsonb OR
    (lifecycle_source#>>'{states,0,2,resource_type}'='cluster' AND
     lifecycle_source#>>'{states,0,2,resource_id}'='cluster_root' AND lifecycle_source#>>'{states,0,2,scope}'='1') THEN
    p_certificate:=jsonb_set(p_certificate,'{global}','true'::jsonb);
   END IF;
  END IF;
  IF entry.lifecycle AND entry.dotted='iam.role' THEN$new$))),
  ('_authority_access_label_generation_lifecycle_plan_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,integer,integer,integer)','55f168eee8870ec9d6965581793354f3ed2e984ceb7446ac9d6960b4855bbd15','9601cc9c6a923c5d6fc03bf211aa3daea6e28840efb2c1c24979f670ffd346f7',
   jsonb_build_array(jsonb_build_array($old$ required jsonb;entry record;packet jsonb;catalog_state jsonb;catalog_matches integer;$old$,$new$ required jsonb;entry record;packet jsonb;catalog_state jsonb;catalog_matches integer;deleted_journal bigint;$new$),
    jsonb_build_array($old$  IF dotted='iam.role' AND graph->'present'='false'::jsonb THEN$old$,$new$  deleted_journal:=NULL;
  IF dotted='iam.accessBinding' AND graph->'present'='false'::jsonb THEN
   used_rows:=used_rows+2;used_reads:=used_reads+2;
   IF used_rows>p_rows OR used_reads>p_reads THEN
    RAISE EXCEPTION 'absent binding generation hold exceeds budget' USING ERRCODE='54000';END IF;
   IF kaname.authority_protocol_attestation()->>'mode' IS DISTINCT FROM 'global' THEN
    RAISE EXCEPTION 'absent binding generation requires global custody' USING ERRCODE='42501';END IF;
   BEGIN
    LOCK TABLE ONLY kaname.access_bindings IN SHARE MODE NOWAIT;
    IF EXISTS(SELECT FROM ONLY kaname.access_bindings WHERE id=identifier) THEN
     RAISE EXCEPTION 'binding reappeared before generation hold' USING ERRCODE='40001';END IF;
    SELECT w.journal_id INTO deleted_journal
    FROM ONLY kaname.authority_binding_generation_deletion w
    WHERE w.root_type=dotted AND w.root_id=identifier AND w.generation=(root#>>'{state,2,generation}')::uuid
    FOR SHARE OF w NOWAIT;
    IF deleted_journal IS NULL THEN
     RAISE EXCEPTION 'absent binding generation lacks its deletion witness' USING ERRCODE='42501';END IF;
   EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'binding generation deletion sources are busy' USING ERRCODE='40001';
   END;
  END IF;
  IF dotted='iam.role' AND graph->'present'='false'::jsonb THEN$new$),
    jsonb_build_array($old$    IF dotted='iam.accessBinding' AND (kind NOT IN (1,23,30)
     OR jsonb_array_length(p_current->entry.key)<>1
     OR p_current->entry.key->0->>'relation' IS DISTINCT FROM
        (CASE kind WHEN 1 THEN 'kaname.projects'::regclass WHEN 23 THEN 'kaname.accounts'::regclass
         ELSE 'kaname.access_bindings'::regclass END)::oid::text) THEN$old$,$new$    IF dotted='iam.accessBinding' AND (kind NOT IN (1,23,30)
     OR jsonb_array_length(p_current->entry.key)<>CASE WHEN kind=30 AND deleted_journal IS NOT NULL THEN 0 ELSE 1 END
     OR EXISTS(SELECT FROM jsonb_array_elements(p_current->entry.key) v WHERE v->>'relation' IS DISTINCT FROM
        (CASE kind WHEN 1 THEN 'kaname.projects'::regclass WHEN 23 THEN 'kaname.accounts'::regclass
         ELSE 'kaname.access_bindings'::regclass END)::oid::text)) THEN$new$),
    jsonb_build_array($old$   'catalog_state',catalog_state,'predicates',predicates);
  cost:=kaname._authority_access_label_generation_lifecycle_validate_v1$old$,$new$   'catalog_state',catalog_state,'predicates',predicates);
  IF deleted_journal IS NOT NULL THEN
   packet:=packet||jsonb_build_object('binding_delete_journal',deleted_journal);
  END IF;
  cost:=kaname._authority_access_label_generation_lifecycle_validate_v1$new$))),
  ('_authority_access_label_generation_lifecycle_validate_v1(jsonb,jsonb)','75b108f414d0219a6db414edb92c91afbcd7916732f69459e830e447848a8713','f5494f93fbe80be9fb8b22cff4f0a9a8e5bacb23e69aefbe99ef21af6a56ee31',
   jsonb_build_array(jsonb_build_array($old$  OR raw->>'module' IS DISTINCT FROM 'iam' OR raw->>'resource' IS DISTINCT FROM 'accessBinding'
  OR raw->'live' IS DISTINCT FROM 'true'::jsonb OR p_lifecycle->'present' IS DISTINCT FROM 'true'::jsonb) THEN
  RAISE EXCEPTION 'binding generation requires a live native root' USING ERRCODE='42501';END IF;$old$,$new$  OR raw->>'module' IS DISTINCT FROM 'iam' OR raw->>'resource' IS DISTINCT FROM 'accessBinding'
  OR raw->'live' IS DISTINCT FROM 'true'::jsonb) THEN
  RAISE EXCEPTION 'binding generation requires its native catalog' USING ERRCODE='42501';END IF;$new$),
    jsonb_build_array($old$WHEN kind=30 AND dotted='iam.role' AND p_lifecycle->'present'='false'::jsonb THEN 0 ELSE 1 END)$old$,$new$WHEN kind=30 AND dotted IN ('iam.role','iam.accessBinding') AND p_lifecycle->'present'='false'::jsonb THEN 0 ELSE 1 END)$new$),
    jsonb_build_array($old$ IF dotted='iam.accessBinding' THEN
  source_key:=jsonb_build_array(30,dotted,identifier,'')::text;
  raw:=$old$,$new$ IF dotted='iam.accessBinding' THEN
  source_key:=jsonb_build_array(30,dotted,identifier,'')::text;
  IF p_lifecycle->'present'='false'::jsonb THEN
   IF jsonb_typeof(p_lifecycle->'binding_delete_journal') IS DISTINCT FROM 'number'
    OR coalesce(p_lifecycle->>'binding_delete_journal','') !~ '^[1-9][0-9]{0,18}$'
    OR p_lifecycle->'accounts'<>'{}'::jsonb OR p_lifecycle->'projects'<>'{}'::jsonb THEN
    RAISE EXCEPTION 'absent binding lifecycle packet differs' USING ERRCODE='42501';END IF;
   RETURN jsonb_build_object('rows',rows_count,'reads',reads_count,'work',work);
  END IF;
  IF p_lifecycle ? 'binding_delete_journal' THEN
   RAISE EXCEPTION 'live binding cannot use a deletion witness' USING ERRCODE='42501';END IF;
  raw:=$new$))),
  ('_authority_access_label_freshness_storage_v1()','a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d','881a04f7b7d17df3933ccbe6a7f850fffd4c81b67f23177c97abc3fbce00277d',
   jsonb_build_array(jsonb_build_array($old$ ('authority_access_label_dirty_fact',ARRAY['root_type','root_id','generation','object_type','object_id','relation','subject']::text[],
  ARRAY['text','text','uuid','text','text','text','text']::text[],6,2)
$old$,$new$ ('authority_access_label_dirty_fact',ARRAY['root_type','root_id','generation','object_type','object_id','relation','subject']::text[],
  ARRAY['text','text','uuid','text','text','text','text']::text[],6,2),
 ('authority_binding_generation_deletion',ARRAY['root_type','root_id','generation','journal_id']::text[],
  ARRAY['text','text','uuid','bigint']::text[],4,1)
$new$),
    jsonb_build_array($old$ ('authority_access_label_dirty_fact','authority_access_label_dirty_fact_root','f',ARRAY[1,2,3]::smallint[])
$old$,$new$ ('authority_access_label_dirty_fact','authority_access_label_dirty_fact_root','f',ARRAY[1,2,3]::smallint[]),
 ('authority_binding_generation_deletion','authority_binding_generation_deletion_pkey','p',ARRAY[1,2,3]::smallint[]),
 ('authority_binding_generation_deletion','authority_binding_generation_deletion_root','f',ARRAY[1,2,3]::smallint[])
$new$),
    jsonb_build_array($old$  ('authority_access_label_dirty_fact','authority_access_label_dirty_fact_subject','subject<>''''::text')
$old$,$new$  ('authority_access_label_dirty_fact','authority_access_label_dirty_fact_subject','subject<>''''::text'),
  ('authority_binding_generation_deletion','authority_binding_generation_deletion_type','root_type=''iam.accessBinding''::text'),
  ('authority_binding_generation_deletion','authority_binding_generation_deletion_journal','journal_id>0')
$new$),
    jsonb_build_array($old$  ('authority_access_label_dirty_fact_coordinate','authority_access_label_dirty_fact','4 5 6 7',false,false)
$old$,$new$  ('authority_access_label_dirty_fact_coordinate','authority_access_label_dirty_fact','4 5 6 7',false,false),
  ('authority_binding_generation_deletion_pkey','authority_binding_generation_deletion','1 2 3',true,true)
$new$))),
  ('_authority_crud_storage_v3()','053a9fa82c118ed2994dd30cfc119e0ab131e421f37c10d7222899682f1ec243','5d11f3881b051a4b51e763c256b0216081b970a195c93ecaacc5d26985e8082d',
   jsonb_build_array(jsonb_build_array($old$5967a2d8acb0d1dc2dc6efea8124479bdc105c5c8cb59a689809974e7439a244$old$,$new$ac51b64c573842e4bb8ff517e80c6de65923729eaaa33a8abfebf01140d61afd$new$),
    jsonb_build_array($old$498f8f3d70299dd153fa447a9897595da33d1f10d5568b788166ac1e1115f967$old$,$new$f2a010ad50db8f3b31ad67a9b98ee117c5692e6d2aca29895ffcdef6b5f89af1$new$),
    jsonb_build_array($old$47e8f4581e50580a40721d167eb861829e75da55b35d050d83d95e64702432f8$old$,$new$2ed7f8e7bff5aac952f6b24968d443dc76a0467caed26e8f797fd324706c2927$new$),
    jsonb_build_array($old$55f168eee8870ec9d6965581793354f3ed2e984ceb7446ac9d6960b4855bbd15$old$,$new$9601cc9c6a923c5d6fc03bf211aa3daea6e28840efb2c1c24979f670ffd346f7$new$),
    jsonb_build_array($old$75b108f414d0219a6db414edb92c91afbcd7916732f69459e830e447848a8713$old$,$new$f5494f93fbe80be9fb8b22cff4f0a9a8e5bacb23e69aefbe99ef21af6a56ee31$new$))),
  ('_authority_full_contract_storage_v3()','d64c8cb691606250e8c770148b03978a025cb11602efe78db0875e06dd3d95a6','97ef023bf48a9332ae0b33076f5c21d30d4b424e6eeee8efba789fbd0956b2b2',
   jsonb_build_array(jsonb_build_array($old$053a9fa82c118ed2994dd30cfc119e0ab131e421f37c10d7222899682f1ec243$old$,$new$5d11f3881b051a4b51e763c256b0216081b970a195c93ecaacc5d26985e8082d$new$),
    jsonb_build_array($old$a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d$old$,$new$881a04f7b7d17df3933ccbe6a7f850fffd4c81b67f23177c97abc3fbce00277d$new$))),
  ('authority_metadata_service_account_access_label_ready_v1()','f9be4e896c9e1b050671f5c397d8489b84ffa999f00eebe829e936a224d89af1','651d0e2234bfa006377710961ecc84f6718fc4bf62132da4ce39b1a6845e7df2',
   jsonb_build_array(jsonb_build_array($old$053a9fa82c118ed2994dd30cfc119e0ab131e421f37c10d7222899682f1ec243$old$,$new$5d11f3881b051a4b51e763c256b0216081b970a195c93ecaacc5d26985e8082d$new$),
    jsonb_build_array($old$d64c8cb691606250e8c770148b03978a025cb11602efe78db0875e06dd3d95a6$old$,$new$97ef023bf48a9332ae0b33076f5c21d30d4b424e6eeee8efba789fbd0956b2b2$new$),
    jsonb_build_array($old$a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d$old$,$new$881a04f7b7d17df3933ccbe6a7f850fffd4c81b67f23177c97abc3fbce00277d$new$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','7c37968839ac7b64dcbd1e2c2eca892593d53367a6c618b9ca9ae0a8847a575a','a363af5e16a282902d51d4944b8da27799203c2446a4b81bc817618d7322d16b',
   jsonb_build_array(jsonb_build_array($old$d64c8cb691606250e8c770148b03978a025cb11602efe78db0875e06dd3d95a6$old$,$new$97ef023bf48a9332ae0b33076f5c21d30d4b424e6eeee8efba789fbd0956b2b2$new$),
    jsonb_build_array($old$a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d$old$,$new$881a04f7b7d17df3933ccbe6a7f850fffd4c81b67f23177c97abc3fbce00277d$new$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','2f5bd604d14c517c972b8e656882e3e821da94786a652ff379a7bf24246d8abb','1ffc88370b697aa570498f90d6f935f4406397682811507b9458660dfcb5ee48',
   jsonb_build_array(jsonb_build_array($old$7c37968839ac7b64dcbd1e2c2eca892593d53367a6c618b9ca9ae0a8847a575a$old$,$new$a363af5e16a282902d51d4944b8da27799203c2446a4b81bc817618d7322d16b$new$)))
 ) rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'binding deletion generation predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'binding deletion generation edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'binding deletion generation result differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
 END LOOP;
END;
$binding_generation_deletion$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $closure$ BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'binding deletion generation contract incomplete' USING ERRCODE='55000';END IF;
END $closure$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
LOCK TABLE ONLY kaname.authority_binding_generation_deletion IN ACCESS EXCLUSIVE MODE NOWAIT;

-- +goose StatementBegin
DO $down$
BEGIN
 IF EXISTS(SELECT FROM ONLY kaname.authority_binding_generation_deletion) THEN
  RAISE EXCEPTION 'witnessed binding generations must be drained before rollback' USING ERRCODE='55000';END IF;
END;
$down$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $binding_generation_deletion$
DECLARE patch record; fn regprocedure; previous text; definition text; current_body text; edit jsonb; needle text;
BEGIN
 FOR patch IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','1ffc88370b697aa570498f90d6f935f4406397682811507b9458660dfcb5ee48','2f5bd604d14c517c972b8e656882e3e821da94786a652ff379a7bf24246d8abb',
   jsonb_build_array(jsonb_build_array($old$a363af5e16a282902d51d4944b8da27799203c2446a4b81bc817618d7322d16b$old$,$new$7c37968839ac7b64dcbd1e2c2eca892593d53367a6c618b9ca9ae0a8847a575a$new$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','a363af5e16a282902d51d4944b8da27799203c2446a4b81bc817618d7322d16b','7c37968839ac7b64dcbd1e2c2eca892593d53367a6c618b9ca9ae0a8847a575a',
   jsonb_build_array(jsonb_build_array($old$881a04f7b7d17df3933ccbe6a7f850fffd4c81b67f23177c97abc3fbce00277d$old$,$new$a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d$new$),
    jsonb_build_array($old$97ef023bf48a9332ae0b33076f5c21d30d4b424e6eeee8efba789fbd0956b2b2$old$,$new$d64c8cb691606250e8c770148b03978a025cb11602efe78db0875e06dd3d95a6$new$))),
  ('authority_metadata_service_account_access_label_ready_v1()','651d0e2234bfa006377710961ecc84f6718fc4bf62132da4ce39b1a6845e7df2','f9be4e896c9e1b050671f5c397d8489b84ffa999f00eebe829e936a224d89af1',
   jsonb_build_array(jsonb_build_array($old$881a04f7b7d17df3933ccbe6a7f850fffd4c81b67f23177c97abc3fbce00277d$old$,$new$a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d$new$),
    jsonb_build_array($old$97ef023bf48a9332ae0b33076f5c21d30d4b424e6eeee8efba789fbd0956b2b2$old$,$new$d64c8cb691606250e8c770148b03978a025cb11602efe78db0875e06dd3d95a6$new$),
    jsonb_build_array($old$5d11f3881b051a4b51e763c256b0216081b970a195c93ecaacc5d26985e8082d$old$,$new$053a9fa82c118ed2994dd30cfc119e0ab131e421f37c10d7222899682f1ec243$new$))),
  ('_authority_full_contract_storage_v3()','97ef023bf48a9332ae0b33076f5c21d30d4b424e6eeee8efba789fbd0956b2b2','d64c8cb691606250e8c770148b03978a025cb11602efe78db0875e06dd3d95a6',
   jsonb_build_array(jsonb_build_array($old$881a04f7b7d17df3933ccbe6a7f850fffd4c81b67f23177c97abc3fbce00277d$old$,$new$a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d$new$),
    jsonb_build_array($old$5d11f3881b051a4b51e763c256b0216081b970a195c93ecaacc5d26985e8082d$old$,$new$053a9fa82c118ed2994dd30cfc119e0ab131e421f37c10d7222899682f1ec243$new$))),
  ('_authority_crud_storage_v3()','5d11f3881b051a4b51e763c256b0216081b970a195c93ecaacc5d26985e8082d','053a9fa82c118ed2994dd30cfc119e0ab131e421f37c10d7222899682f1ec243',
   jsonb_build_array(jsonb_build_array($old$f5494f93fbe80be9fb8b22cff4f0a9a8e5bacb23e69aefbe99ef21af6a56ee31$old$,$new$75b108f414d0219a6db414edb92c91afbcd7916732f69459e830e447848a8713$new$),
    jsonb_build_array($old$9601cc9c6a923c5d6fc03bf211aa3daea6e28840efb2c1c24979f670ffd346f7$old$,$new$55f168eee8870ec9d6965581793354f3ed2e984ceb7446ac9d6960b4855bbd15$new$),
    jsonb_build_array($old$2ed7f8e7bff5aac952f6b24968d443dc76a0467caed26e8f797fd324706c2927$old$,$new$47e8f4581e50580a40721d167eb861829e75da55b35d050d83d95e64702432f8$new$),
    jsonb_build_array($old$f2a010ad50db8f3b31ad67a9b98ee117c5692e6d2aca29895ffcdef6b5f89af1$old$,$new$498f8f3d70299dd153fa447a9897595da33d1f10d5568b788166ac1e1115f967$new$),
    jsonb_build_array($old$ac51b64c573842e4bb8ff517e80c6de65923729eaaa33a8abfebf01140d61afd$old$,$new$5967a2d8acb0d1dc2dc6efea8124479bdc105c5c8cb59a689809974e7439a244$new$))),
  ('_authority_access_label_freshness_storage_v1()','881a04f7b7d17df3933ccbe6a7f850fffd4c81b67f23177c97abc3fbce00277d','a833fee01a85e6d6b91d5f78e1fccb225e2cc4c2c743e653005c70298ba8393d',
   jsonb_build_array(jsonb_build_array($old$  ('authority_access_label_dirty_fact_coordinate','authority_access_label_dirty_fact','4 5 6 7',false,false),
  ('authority_binding_generation_deletion_pkey','authority_binding_generation_deletion','1 2 3',true,true)
$old$,$new$  ('authority_access_label_dirty_fact_coordinate','authority_access_label_dirty_fact','4 5 6 7',false,false)
$new$),
    jsonb_build_array($old$  ('authority_access_label_dirty_fact','authority_access_label_dirty_fact_subject','subject<>''''::text'),
  ('authority_binding_generation_deletion','authority_binding_generation_deletion_type','root_type=''iam.accessBinding''::text'),
  ('authority_binding_generation_deletion','authority_binding_generation_deletion_journal','journal_id>0')
$old$,$new$  ('authority_access_label_dirty_fact','authority_access_label_dirty_fact_subject','subject<>''''::text')
$new$),
    jsonb_build_array($old$ ('authority_access_label_dirty_fact','authority_access_label_dirty_fact_root','f',ARRAY[1,2,3]::smallint[]),
 ('authority_binding_generation_deletion','authority_binding_generation_deletion_pkey','p',ARRAY[1,2,3]::smallint[]),
 ('authority_binding_generation_deletion','authority_binding_generation_deletion_root','f',ARRAY[1,2,3]::smallint[])
$old$,$new$ ('authority_access_label_dirty_fact','authority_access_label_dirty_fact_root','f',ARRAY[1,2,3]::smallint[])
$new$),
    jsonb_build_array($old$ ('authority_access_label_dirty_fact',ARRAY['root_type','root_id','generation','object_type','object_id','relation','subject']::text[],
  ARRAY['text','text','uuid','text','text','text','text']::text[],6,2),
 ('authority_binding_generation_deletion',ARRAY['root_type','root_id','generation','journal_id']::text[],
  ARRAY['text','text','uuid','bigint']::text[],4,1)
$old$,$new$ ('authority_access_label_dirty_fact',ARRAY['root_type','root_id','generation','object_type','object_id','relation','subject']::text[],
  ARRAY['text','text','uuid','text','text','text','text']::text[],6,2)
$new$))),
  ('_authority_access_label_generation_lifecycle_validate_v1(jsonb,jsonb)','f5494f93fbe80be9fb8b22cff4f0a9a8e5bacb23e69aefbe99ef21af6a56ee31','75b108f414d0219a6db414edb92c91afbcd7916732f69459e830e447848a8713',
   jsonb_build_array(jsonb_build_array($old$ IF dotted='iam.accessBinding' THEN
  source_key:=jsonb_build_array(30,dotted,identifier,'')::text;
  IF p_lifecycle->'present'='false'::jsonb THEN
   IF jsonb_typeof(p_lifecycle->'binding_delete_journal') IS DISTINCT FROM 'number'
    OR coalesce(p_lifecycle->>'binding_delete_journal','') !~ '^[1-9][0-9]{0,18}$'
    OR p_lifecycle->'accounts'<>'{}'::jsonb OR p_lifecycle->'projects'<>'{}'::jsonb THEN
    RAISE EXCEPTION 'absent binding lifecycle packet differs' USING ERRCODE='42501';END IF;
   RETURN jsonb_build_object('rows',rows_count,'reads',reads_count,'work',work);
  END IF;
  IF p_lifecycle ? 'binding_delete_journal' THEN
   RAISE EXCEPTION 'live binding cannot use a deletion witness' USING ERRCODE='42501';END IF;
  raw:=$old$,$new$ IF dotted='iam.accessBinding' THEN
  source_key:=jsonb_build_array(30,dotted,identifier,'')::text;
  raw:=$new$),
    jsonb_build_array($old$WHEN kind=30 AND dotted IN ('iam.role','iam.accessBinding') AND p_lifecycle->'present'='false'::jsonb THEN 0 ELSE 1 END)$old$,$new$WHEN kind=30 AND dotted='iam.role' AND p_lifecycle->'present'='false'::jsonb THEN 0 ELSE 1 END)$new$),
    jsonb_build_array($old$  OR raw->>'module' IS DISTINCT FROM 'iam' OR raw->>'resource' IS DISTINCT FROM 'accessBinding'
  OR raw->'live' IS DISTINCT FROM 'true'::jsonb) THEN
  RAISE EXCEPTION 'binding generation requires its native catalog' USING ERRCODE='42501';END IF;$old$,$new$  OR raw->>'module' IS DISTINCT FROM 'iam' OR raw->>'resource' IS DISTINCT FROM 'accessBinding'
  OR raw->'live' IS DISTINCT FROM 'true'::jsonb OR p_lifecycle->'present' IS DISTINCT FROM 'true'::jsonb) THEN
  RAISE EXCEPTION 'binding generation requires a live native root' USING ERRCODE='42501';END IF;$new$))),
  ('_authority_access_label_generation_lifecycle_plan_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,integer,integer,integer)','9601cc9c6a923c5d6fc03bf211aa3daea6e28840efb2c1c24979f670ffd346f7','55f168eee8870ec9d6965581793354f3ed2e984ceb7446ac9d6960b4855bbd15',
   jsonb_build_array(jsonb_build_array($old$   'catalog_state',catalog_state,'predicates',predicates);
  IF deleted_journal IS NOT NULL THEN
   packet:=packet||jsonb_build_object('binding_delete_journal',deleted_journal);
  END IF;
  cost:=kaname._authority_access_label_generation_lifecycle_validate_v1$old$,$new$   'catalog_state',catalog_state,'predicates',predicates);
  cost:=kaname._authority_access_label_generation_lifecycle_validate_v1$new$),
    jsonb_build_array($old$    IF dotted='iam.accessBinding' AND (kind NOT IN (1,23,30)
     OR jsonb_array_length(p_current->entry.key)<>CASE WHEN kind=30 AND deleted_journal IS NOT NULL THEN 0 ELSE 1 END
     OR EXISTS(SELECT FROM jsonb_array_elements(p_current->entry.key) v WHERE v->>'relation' IS DISTINCT FROM
        (CASE kind WHEN 1 THEN 'kaname.projects'::regclass WHEN 23 THEN 'kaname.accounts'::regclass
         ELSE 'kaname.access_bindings'::regclass END)::oid::text)) THEN$old$,$new$    IF dotted='iam.accessBinding' AND (kind NOT IN (1,23,30)
     OR jsonb_array_length(p_current->entry.key)<>1
     OR p_current->entry.key->0->>'relation' IS DISTINCT FROM
        (CASE kind WHEN 1 THEN 'kaname.projects'::regclass WHEN 23 THEN 'kaname.accounts'::regclass
         ELSE 'kaname.access_bindings'::regclass END)::oid::text) THEN$new$),
    jsonb_build_array($old$  deleted_journal:=NULL;
  IF dotted='iam.accessBinding' AND graph->'present'='false'::jsonb THEN
   used_rows:=used_rows+2;used_reads:=used_reads+2;
   IF used_rows>p_rows OR used_reads>p_reads THEN
    RAISE EXCEPTION 'absent binding generation hold exceeds budget' USING ERRCODE='54000';END IF;
   IF kaname.authority_protocol_attestation()->>'mode' IS DISTINCT FROM 'global' THEN
    RAISE EXCEPTION 'absent binding generation requires global custody' USING ERRCODE='42501';END IF;
   BEGIN
    LOCK TABLE ONLY kaname.access_bindings IN SHARE MODE NOWAIT;
    IF EXISTS(SELECT FROM ONLY kaname.access_bindings WHERE id=identifier) THEN
     RAISE EXCEPTION 'binding reappeared before generation hold' USING ERRCODE='40001';END IF;
    SELECT w.journal_id INTO deleted_journal
    FROM ONLY kaname.authority_binding_generation_deletion w
    WHERE w.root_type=dotted AND w.root_id=identifier AND w.generation=(root#>>'{state,2,generation}')::uuid
    FOR SHARE OF w NOWAIT;
    IF deleted_journal IS NULL THEN
     RAISE EXCEPTION 'absent binding generation lacks its deletion witness' USING ERRCODE='42501';END IF;
   EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'binding generation deletion sources are busy' USING ERRCODE='40001';
   END;
  END IF;
  IF dotted='iam.role' AND graph->'present'='false'::jsonb THEN$old$,$new$  IF dotted='iam.role' AND graph->'present'='false'::jsonb THEN$new$),
    jsonb_build_array($old$ required jsonb;entry record;packet jsonb;catalog_state jsonb;catalog_matches integer;deleted_journal bigint;$old$,$new$ required jsonb;entry record;packet jsonb;catalog_state jsonb;catalog_matches integer;$new$))),
  ('_authority_access_label_generation_graphs_v1(jsonb,jsonb,jsonb,jsonb)','2ed7f8e7bff5aac952f6b24968d443dc76a0467caed26e8f797fd324706c2927','47e8f4581e50580a40721d167eb861829e75da55b35d050d83d95e64702432f8',
   jsonb_build_array(jsonb_build_array($old$  IF entry.lifecycle AND entry.dotted='iam.accessBinding' THEN
   lifecycle_source:=kaname._authority_resource_require_capture_v2(p_index,30,entry.dotted,entry.id);
   work:=work+1;
   IF lifecycle_source->'states'='[]'::jsonb OR
    (lifecycle_source#>>'{states,0,2,resource_type}'='cluster' AND
     lifecycle_source#>>'{states,0,2,resource_id}'='cluster_root' AND lifecycle_source#>>'{states,0,2,scope}'='1') THEN
    p_certificate:=jsonb_set(p_certificate,'{global}','true'::jsonb);
   END IF;
  END IF;
  IF entry.lifecycle AND entry.dotted='iam.role' THEN$old$,$new$  IF entry.lifecycle AND entry.dotted='iam.role' THEN$new$))),
  ('_authority_resource_object_certificate_v2(jsonb,jsonb,jsonb,jsonb)','f2a010ad50db8f3b31ad67a9b98ee117c5692e6d2aca29895ffcdef6b5f89af1','498f8f3d70299dd153fa447a9897595da33d1f10d5568b788166ac1e1115f967',
   jsonb_build_array(jsonb_build_array($old$'global',route=5 OR (carrier_scopes->>'global')::boolean OR
   (root_type='iam.accessBinding' AND root_graph#>>'{projection,resource_type}' IS NOT DISTINCT FROM 'cluster'
    AND root_graph#>>'{projection,resource_id}' IS NOT DISTINCT FROM 'cluster_root'
    AND root_graph#>>'{projection,scope}' IS NOT DISTINCT FROM '1'),'bindings',proofs$old$,$new$'global',route=5 OR (carrier_scopes->>'global')::boolean,'bindings',proofs$new$))),
  ('authority_sequence_origin_v3()','ac51b64c573842e4bb8ff517e80c6de65923729eaaa33a8abfebf01140d61afd','5967a2d8acb0d1dc2dc6efea8124479bdc105c5c8cb59a689809974e7439a244',
   jsonb_build_array(jsonb_build_array($old$ IF TG_RELID='kaname.access_bindings'::regclass AND TG_OP='DELETE' AND TG_WHEN='BEFORE' THEN
  -- This trigger receives physical OLD. Other writers cannot mint a receipt
  -- merely by supplying JSON to the journal port. The Binding row is already
  -- held for DELETE, so a concurrent protected Update cannot install another
  -- generation after this point.
  BEGIN
   SELECT r.generation,r.new_labels INTO dirty_generation,dirty_labels
   FROM ONLY kaname.authority_access_label_dirty_root r
   WHERE r.root_type='iam.accessBinding' AND r.root_id=OLD.id FOR UPDATE NOWAIT;
  EXCEPTION WHEN lock_not_available THEN
   RAISE EXCEPTION 'binding deletion generation is busy' USING ERRCODE='40001';
  END;
  IF FOUND THEN
   IF dirty_labels IS DISTINCT FROM OLD.access_labels THEN
    RAISE EXCEPTION 'deleted binding differs from its pending label generation' USING ERRCODE='42501';END IF;
   IF program->>'family'='binding' AND matches=1
    AND proof->>'kind'='binding' AND proof->>'purpose'='participant' AND proof->>'mode'='global' THEN
    withdrawal:=kaname._authority_sequence_store_v3();
    IF withdrawal#>>'{frozen,kind}'='binding.withdrawal' AND withdrawal#>>'{frozen,mode}'='delete'
     AND withdrawal#>>'{frozen,id}'=OLD.id
     AND withdrawal#>'{frozen,bindings,0,old}'=actual_origin->'old' THEN
     SELECT e.reserved_id INTO STRICT journal_id
     FROM pg_temp.kaname_authority_sequence_effects e
     WHERE e.nonce=(program->>'nonce')::uuid AND e.ordinal=matched_ordinal AND e.selected AND e.registered;
    END IF;
   ELSIF program IS NULL AND proof->>'kind'='resource' AND proof->>'purpose'='participant'
    AND proof->>'writer_contract'='2' AND proof->>'mode'='global'
    AND proof->>'consumer_profile'='resource_source_pending' AND proof->>'consumer_finalized'='true'
    AND OLD.resource_type IN ('account','project') THEN
    manifest:=kaname._authority_producer_resource_v2();
    scope_kind:=OLD.resource_type;
    IF manifest#>>'{intent,kind}'='crud' AND manifest#>>'{intent,command}'=scope_kind||'.delete'
     AND manifest#>>'{intent,input}'=OLD.resource_id
     AND manifest->>'registration_program_claimed'='true' THEN
     step:=manifest#>'{registration_program,commands}'->((manifest->>'object_command')::integer-1);
     IF step->>'kind'='binding.delete' AND step->>'request'=OLD.id THEN
      actual_origin:=jsonb_build_object('table',TG_TABLE_NAME,'operation',TG_OP,'when',TG_WHEN,
       'old',to_jsonb(OLD),'new',NULL);
      -- Use the exact unconsumed side journal origin for this prepared step.
      -- The ordinary emitter still has to claim and apply it, and deferred
      -- CRUD completion requires both the side deletion and its journal row.
      SELECT count(*)::integer,min(id) INTO matches,journal_id FROM (
       SELECT (e.value#>>'{row,sequence_no}')::bigint AS id
       FROM jsonb_array_elements(manifest#>'{registration_physical,journal}') e
       WHERE e.value->'command'=manifest->'object_command' AND e.value->'origin'=actual_origin
        AND e.value#>>'{row,resource_kind}'='iam_access_binding'
        AND e.value#>>'{row,resource_id}'=OLD.id AND e.value#>>'{row,event_type}'='DELETED'
        AND NOT (manifest#>'{registration_body,claimed_journal_ids}') @> jsonb_build_array(e.value#>'{row,sequence_no}')
       LIMIT 2
      ) exact_origin;
      IF matches<>1 THEN journal_id:=NULL;END IF;
     END IF;
    END IF;
   END IF;
   IF journal_id IS NULL OR journal_id<=0 THEN
    RAISE EXCEPTION 'binding must reconcile pending access labels before this deletion' USING ERRCODE='40001';END IF;
   PERFORM kaname._authority_resource_preheld_key_v2(1262569304,journal_id::text,true);
   INSERT INTO kaname.authority_binding_generation_deletion(root_type,root_id,generation,journal_id)
   VALUES('iam.accessBinding',OLD.id,dirty_generation,journal_id);
  END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD;END IF;RETURN NEW;$old$,$new$ IF TG_OP='DELETE' THEN RETURN OLD;END IF;RETURN NEW;$new$),
    jsonb_build_array($old$DECLARE proof jsonb;program jsonb;actual_origin jsonb;entry jsonb;matched_ordinal integer;matches integer;
 withdrawal jsonb;manifest jsonb;step jsonb;scope_kind text;journal_id bigint;
 dirty_generation uuid;dirty_labels jsonb;$old$,$new$DECLARE proof jsonb;program jsonb;actual_origin jsonb;entry jsonb;matched_ordinal integer;matches integer;$new$)))
 ) rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'binding deletion generation predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'binding deletion generation edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'binding deletion generation result differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
 END LOOP;
END;
$binding_generation_deletion$;
-- +goose StatementEnd
DROP TABLE kaname.authority_binding_generation_deletion;

-- +goose StatementBegin
DO $closure$ BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'binding deletion generation contract incomplete' USING ERRCODE='55000';END IF;
END $closure$;
-- +goose StatementEnd
