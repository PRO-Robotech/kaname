-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A signed deletion of a finite, movable project mirror leaves custody under
-- the exact retained scope. A subsequent removal of that scope retires it.
-- Keep the authority_ prefix so runtime provisioning revokes blanket reads.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

CREATE TABLE kaname.authority_resource_withdrawal_custody (
 object_type text NOT NULL,
 object_id text NOT NULL,
 project_id text NOT NULL,
 account_id text NOT NULL,
 catalog_type text NOT NULL,
 removed_version timestamptz NOT NULL,
 delete_through timestamptz NOT NULL,
 CONSTRAINT authority_resource_withdrawal_custody_pkey PRIMARY KEY(object_type,object_id),
 CONSTRAINT authority_resource_withdrawal_custody_scope FOREIGN KEY(object_type,object_id,project_id,account_id)
  REFERENCES kaname.resource_registration_scope(object_type,object_id,project_id,account_id) ON DELETE CASCADE,
 CONSTRAINT authority_resource_withdrawal_custody_removed_finite CHECK(isfinite(removed_version)),
 CONSTRAINT authority_resource_withdrawal_custody_cutoff_finite CHECK(isfinite(delete_through)),
 CONSTRAINT authority_resource_withdrawal_custody_order CHECK(removed_version<=delete_through)
);
REVOKE ALL ON kaname.authority_resource_withdrawal_custody FROM PUBLIC;

-- +goose StatementBegin
DO $custody_acl$
DECLARE grantee record;
BEGIN
 FOR grantee IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_class c
  CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) a JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
  WHERE c.oid='kaname.authority_resource_withdrawal_custody'::regclass AND a.grantee<>c.relowner LOOP
  EXECUTE format('REVOKE ALL ON kaname.authority_resource_withdrawal_custody FROM %I',grantee.rolname);
 END LOOP;
END;
$custody_acl$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $custody$
DECLARE patch record; edit jsonb; fn regprocedure; previous text; definition text; current_body text; needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'project withdrawal custody requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR patch IN SELECT * FROM (VALUES
  ('_authority_resource_unregistration_direct_program_v2(jsonb,jsonb,timestamptz)',
   'f0f6e4cd669c371aeac11b8707ee9925919b9757f61bbc75ddc2127483d54626',
   'cbd3a4e37899a29ed5a73a234456693cf40a4de805cbd09ddf1ec53b6ec893b4',
   jsonb_build_array(jsonb_build_array($before$image_rows jsonb;scope_capture jsonb;$before$,$after$image_rows jsonb;scope_capture jsonb;old_scope jsonb;custody jsonb;$after$),
    jsonb_build_array($before$   SELECT EXISTS (
    SELECT FROM jsonb_array_elements(scope_capture->'states') AS saved(state)$before$,$after$   SELECT state->2 INTO old_scope
    FROM jsonb_array_elements(scope_capture->'states') AS saved(state)$after$),
    jsonb_build_array($before$   ) INTO retired_project;
   work:=work+jsonb_array_length(scope_capture->'states');$before$,$after$   ;
   retired_project:=old_scope IS NOT NULL;
   work:=work+jsonb_array_length(scope_capture->'states');
   IF retired_project AND certificate#>'{catalog,live}'='true'::jsonb
    AND certificate#>'{catalog,permanent_project}'='false'::jsonb
    AND certificate#>'{catalog,project_bindings_held}'='false'::jsonb
    AND object_value#>'{proposal,drop_all}'='false'::jsonb
    AND isfinite(kaname._authority_resource_registration_version_v2(direct->>'removed_version')) THEN
    -- The same unconditional root fact is needed for its retirement.
    IF EXISTS (
     SELECT FROM jsonb_array_elements(before_state->'facts') AS source(fact)
     WHERE fact->>'relation'='project' AND fact->>'subject'=certificate#>>'{tuple,User}'
      AND fact->>'condition_name'='' AND fact->'condition_params'='{}'::jsonb
      AND kaname._authority_resource_registration_version_v2(fact->>'source_version')<=source_version
    ) THEN
     custody:=old_scope||jsonb_build_object('catalog_type',certificate->>'object_type',
      'removed_version',direct->'removed_version','delete_through',source_version);
    END IF;
    work:=work+jsonb_array_length(before_state->'facts');
   END IF;$after$),
    jsonb_build_array($before$   'images',image_rows,'operations','{"resource_mirror":["DELETE"]}'::jsonb));
  SELECT coalesce(jsonb_agg(value),'[]'::jsonb) INTO image_rows$before$,$after$   'images',image_rows,'operations','{"resource_mirror":["DELETE"]}'::jsonb)
   || CASE WHEN object_index=0 AND custody IS NOT NULL THEN jsonb_build_object('withdrawal_custody',custody) ELSE '{}'::jsonb END);
  SELECT coalesce(jsonb_agg(value),'[]'::jsonb) INTO image_rows$after$))),
  ('_authority_resource_effect_applied_v2()',
   '759a821396ab5850fd5aac25756c0403129d685aec1aa7e7f63bf95c8126f136',
   '9eb1f42576415d94593b6ca5888d1deefe050941b576549c0a0f34cfbc543fc8',
   jsonb_build_array(jsonb_build_array($before$ ordinal integer;v_old_image jsonb;v_new_image jsonb;$before$,$after$ ordinal integer;v_old_image jsonb;v_new_image jsonb;step jsonb;custody jsonb;$after$),
    jsonb_build_array($before$ PERFORM kaname._authority_resource_consume_required_v2(ordinal);
 RETURN NULL;$before$,$after$ PERFORM kaname._authority_resource_consume_required_v2(ordinal);
 -- Only the actual, consumed root mirror deletion can mint custody.
 IF TG_RELID='kaname.resource_mirror'::regclass AND TG_OP='DELETE'
  AND manifest#>'{intent,Action}'='2'::jsonb THEN
  step:=manifest#>'{registration_program,commands}'->((manifest->>'object_command')::integer-1);
  IF step ? 'withdrawal_custody' THEN
   custody:=step->'withdrawal_custody';
   IF manifest->'registration_program_claimed' IS DISTINCT FROM 'true'::jsonb
    OR step->>'kind' IS DISTINCT FROM 'cleanup_mirror_delete' OR step->'object' IS DISTINCT FROM '0'::jsonb
    OR step->'deleted' IS DISTINCT FROM 'true'::jsonb OR step->'drop_all' IS DISTINCT FROM 'false'::jsonb
    OR (custody->>'object_type',custody->>'object_id',custody->>'catalog_type')
       IS DISTINCT FROM (step->>'object_type',OLD.object_id,OLD.object_type)
    OR custody->>'object_type' IS DISTINCT FROM manifest#>>'{registration_certificate,model_type}'
    OR custody->>'object_id' IS DISTINCT FROM manifest#>>'{registration_certificate,object_id}'
    OR 'project:'||(custody->>'project_id') IS DISTINCT FROM manifest#>>'{registration_certificate,tuple,User}'
    OR custody->'delete_through' IS DISTINCT FROM step->'version'
    OR custody->'removed_version' IS DISTINCT FROM to_jsonb(OLD.source_version) THEN
    RAISE EXCEPTION 'withdrawal custody differs from the applied root deletion' USING ERRCODE='42501';
   END IF;
   INSERT INTO kaname.authority_resource_withdrawal_custody
    (object_type,object_id,project_id,account_id,catalog_type,removed_version,delete_through)
   SELECT r.object_type,r.object_id,r.project_id,r.account_id,r.catalog_type,r.removed_version,r.delete_through
   FROM jsonb_populate_record(NULL::kaname.authority_resource_withdrawal_custody,custody) r;
  END IF;
 END IF;
 RETURN NULL;$after$))),
  ('_authority_crud_storage_v3()',
   'c785198b2607945117ca56153e0f94e8fff604c438b3526051f69d368156faee',
   '7e26fe3bb4a8cce384f65853bacd302529a3ea681b189c95002092999df7c73f',
   jsonb_build_array(jsonb_build_array($before$f0f6e4cd669c371aeac11b8707ee9925919b9757f61bbc75ddc2127483d54626$before$,$after$cbd3a4e37899a29ed5a73a234456693cf40a4de805cbd09ddf1ec53b6ec893b4$after$),
    jsonb_build_array($before$759a821396ab5850fd5aac25756c0403129d685aec1aa7e7f63bf95c8126f136$before$,$after$9eb1f42576415d94593b6ca5888d1deefe050941b576549c0a0f34cfbc543fc8$after$),
    jsonb_build_array($before$trigger_counts jsonb;trigger_count bigint;$before$,$after$trigger_counts jsonb;trigger_count bigint;custody oid;custody_scope oid;$after$),
    jsonb_build_array($before$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;$before$,$after$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 custody:=to_regclass('kaname.authority_resource_withdrawal_custody');
 IF NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=custody AND c.relowner=owner_oid
  AND c.relkind='r' AND c.relpersistence='p'
  AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules OR c.relispartition OR c.relhassubclass)
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>owner_oid))
 OR EXISTS(SELECT FROM pg_catalog.pg_inherits WHERE inhrelid=custody OR inhparent=custody)
 OR EXISTS(SELECT FROM (VALUES
  (1,'object_type','text'::regtype),(2,'object_id','text'::regtype),
  (3,'project_id','text'::regtype),(4,'account_id','text'::regtype),(5,'catalog_type','text'::regtype),
  (6,'removed_version','timestamptz'::regtype),(7,'delete_through','timestamptz'::regtype)
 ) e(num,name,typ)
 FULL JOIN (SELECT * FROM pg_catalog.pg_attribute WHERE attrelid=custody AND attnum>0) a ON a.attnum=e.num
 WHERE e.num IS NULL OR a.attnum IS NULL OR a.attname<>e.name OR a.atttypid<>e.typ OR NOT a.attnotnull OR a.attisdropped
  OR a.atttypmod<>-1 OR a.atthasdef OR a.attidentity<>'' OR a.attgenerated<>'' OR a.attinhcount<>0 OR NOT a.attislocal
  OR EXISTS(SELECT FROM aclexplode(a.attacl) x WHERE x.grantee<>owner_oid))
 OR (SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid=custody)<>5
 OR NOT EXISTS(SELECT FROM pg_catalog.pg_constraint WHERE conrelid=custody AND conname='authority_resource_withdrawal_custody_pkey'
  AND contype='p' AND convalidated AND NOT condeferrable AND NOT condeferred AND conkey=ARRAY[1,2]::smallint[])
 OR EXISTS(SELECT FROM (VALUES
  ('authority_resource_withdrawal_custody_removed_finite','isfinite(removed_version)'),
  ('authority_resource_withdrawal_custody_cutoff_finite','isfinite(delete_through)'),
  ('authority_resource_withdrawal_custody_order','(removed_version <= delete_through)')
 ) e(name,expression)
 WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_constraint k WHERE k.conrelid=custody AND k.conname=e.name
  AND k.contype='c' AND k.convalidated AND NOT k.condeferrable AND NOT k.condeferred
  AND pg_get_expr(k.conbin,k.conrelid)=e.expression))
 OR (SELECT count(*) FROM pg_catalog.pg_index WHERE indrelid=custody)<>1
 OR NOT EXISTS(SELECT FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
  JOIN pg_catalog.pg_am am ON am.oid=c.relam
  WHERE i.indrelid=custody AND c.relname='authority_resource_withdrawal_custody_pkey' AND am.amname='btree'
   AND i.indisprimary AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate
   AND i.indnkeyatts=2 AND i.indnatts=2 AND i.indkey='1 2'::int2vector AND i.indpred IS NULL AND i.indexprs IS NULL)
 THEN RETURN false;END IF;
 SELECT k.oid INTO custody_scope FROM pg_catalog.pg_constraint k WHERE k.conrelid=custody
  AND k.confrelid='kaname.resource_registration_scope'::regclass AND k.conname='authority_resource_withdrawal_custody_scope'
  AND k.contype='f' AND k.convalidated AND NOT k.condeferrable AND NOT k.condeferred
  AND k.conkey=ARRAY[1,2,3,4]::smallint[] AND k.confkey=ARRAY[1,2,3,4]::smallint[]
  AND k.confupdtype='a' AND k.confdeltype='c' AND k.confmatchtype='s';
 IF custody_scope IS NULL
 OR (SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgconstraint=custody_scope)<>4
 OR EXISTS(SELECT FROM pg_catalog.pg_trigger WHERE tgrelid=custody AND tgconstraint<>custody_scope)
 OR EXISTS(SELECT FROM (VALUES
  (custody,'pg_catalog."RI_FKey_check_ins"()'::regprocedure::oid,5),
  (custody,'pg_catalog."RI_FKey_check_upd"()'::regprocedure::oid,17),
  ('kaname.resource_registration_scope'::regclass::oid,'pg_catalog."RI_FKey_cascade_del"()'::regprocedure::oid,9),
  ('kaname.resource_registration_scope'::regclass::oid,'pg_catalog."RI_FKey_noaction_upd"()'::regprocedure::oid,17)
 ) e(rel,fn,kind)
 WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_trigger t WHERE t.tgconstraint=custody_scope
  AND t.tgrelid=e.rel AND t.tgfoid=e.fn AND t.tgtype::integer=e.kind AND t.tgenabled='O' AND t.tgisinternal
  AND NOT t.tgdeferrable AND NOT t.tginitdeferred AND t.tgnargs=0 AND t.tgqual IS NULL))
 THEN RETURN false;END IF;$after$))),
  ('_authority_full_contract_storage_v3()',
   'eb63f5f288f700bd1dae68ce8f48703176cff1316c858e58b3b5653336f24cbb',
   '025cd24f40c3809e2ee939d5d1413625a1afb0e777c3562890cf7dafab2e53dc',
   jsonb_build_array(jsonb_build_array($before$c785198b2607945117ca56153e0f94e8fff604c438b3526051f69d368156faee$before$,$after$7e26fe3bb4a8cce384f65853bacd302529a3ea681b189c95002092999df7c73f$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   'f4f29d9709014b60e16f084a7c89cdd38b8247ee836a5a9fddb0613ead762cc3',
   'ab67e05cac8a49e865657440384b9364ec923543d2d4c3d57cca999a3f1a9b04',
   jsonb_build_array(jsonb_build_array($before$c785198b2607945117ca56153e0f94e8fff604c438b3526051f69d368156faee$before$,$after$7e26fe3bb4a8cce384f65853bacd302529a3ea681b189c95002092999df7c73f$after$),
    jsonb_build_array($before$eb63f5f288f700bd1dae68ce8f48703176cff1316c858e58b3b5653336f24cbb$before$,$after$025cd24f40c3809e2ee939d5d1413625a1afb0e777c3562890cf7dafab2e53dc$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   'e91df33db5957380c8af41df590e880c9fbd08727f3bf0d79e3de2a5a39f985a',
   '5c4d0069c0ddad943c2a7cc120ea18d33d542c52ad8b1fa8c43e06f69698bc7b',
   jsonb_build_array(jsonb_build_array($before$eb63f5f288f700bd1dae68ce8f48703176cff1316c858e58b3b5653336f24cbb$before$,$after$025cd24f40c3809e2ee939d5d1413625a1afb0e777c3562890cf7dafab2e53dc$after$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
   '083c44f8bb097c039c79719b6b89c2f05c72adb43e811ff551654fb9374232cf',
   '99777fa51219163c1165baad6d798ab086d59fffba9a366c930f892f11787086',
   jsonb_build_array(jsonb_build_array($before$e91df33db5957380c8af41df590e880c9fbd08727f3bf0d79e3de2a5a39f985a$before$,$after$5c4d0069c0ddad943c2a7cc120ea18d33d542c52ad8b1fa8c43e06f69698bc7b$after$)))
 ) AS rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'project withdrawal custody predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'project withdrawal custody edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'project withdrawal custody replacement differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'project withdrawal custody installed body differs for %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'project withdrawal custody FULL storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$custody$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $custody$
DECLARE patch record; edit jsonb; fn regprocedure; previous text; definition text; current_body text; needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'project withdrawal custody requires intact FULL storage' USING ERRCODE='55000';
 END IF;
 FOR patch IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
   '99777fa51219163c1165baad6d798ab086d59fffba9a366c930f892f11787086',
   '083c44f8bb097c039c79719b6b89c2f05c72adb43e811ff551654fb9374232cf',
   jsonb_build_array(jsonb_build_array($before$5c4d0069c0ddad943c2a7cc120ea18d33d542c52ad8b1fa8c43e06f69698bc7b$before$,$after$e91df33db5957380c8af41df590e880c9fbd08727f3bf0d79e3de2a5a39f985a$after$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)',
   '5c4d0069c0ddad943c2a7cc120ea18d33d542c52ad8b1fa8c43e06f69698bc7b',
   'e91df33db5957380c8af41df590e880c9fbd08727f3bf0d79e3de2a5a39f985a',
   jsonb_build_array(jsonb_build_array($before$025cd24f40c3809e2ee939d5d1413625a1afb0e777c3562890cf7dafab2e53dc$before$,$after$eb63f5f288f700bd1dae68ce8f48703176cff1316c858e58b3b5653336f24cbb$after$))),
  ('authority_metadata_service_account_access_label_ready_v1()',
   'ab67e05cac8a49e865657440384b9364ec923543d2d4c3d57cca999a3f1a9b04',
   'f4f29d9709014b60e16f084a7c89cdd38b8247ee836a5a9fddb0613ead762cc3',
   jsonb_build_array(jsonb_build_array($before$025cd24f40c3809e2ee939d5d1413625a1afb0e777c3562890cf7dafab2e53dc$before$,$after$eb63f5f288f700bd1dae68ce8f48703176cff1316c858e58b3b5653336f24cbb$after$),
    jsonb_build_array($before$7e26fe3bb4a8cce384f65853bacd302529a3ea681b189c95002092999df7c73f$before$,$after$c785198b2607945117ca56153e0f94e8fff604c438b3526051f69d368156faee$after$))),
  ('_authority_full_contract_storage_v3()',
   '025cd24f40c3809e2ee939d5d1413625a1afb0e777c3562890cf7dafab2e53dc',
   'eb63f5f288f700bd1dae68ce8f48703176cff1316c858e58b3b5653336f24cbb',
   jsonb_build_array(jsonb_build_array($before$7e26fe3bb4a8cce384f65853bacd302529a3ea681b189c95002092999df7c73f$before$,$after$c785198b2607945117ca56153e0f94e8fff604c438b3526051f69d368156faee$after$))),
  ('_authority_crud_storage_v3()',
   '7e26fe3bb4a8cce384f65853bacd302529a3ea681b189c95002092999df7c73f',
   'c785198b2607945117ca56153e0f94e8fff604c438b3526051f69d368156faee',
   jsonb_build_array(jsonb_build_array($before$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;
 custody:=to_regclass('kaname.authority_resource_withdrawal_custody');
 IF NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=custody AND c.relowner=owner_oid
  AND c.relkind='r' AND c.relpersistence='p'
  AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules OR c.relispartition OR c.relhassubclass)
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>owner_oid))
 OR EXISTS(SELECT FROM pg_catalog.pg_inherits WHERE inhrelid=custody OR inhparent=custody)
 OR EXISTS(SELECT FROM (VALUES
  (1,'object_type','text'::regtype),(2,'object_id','text'::regtype),
  (3,'project_id','text'::regtype),(4,'account_id','text'::regtype),(5,'catalog_type','text'::regtype),
  (6,'removed_version','timestamptz'::regtype),(7,'delete_through','timestamptz'::regtype)
 ) e(num,name,typ)
 FULL JOIN (SELECT * FROM pg_catalog.pg_attribute WHERE attrelid=custody AND attnum>0) a ON a.attnum=e.num
 WHERE e.num IS NULL OR a.attnum IS NULL OR a.attname<>e.name OR a.atttypid<>e.typ OR NOT a.attnotnull OR a.attisdropped
  OR a.atttypmod<>-1 OR a.atthasdef OR a.attidentity<>'' OR a.attgenerated<>'' OR a.attinhcount<>0 OR NOT a.attislocal
  OR EXISTS(SELECT FROM aclexplode(a.attacl) x WHERE x.grantee<>owner_oid))
 OR (SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid=custody)<>5
 OR NOT EXISTS(SELECT FROM pg_catalog.pg_constraint WHERE conrelid=custody AND conname='authority_resource_withdrawal_custody_pkey'
  AND contype='p' AND convalidated AND NOT condeferrable AND NOT condeferred AND conkey=ARRAY[1,2]::smallint[])
 OR EXISTS(SELECT FROM (VALUES
  ('authority_resource_withdrawal_custody_removed_finite','isfinite(removed_version)'),
  ('authority_resource_withdrawal_custody_cutoff_finite','isfinite(delete_through)'),
  ('authority_resource_withdrawal_custody_order','(removed_version <= delete_through)')
 ) e(name,expression)
 WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_constraint k WHERE k.conrelid=custody AND k.conname=e.name
  AND k.contype='c' AND k.convalidated AND NOT k.condeferrable AND NOT k.condeferred
  AND pg_get_expr(k.conbin,k.conrelid)=e.expression))
 OR (SELECT count(*) FROM pg_catalog.pg_index WHERE indrelid=custody)<>1
 OR NOT EXISTS(SELECT FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
  JOIN pg_catalog.pg_am am ON am.oid=c.relam
  WHERE i.indrelid=custody AND c.relname='authority_resource_withdrawal_custody_pkey' AND am.amname='btree'
   AND i.indisprimary AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate
   AND i.indnkeyatts=2 AND i.indnatts=2 AND i.indkey='1 2'::int2vector AND i.indpred IS NULL AND i.indexprs IS NULL)
 THEN RETURN false;END IF;
 SELECT k.oid INTO custody_scope FROM pg_catalog.pg_constraint k WHERE k.conrelid=custody
  AND k.confrelid='kaname.resource_registration_scope'::regclass AND k.conname='authority_resource_withdrawal_custody_scope'
  AND k.contype='f' AND k.convalidated AND NOT k.condeferrable AND NOT k.condeferred
  AND k.conkey=ARRAY[1,2,3,4]::smallint[] AND k.confkey=ARRAY[1,2,3,4]::smallint[]
  AND k.confupdtype='a' AND k.confdeltype='c' AND k.confmatchtype='s';
 IF custody_scope IS NULL
 OR (SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgconstraint=custody_scope)<>4
 OR EXISTS(SELECT FROM pg_catalog.pg_trigger WHERE tgrelid=custody AND tgconstraint<>custody_scope)
 OR EXISTS(SELECT FROM (VALUES
  (custody,'pg_catalog."RI_FKey_check_ins"()'::regprocedure::oid,5),
  (custody,'pg_catalog."RI_FKey_check_upd"()'::regprocedure::oid,17),
  ('kaname.resource_registration_scope'::regclass::oid,'pg_catalog."RI_FKey_cascade_del"()'::regprocedure::oid,9),
  ('kaname.resource_registration_scope'::regclass::oid,'pg_catalog."RI_FKey_noaction_upd"()'::regprocedure::oid,17)
 ) e(rel,fn,kind)
 WHERE NOT EXISTS(SELECT FROM pg_catalog.pg_trigger t WHERE t.tgconstraint=custody_scope
  AND t.tgrelid=e.rel AND t.tgfoid=e.fn AND t.tgtype::integer=e.kind AND t.tgenabled='O' AND t.tgisinternal
  AND NOT t.tgdeferrable AND NOT t.tginitdeferred AND t.tgnargs=0 AND t.tgqual IS NULL))
 THEN RETURN false;END IF;$before$,$after$ IF owner_oid IS DISTINCT FROM (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user) THEN RETURN false;END IF;$after$),
    jsonb_build_array($before$trigger_counts jsonb;trigger_count bigint;custody oid;custody_scope oid;$before$,$after$trigger_counts jsonb;trigger_count bigint;$after$),
    jsonb_build_array($before$9eb1f42576415d94593b6ca5888d1deefe050941b576549c0a0f34cfbc543fc8$before$,$after$759a821396ab5850fd5aac25756c0403129d685aec1aa7e7f63bf95c8126f136$after$),
    jsonb_build_array($before$cbd3a4e37899a29ed5a73a234456693cf40a4de805cbd09ddf1ec53b6ec893b4$before$,$after$f0f6e4cd669c371aeac11b8707ee9925919b9757f61bbc75ddc2127483d54626$after$))),
  ('_authority_resource_effect_applied_v2()',
   '9eb1f42576415d94593b6ca5888d1deefe050941b576549c0a0f34cfbc543fc8',
   '759a821396ab5850fd5aac25756c0403129d685aec1aa7e7f63bf95c8126f136',
   jsonb_build_array(jsonb_build_array($before$ PERFORM kaname._authority_resource_consume_required_v2(ordinal);
 -- Only the actual, consumed root mirror deletion can mint custody.
 IF TG_RELID='kaname.resource_mirror'::regclass AND TG_OP='DELETE'
  AND manifest#>'{intent,Action}'='2'::jsonb THEN
  step:=manifest#>'{registration_program,commands}'->((manifest->>'object_command')::integer-1);
  IF step ? 'withdrawal_custody' THEN
   custody:=step->'withdrawal_custody';
   IF manifest->'registration_program_claimed' IS DISTINCT FROM 'true'::jsonb
    OR step->>'kind' IS DISTINCT FROM 'cleanup_mirror_delete' OR step->'object' IS DISTINCT FROM '0'::jsonb
    OR step->'deleted' IS DISTINCT FROM 'true'::jsonb OR step->'drop_all' IS DISTINCT FROM 'false'::jsonb
    OR (custody->>'object_type',custody->>'object_id',custody->>'catalog_type')
       IS DISTINCT FROM (step->>'object_type',OLD.object_id,OLD.object_type)
    OR custody->>'object_type' IS DISTINCT FROM manifest#>>'{registration_certificate,model_type}'
    OR custody->>'object_id' IS DISTINCT FROM manifest#>>'{registration_certificate,object_id}'
    OR 'project:'||(custody->>'project_id') IS DISTINCT FROM manifest#>>'{registration_certificate,tuple,User}'
    OR custody->'delete_through' IS DISTINCT FROM step->'version'
    OR custody->'removed_version' IS DISTINCT FROM to_jsonb(OLD.source_version) THEN
    RAISE EXCEPTION 'withdrawal custody differs from the applied root deletion' USING ERRCODE='42501';
   END IF;
   INSERT INTO kaname.authority_resource_withdrawal_custody
    (object_type,object_id,project_id,account_id,catalog_type,removed_version,delete_through)
   SELECT r.object_type,r.object_id,r.project_id,r.account_id,r.catalog_type,r.removed_version,r.delete_through
   FROM jsonb_populate_record(NULL::kaname.authority_resource_withdrawal_custody,custody) r;
  END IF;
 END IF;
 RETURN NULL;$before$,$after$ PERFORM kaname._authority_resource_consume_required_v2(ordinal);
 RETURN NULL;$after$),
    jsonb_build_array($before$ ordinal integer;v_old_image jsonb;v_new_image jsonb;step jsonb;custody jsonb;$before$,$after$ ordinal integer;v_old_image jsonb;v_new_image jsonb;$after$))),
  ('_authority_resource_unregistration_direct_program_v2(jsonb,jsonb,timestamptz)',
   'cbd3a4e37899a29ed5a73a234456693cf40a4de805cbd09ddf1ec53b6ec893b4',
   'f0f6e4cd669c371aeac11b8707ee9925919b9757f61bbc75ddc2127483d54626',
   jsonb_build_array(jsonb_build_array($before$   'images',image_rows,'operations','{"resource_mirror":["DELETE"]}'::jsonb)
   || CASE WHEN object_index=0 AND custody IS NOT NULL THEN jsonb_build_object('withdrawal_custody',custody) ELSE '{}'::jsonb END);
  SELECT coalesce(jsonb_agg(value),'[]'::jsonb) INTO image_rows$before$,$after$   'images',image_rows,'operations','{"resource_mirror":["DELETE"]}'::jsonb));
  SELECT coalesce(jsonb_agg(value),'[]'::jsonb) INTO image_rows$after$),
    jsonb_build_array($before$   ;
   retired_project:=old_scope IS NOT NULL;
   work:=work+jsonb_array_length(scope_capture->'states');
   IF retired_project AND certificate#>'{catalog,live}'='true'::jsonb
    AND certificate#>'{catalog,permanent_project}'='false'::jsonb
    AND certificate#>'{catalog,project_bindings_held}'='false'::jsonb
    AND object_value#>'{proposal,drop_all}'='false'::jsonb
    AND isfinite(kaname._authority_resource_registration_version_v2(direct->>'removed_version')) THEN
    -- The same unconditional root fact is needed for its retirement.
    IF EXISTS (
     SELECT FROM jsonb_array_elements(before_state->'facts') AS source(fact)
     WHERE fact->>'relation'='project' AND fact->>'subject'=certificate#>>'{tuple,User}'
      AND fact->>'condition_name'='' AND fact->'condition_params'='{}'::jsonb
      AND kaname._authority_resource_registration_version_v2(fact->>'source_version')<=source_version
    ) THEN
     custody:=old_scope||jsonb_build_object('catalog_type',certificate->>'object_type',
      'removed_version',direct->'removed_version','delete_through',source_version);
    END IF;
    work:=work+jsonb_array_length(before_state->'facts');
   END IF;$before$,$after$   ) INTO retired_project;
   work:=work+jsonb_array_length(scope_capture->'states');$after$),
    jsonb_build_array($before$   SELECT state->2 INTO old_scope
    FROM jsonb_array_elements(scope_capture->'states') AS saved(state)$before$,$after$   SELECT EXISTS (
    SELECT FROM jsonb_array_elements(scope_capture->'states') AS saved(state)$after$),
    jsonb_build_array($before$image_rows jsonb;scope_capture jsonb;old_scope jsonb;custody jsonb;$before$,$after$image_rows jsonb;scope_capture jsonb;$after$)))
 ) AS rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'project withdrawal custody predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'project withdrawal custody edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'project withdrawal custody replacement differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
   IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'project withdrawal custody installed body differs for %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'project withdrawal custody FULL storage closure differs' USING ERRCODE='55000';
 END IF;
END;
$custody$;
-- +goose StatementEnd

DROP TABLE kaname.authority_resource_withdrawal_custody;
