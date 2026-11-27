-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
-- Ровно те элементы, которые могут удовлетворить target.resources @> [{type,id}].
-- Дополнительные поля старых строк не меняют совпадение. Иные JSON-формы не
-- содержат искомого объекта и не требуют изменения или отбраковки строки.
CREATE FUNCTION kaname._authority_binding_target_coordinates_v1(p_target jsonb)
RETURNS SETOF text LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $coords$
 SELECT jsonb_build_array(item->>'type',item->>'id')::text
 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_target->'resources')='array'
  THEN p_target->'resources' ELSE '[]'::jsonb END) item
 WHERE jsonb_typeof(item->'type')='string' AND jsonb_typeof(item->'id')='string'
$coords$;
-- +goose StatementEnd

-- +goose StatementBegin
-- Одна проверка на оператор. Читатель берёт EXCLUSIVE на имя, поэтому писатели
-- с одинаковой координатой могут совместно удерживать SHARE. TRUNCATE сам
-- требует AccessExclusive на таблицу, которую читатель открыл до сверки.
CREATE FUNCTION kaname._authority_binding_named_target_changed_v1()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $changed$
DECLARE sources text; prepared boolean; entry record; held_count integer:=0;
BEGIN
 IF TG_RELID<>'kaname.access_bindings'::regclass OR TG_LEVEL<>'STATEMENT' OR TG_WHEN<>'AFTER' THEN
  RAISE EXCEPTION 'invalid named binding trigger' USING ERRCODE='42501';
 END IF;
 CASE TG_OP
 WHEN 'INSERT' THEN sources:='SELECT target FROM new_named_rows WHERE revoked_at IS NULL';
 WHEN 'DELETE' THEN sources:='SELECT target FROM old_named_rows WHERE revoked_at IS NULL';
 WHEN 'UPDATE' THEN sources:='SELECT target FROM old_named_rows WHERE revoked_at IS NULL
  UNION ALL SELECT target FROM new_named_rows WHERE revoked_at IS NULL';
 ELSE RAISE EXCEPTION 'invalid named binding operation' USING ERRCODE='42501';
 END CASE;
 -- Typed/full уже исключает подписанного читателя (RowExclusive на том же
 -- latch). В этой ветви не захватываем дополнительные замки после final clock.
 IF EXISTS(SELECT FROM pg_catalog.pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted
  AND l.locktype='relation' AND l.database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
  AND l.relation='kaname.authority_producer_population_latch'::regclass
  AND l.mode IN ('ShareLock','ShareRowExclusiveLock','ExclusiveLock','AccessExclusiveLock')) THEN RETURN NULL; END IF;
 FOR entry IN EXECUTE 'SELECT hashtext(k COLLATE "C") h,min(k COLLATE "C") k FROM ('||sources||') b
  CROSS JOIN LATERAL kaname._authority_binding_target_coordinates_v1(b.target) k
  GROUP BY hashtext(k COLLATE "C") ORDER BY 1 LIMIT 4097' LOOP
  IF held_count=4096 THEN RAISE EXCEPTION 'named binding guard key budget exceeded' USING ERRCODE='54000'; END IF;
  held_count:=held_count+1;
  IF prepared IS NULL THEN prepared:=kaname._authority_producer_resource_v2() IS NOT NULL; END IF;
  IF prepared THEN
   -- Resource SOURCE подготовил полный OLD. При отзыве координаты сохраняются
   -- либо сужаются; проверяем физические замки и для фактического NEW.
   PERFORM kaname._authority_resource_preheld_key_v2(1262569309,entry.k COLLATE "C",false);
  ELSIF NOT pg_try_advisory_xact_lock_shared(1262569309,entry.h) THEN
   RAISE EXCEPTION 'named binding target is being read' USING ERRCODE='40001';
  END IF;
 END LOOP;
 RETURN NULL;
END;
$changed$;
-- +goose StatementEnd

CREATE TRIGGER binding_named_target_insert AFTER INSERT ON kaname.access_bindings
 REFERENCING NEW TABLE AS new_named_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname._authority_binding_named_target_changed_v1();
CREATE TRIGGER binding_named_target_delete AFTER DELETE ON kaname.access_bindings
 REFERENCING OLD TABLE AS old_named_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname._authority_binding_named_target_changed_v1();
CREATE TRIGGER binding_named_target_update AFTER UPDATE ON kaname.access_bindings
 REFERENCING OLD TABLE AS old_named_rows NEW TABLE AS new_named_rows FOR EACH STATEMENT EXECUTE FUNCTION kaname._authority_binding_named_target_changed_v1();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_binding_named_target_storage_v1()
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $shape$
 SELECT EXISTS(SELECT FROM pg_class c WHERE c.oid='kaname.access_bindings'::regclass
  AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='kaname.authority_writer_protocol'::regclass)
  AND c.relkind='r' AND c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
  AND NOT c.relispartition AND NOT c.relhasrules
  AND NOT EXISTS(SELECT FROM pg_inherits WHERE inhparent=c.oid OR inhrelid=c.oid))
 AND NOT EXISTS(SELECT FROM (VALUES
  ('binding_named_target_insert',4,NULL::text,'new_named_rows'),
  ('binding_named_target_delete',8,'old_named_rows',NULL),
  ('binding_named_target_update',16,'old_named_rows','new_named_rows')
 ) expected(name,kind,old_source,new_source)
 WHERE NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='kaname.access_bindings'::regclass
  AND t.tgname=expected.name AND t.tgfoid='kaname._authority_binding_named_target_changed_v1()'::regprocedure
  AND t.tgtype=expected.kind AND t.tgenabled='O' AND NOT t.tgisinternal AND t.tgconstraint=0
  AND t.tgnargs=0 AND t.tgattr=''::int2vector AND t.tgqual IS NULL
  AND t.tgoldtable::text IS NOT DISTINCT FROM expected.old_source
  AND t.tgnewtable::text IS NOT DISTINCT FROM expected.new_source))
$shape$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_resource_first_registration_named_bindings_v1(
 p_index jsonb,p_receipt jsonb,p_scopes jsonb,p_named jsonb,p_rows integer,p_reads integer
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $named$
DECLARE census jsonb; typ text; identifier text; coordinate text; remaining integer;
 expected_count integer; actual_count integer; expected_by_tuple jsonb; same boolean;
BEGIN
 IF p_reads IS NULL OR p_reads NOT BETWEEN 25 AND 4096 OR p_rows IS NULL OR p_rows NOT BETWEEN 1 AND 100000
  OR octet_length(p_index::text)::bigint+octet_length(p_scopes::text)::bigint+octet_length(p_named::text)::bigint>67108864 THEN
  RAISE EXCEPTION 'first registration named source budget exceeded' USING ERRCODE='54000';
 END IF;
 census:=kaname._authority_resource_first_registration_scope_bindings_v1(p_index,p_receipt,p_scopes,p_rows,p_reads-4);
 typ:=census->>'object_type'; identifier:=census->>'object_id';
 remaining:=p_rows-(census->>'logical_rows')::integer;
 IF jsonb_typeof(p_named->'states') IS DISTINCT FROM 'array'
  OR p_named-'states' IS DISTINCT FROM jsonb_build_object('kind',19,'type',typ,'id',identifier,'projection','') THEN
  RAISE EXCEPTION 'first registration named source coordinate differs' USING ERRCODE='42501';
 END IF;
 expected_count:=jsonb_array_length(p_named->'states');
 IF expected_count>remaining THEN RAISE EXCEPTION 'first registration named source rows exceeded' USING ERRCODE='54000'; END IF;
 -- Keep the original rr witness order and index only by physical coordinates.
 SELECT coalesce(jsonb_object_agg(e.tuple_prefix||']',e.state)
   FILTER (WHERE e.tuple_prefix IS NOT NULL),'{}'),
  coalesce(bool_and(e.tuple_prefix IS NOT NULL
   AND (e.previous IS NULL OR e.previous COLLATE "C" < e.state COLLATE "C")),true)
 INTO expected_by_tuple,same FROM (
  SELECT t.item#>>'{}' AS state,
   CASE WHEN jsonb_typeof(t.item)='string' THEN
    substring(t.item#>>'{}' FROM $tuple$^(\["[0-9]+", "\([0-9]+,[0-9]+\)"), $tuple$)
   END AS tuple_prefix,
   lag(t.item#>>'{}') OVER (ORDER BY t.ordinal) AS previous
  FROM jsonb_array_elements(p_named->'states') WITH ORDINALITY AS t(item,ordinal)
 ) e;
 IF same IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration named source changed' USING ERRCODE='P1034';
 END IF;
 BEGIN
  LOCK TABLE ONLY kaname.access_bindings IN ACCESS SHARE MODE NOWAIT;
 EXCEPTION WHEN lock_not_available THEN
  RAISE EXCEPTION 'named binding relation is being changed' USING ERRCODE='40001';
 END;
 IF kaname._authority_binding_named_target_storage_v1() IS DISTINCT FROM true
  OR NOT coalesce(has_table_privilege((kaname.authority_protocol_attestation()->>'invoker_oid')::oid,
    'kaname.access_bindings','SELECT'),false) THEN
  RAISE EXCEPTION 'named binding guard storage or privileges differ' USING ERRCODE='42501';
 END IF;
 coordinate:=jsonb_build_array(typ,identifier)::text;
 IF NOT pg_try_advisory_xact_lock(1262569309,hashtext(coordinate COLLATE "C")) THEN
  RAISE EXCEPTION 'named binding target is being written' USING ERRCODE='40001';
 END IF;
 -- A separate statement takes the current snapshot under the guard, even for
 -- an empty RR result. Unknown tuples never build a full row witness.
 SELECT count(*)::integer,coalesce(bool_and(s.same),true) INTO actual_count,same FROM (
  SELECT CASE WHEN e.state IS NULL THEN false
   ELSE jsonb_build_array(b.xmin::text,b.ctid::text,to_jsonb(b))::text COLLATE "C" = e.state COLLATE "C"
  END AS same
  FROM ONLY kaname.access_bindings b
  CROSS JOIN LATERAL (SELECT expected_by_tuple->>jsonb_build_array(b.xmin::text,b.ctid::text)::text AS state) e
  WHERE b.revoked_at IS NULL
   AND b.target->'resources' @> jsonb_build_array(jsonb_build_object('type',typ,'id',identifier))
  LIMIT (expected_count+1)) s;
 IF actual_count>remaining THEN RAISE EXCEPTION 'first registration named source rows exceeded' USING ERRCODE='54000'; END IF;
 IF actual_count<>expected_count OR same IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration named source changed' USING ERRCODE='P1034';
 END IF;
 RETURN census||jsonb_build_object('named_count',actual_count,'named_predicate',p_named-'states',
  'logical_rows',(census->>'logical_rows')::integer+actual_count,'logical_reads',(census->>'logical_reads')::integer+4);
END;
$named$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $private$
DECLARE f regprocedure; recipient record;
BEGIN
 FOREACH f IN ARRAY ARRAY[
  'kaname._authority_binding_named_target_storage_v1()'::regprocedure,
  'kaname._authority_binding_target_coordinates_v1(jsonb)'::regprocedure,
  'kaname._authority_binding_named_target_changed_v1()'::regprocedure,
  'kaname._authority_resource_first_registration_named_bindings_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)'::regprocedure] LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',f);
  FOR recipient IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
   JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=f AND a.grantee<>p.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',f,recipient.rolname);
  END LOOP;
 END LOOP;
END;
$private$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $storage$
DECLARE item record;fn regprocedure;original text;body text;definition text;marker text;edit jsonb;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_resource_unregistration_prepare_v2(jsonb,integer,integer)','ed2c4fcf57221f8687c3d086a286bb738add6cfa84cebfda2fc0a20a95a37ace','0b3db5c5d17e95abdac9eebd6b627d38185cf141785c8ef972acb79b6dedc4ed',$edits$[["sequence_body jsonb;used_rows","sequence_body jsonb;named_hash integer;named_holds integer:=0;used_rows"],[" SELECT * INTO STRICT authority_result FROM kaname._authority_resource_registration_authority_wait_v2("," -- Verified withdrawal only removes target coordinates or revokes the row. Hold\n -- live OLD and final NEW before choosing the clock. Prove every intermediate\n -- actual image against these preheld keys in the statement guard.\n FOR named_hash IN SELECT DISTINCT hashtext(coordinate COLLATE \"C\")\n  FROM jsonb_object_keys(verified->'changed_bindings') bid\n  CROSS JOIN LATERAL (VALUES\n   (verified#>ARRAY['census','bindings',bid]),\n   (verified#>ARRAY['bindings',bid])\n  ) images(binding)\n  CROSS JOIN LATERAL kaname._authority_binding_target_coordinates_v1(images.binding->'target') coordinate\n  WHERE images.binding->>'revoked_at' IS NULL\n  ORDER BY 1 LIMIT 4097 LOOP\n  IF named_holds=4096 OR used_reads>=p_reads THEN\n   RAISE EXCEPTION 'cleanup named binding guard budget exceeded' USING ERRCODE='54000';\n  END IF;\n  named_holds:=named_holds+1;used_reads:=used_reads+1;\n  IF NOT pg_try_advisory_xact_lock_shared(1262569309,named_hash) THEN\n   RAISE EXCEPTION 'named binding target is being read' USING ERRCODE='40001';\n  END IF;\n END LOOP;\n SELECT * INTO STRICT authority_result FROM kaname._authority_resource_registration_authority_wait_v2("]]$edits$::jsonb),
        ('_authority_crud_storage_v3()','a31f1bfc21ee5ee2da22e79e3a22cc2f03b9ca3ed676a6d3bf8fc7ccc1b39b85','17bdba5a6307b696bece7fbb0d02824a0542f6255d1ac69a9d793281a2b603cb',$edits$[[" ('_authority_resource_unregistration_prepare_v2(jsonb,integer,integer)','ed2c4fcf57221f8687c3d086a286bb738add6cfa84cebfda2fc0a20a95a37ace',true,'v',true,'preserve'),"," ('_authority_binding_target_coordinates_v1(jsonb)','f1811fdaf40a990231f3ada3ab41e1088b1dd9b500413685b0b2f24d3e15754e',false,'i',true,'private'),\n ('_authority_binding_named_target_changed_v1()','8931f3650f4fd5acb34b92b587362348bd6a3f2e97671468f875d87ba1560ab9',true,'v',true,'private'),\n ('_authority_binding_named_target_storage_v1()','6061f754489b10b01b8ae1763ad0f417c432b8e5c0d74aa6f6ff0bcb25876196',false,'s',true,'private'),\n ('_authority_resource_first_registration_named_bindings_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','e7382c25b3dfaf0b8c15a2a6ede2cd8425723374320a3e7a17b1ee7996a5285f',false,'v',true,'private'),\n ('_authority_resource_unregistration_prepare_v2(jsonb,integer,integer)','0b3db5c5d17e95abdac9eebd6b627d38185cf141785c8ef972acb79b6dedc4ed',true,'v',true,'preserve'),"],[" SELECT relowner INTO owner_oid FROM pg_catalog.pg_class WHERE oid='kaname.authority_writer_protocol'::regclass;"," SELECT relowner INTO owner_oid FROM pg_catalog.pg_class WHERE oid='kaname.authority_writer_protocol'::regclass;\n IF kaname._authority_binding_named_target_storage_v1() IS DISTINCT FROM true THEN RETURN false;END IF;"]]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','18d347c292b6ad2a7095cea798cce0fbab5c26cfd40d10c0edf1d83c056f5b62','1fc2e523c762b4247bb870c964fe38d38a0e16d7158828acf0acbb7d763027c8',$edits$[["a31f1bfc21ee5ee2da22e79e3a22cc2f03b9ca3ed676a6d3bf8fc7ccc1b39b85","17bdba5a6307b696bece7fbb0d02824a0542f6255d1ac69a9d793281a2b603cb"]]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','e0e32fe416eb94c877244b27eb718f84cc92ad0aba4e1407f9a5840359281b19','fe2432f01f5b58400d3bc653f7fa1b472ad8f03fe177adb952837dde46adb461',$edits$[["a31f1bfc21ee5ee2da22e79e3a22cc2f03b9ca3ed676a6d3bf8fc7ccc1b39b85","17bdba5a6307b696bece7fbb0d02824a0542f6255d1ac69a9d793281a2b603cb"],["18d347c292b6ad2a7095cea798cce0fbab5c26cfd40d10c0edf1d83c056f5b62","1fc2e523c762b4247bb870c964fe38d38a0e16d7158828acf0acbb7d763027c8"]]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','54f31a9d2f6ce4e1ee963d0d1e9a42fd82c162b4d433f7b5a5b13359e257153e','0f262ec81feafc4478a67e046ab786f798449c1b34cd8dfaa7f0927c4228aed4',$edits$[["18d347c292b6ad2a7095cea798cce0fbab5c26cfd40d10c0edf1d83c056f5b62","1fc2e523c762b4247bb870c964fe38d38a0e16d7158828acf0acbb7d763027c8"]]$edits$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','f57ab3f10762ef5dc47b2315301215e4f180fbf6cdb51e1292b5a5c09d27df9e','72f841376c68e60b5335e3f5ef3625eb64681b11ed6c16d3cb3393074738f5d8',$edits$[["54f31a9d2f6ce4e1ee963d0d1e9a42fd82c162b4d433f7b5a5b13359e257153e","0f262ec81feafc4478a67e046ab786f798449c1b34cd8dfaa7f0927c4228aed4"]]$edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'named binding guard predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'named binding guard replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'named binding guard body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'named binding guard installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'named binding guard storage graph differs' USING ERRCODE='55000';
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
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','72f841376c68e60b5335e3f5ef3625eb64681b11ed6c16d3cb3393074738f5d8','f57ab3f10762ef5dc47b2315301215e4f180fbf6cdb51e1292b5a5c09d27df9e',$edits$[["0f262ec81feafc4478a67e046ab786f798449c1b34cd8dfaa7f0927c4228aed4","54f31a9d2f6ce4e1ee963d0d1e9a42fd82c162b4d433f7b5a5b13359e257153e"]]$edits$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','0f262ec81feafc4478a67e046ab786f798449c1b34cd8dfaa7f0927c4228aed4','54f31a9d2f6ce4e1ee963d0d1e9a42fd82c162b4d433f7b5a5b13359e257153e',$edits$[["1fc2e523c762b4247bb870c964fe38d38a0e16d7158828acf0acbb7d763027c8","18d347c292b6ad2a7095cea798cce0fbab5c26cfd40d10c0edf1d83c056f5b62"]]$edits$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','fe2432f01f5b58400d3bc653f7fa1b472ad8f03fe177adb952837dde46adb461','e0e32fe416eb94c877244b27eb718f84cc92ad0aba4e1407f9a5840359281b19',$edits$[["1fc2e523c762b4247bb870c964fe38d38a0e16d7158828acf0acbb7d763027c8","18d347c292b6ad2a7095cea798cce0fbab5c26cfd40d10c0edf1d83c056f5b62"],["17bdba5a6307b696bece7fbb0d02824a0542f6255d1ac69a9d793281a2b603cb","a31f1bfc21ee5ee2da22e79e3a22cc2f03b9ca3ed676a6d3bf8fc7ccc1b39b85"]]$edits$::jsonb),
        ('_authority_full_contract_storage_v3()','1fc2e523c762b4247bb870c964fe38d38a0e16d7158828acf0acbb7d763027c8','18d347c292b6ad2a7095cea798cce0fbab5c26cfd40d10c0edf1d83c056f5b62',$edits$[["17bdba5a6307b696bece7fbb0d02824a0542f6255d1ac69a9d793281a2b603cb","a31f1bfc21ee5ee2da22e79e3a22cc2f03b9ca3ed676a6d3bf8fc7ccc1b39b85"]]$edits$::jsonb),
        ('_authority_crud_storage_v3()','17bdba5a6307b696bece7fbb0d02824a0542f6255d1ac69a9d793281a2b603cb','a31f1bfc21ee5ee2da22e79e3a22cc2f03b9ca3ed676a6d3bf8fc7ccc1b39b85',$edits$[[" SELECT relowner INTO owner_oid FROM pg_catalog.pg_class WHERE oid='kaname.authority_writer_protocol'::regclass;\n IF kaname._authority_binding_named_target_storage_v1() IS DISTINCT FROM true THEN RETURN false;END IF;"," SELECT relowner INTO owner_oid FROM pg_catalog.pg_class WHERE oid='kaname.authority_writer_protocol'::regclass;"],[" ('_authority_binding_target_coordinates_v1(jsonb)','f1811fdaf40a990231f3ada3ab41e1088b1dd9b500413685b0b2f24d3e15754e',false,'i',true,'private'),\n ('_authority_binding_named_target_changed_v1()','8931f3650f4fd5acb34b92b587362348bd6a3f2e97671468f875d87ba1560ab9',true,'v',true,'private'),\n ('_authority_binding_named_target_storage_v1()','6061f754489b10b01b8ae1763ad0f417c432b8e5c0d74aa6f6ff0bcb25876196',false,'s',true,'private'),\n ('_authority_resource_first_registration_named_bindings_v1(jsonb,jsonb,jsonb,jsonb,integer,integer)','e7382c25b3dfaf0b8c15a2a6ede2cd8425723374320a3e7a17b1ee7996a5285f',false,'v',true,'private'),\n ('_authority_resource_unregistration_prepare_v2(jsonb,integer,integer)','0b3db5c5d17e95abdac9eebd6b627d38185cf141785c8ef972acb79b6dedc4ed',true,'v',true,'preserve'),"," ('_authority_resource_unregistration_prepare_v2(jsonb,integer,integer)','ed2c4fcf57221f8687c3d086a286bb738add6cfa84cebfda2fc0a20a95a37ace',true,'v',true,'preserve'),"]]$edits$::jsonb),
        ('_authority_resource_unregistration_prepare_v2(jsonb,integer,integer)','0b3db5c5d17e95abdac9eebd6b627d38185cf141785c8ef972acb79b6dedc4ed','ed2c4fcf57221f8687c3d086a286bb738add6cfa84cebfda2fc0a20a95a37ace',$edits$[[" -- Verified withdrawal only removes target coordinates or revokes the row. Hold\n -- live OLD and final NEW before choosing the clock. Prove every intermediate\n -- actual image against these preheld keys in the statement guard.\n FOR named_hash IN SELECT DISTINCT hashtext(coordinate COLLATE \"C\")\n  FROM jsonb_object_keys(verified->'changed_bindings') bid\n  CROSS JOIN LATERAL (VALUES\n   (verified#>ARRAY['census','bindings',bid]),\n   (verified#>ARRAY['bindings',bid])\n  ) images(binding)\n  CROSS JOIN LATERAL kaname._authority_binding_target_coordinates_v1(images.binding->'target') coordinate\n  WHERE images.binding->>'revoked_at' IS NULL\n  ORDER BY 1 LIMIT 4097 LOOP\n  IF named_holds=4096 OR used_reads>=p_reads THEN\n   RAISE EXCEPTION 'cleanup named binding guard budget exceeded' USING ERRCODE='54000';\n  END IF;\n  named_holds:=named_holds+1;used_reads:=used_reads+1;\n  IF NOT pg_try_advisory_xact_lock_shared(1262569309,named_hash) THEN\n   RAISE EXCEPTION 'named binding target is being read' USING ERRCODE='40001';\n  END IF;\n END LOOP;\n SELECT * INTO STRICT authority_result FROM kaname._authority_resource_registration_authority_wait_v2("," SELECT * INTO STRICT authority_result FROM kaname._authority_resource_registration_authority_wait_v2("],["sequence_body jsonb;named_hash integer;named_holds integer:=0;used_rows","sequence_body jsonb;used_rows"]]$edits$::jsonb)
    ) AS x(signature,prior,installed,edits) LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
            OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'named binding guard predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        body:=original;
        FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
            IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
                RAISE EXCEPTION 'named binding guard replacement ambiguous: %',item.signature USING ERRCODE='55000';
            END IF;
            body:=replace(body,edit->>0,edit->>1);
        END LOOP;
        marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF marker IS NULL OR strpos(definition,marker||original||marker)=0
            OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'named binding guard body differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,marker||original||marker,quote_literal(body));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc p WHERE p.oid=fn)
            IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'named binding guard installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
        OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'named binding guard storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$storage$;
-- +goose StatementEnd
DROP TRIGGER binding_named_target_insert ON kaname.access_bindings;
DROP TRIGGER binding_named_target_update ON kaname.access_bindings;
DROP TRIGGER binding_named_target_delete ON kaname.access_bindings;
DROP FUNCTION kaname._authority_resource_first_registration_named_bindings_v1(jsonb,jsonb,jsonb,jsonb,integer,integer);
DROP FUNCTION kaname._authority_binding_named_target_storage_v1();
DROP FUNCTION kaname._authority_binding_named_target_changed_v1();
DROP FUNCTION kaname._authority_binding_target_coordinates_v1(jsonb);
