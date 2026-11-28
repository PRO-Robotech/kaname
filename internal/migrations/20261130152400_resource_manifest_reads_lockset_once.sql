-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Verify resource lock witnesses against one fresh lock manager snapshot.
-- Repin the dependent storage and metadata verifiers in the same transaction.

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $repin$
DECLARE item record;edit jsonb;fn regprocedure;before_body text;after_body text;definition text;marker text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource lock witness snapshot requires intact storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('_authority_resource_manifest_v2()',
  'f1a145d022c58cd8ec8ca1403fcb5476ef49ee5d2f6670b7a844c91bb159846b',
  '5f1ae33ca6f16c501858aaedfa13ed39cc44a89611641e7cfdbb23da5335e2e9',
  jsonb_build_array(jsonb_build_array($old$DECLARE proof jsonb; manifest jsonb; storage oid; item jsonb; expected_mode text;$old$,$new$DECLARE proof jsonb; manifest jsonb; storage oid; relation_missing boolean; advisory_missing boolean;$new$),
   jsonb_build_array($old$ -- Все элементы записал сервер после успешного acquisition. Здесь допустима
 -- только проверка pg_locks, без попытки получить недостающий lock.
 FOR item IN SELECT value FROM jsonb_array_elements(manifest->'held_relations') LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_locks l WHERE l.pid=pg_backend_pid()
   AND l.locktype='relation' AND l.database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
   AND l.relation=(item->>'oid')::oid AND l.mode=item->>'mode' AND l.granted) THEN
   RAISE EXCEPTION 'resource preheld relation lock missing' USING ERRCODE='42501';
  END IF;
 END LOOP;
 FOR item IN SELECT value FROM jsonb_array_elements(manifest->'held_advisory') LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_locks l WHERE l.pid=pg_backend_pid()
   AND l.locktype='advisory' AND l.database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
   AND l.classid=(item->>'classid')::oid AND l.objid=(item->>'objid')::oid
   AND l.objsubid=(item->>'objsubid')::smallint AND l.mode=item->>'mode' AND l.granted) THEN
   RAISE EXCEPTION 'resource preheld advisory lock missing' USING ERRCODE='42501';
  END IF;
 END LOOP;
$old$,$new$ -- Проверяем все серверные свидетели по свежему снимку lock manager.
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
$new$))),
 ('_authority_crud_storage_v3()',
  '17fe9a299d081276a1e9b22eb37097e0ae7a22fffc882dac8a16012b40997fc4',
  '42a955e511f21b9c17ff9cdb7415044d9bf6ffd794700eb3df6e69cf6b220010',
  jsonb_build_array(jsonb_build_array($old$f1a145d022c58cd8ec8ca1403fcb5476ef49ee5d2f6670b7a844c91bb159846b$old$,$new$5f1ae33ca6f16c501858aaedfa13ed39cc44a89611641e7cfdbb23da5335e2e9$new$))),
 ('_authority_full_contract_storage_v3()',
  '7f53c37dbb56f05efab661aae54700bc588878c4c6929ea90b59801bf8881113',
  '6a51051e464046ec2c53467b00c11437fc521f96d1911fe94a098e1f4a7629da',
  jsonb_build_array(jsonb_build_array($old$17fe9a299d081276a1e9b22eb37097e0ae7a22fffc882dac8a16012b40997fc4$old$,$new$42a955e511f21b9c17ff9cdb7415044d9bf6ffd794700eb3df6e69cf6b220010$new$))),
 ('authority_metadata_service_account_access_label_ready_v1()',
  '5550e3ae829d700e10471ba1b2d2218b679fd3437e9b20bacc99c8d811f2ebfd',
  'b9c5daad7002fa761fea0dc4343761b9cbc92eb5bd1479d90bcb8972dc3db615',
  jsonb_build_array(jsonb_build_array($old$17fe9a299d081276a1e9b22eb37097e0ae7a22fffc882dac8a16012b40997fc4$old$,$new$42a955e511f21b9c17ff9cdb7415044d9bf6ffd794700eb3df6e69cf6b220010$new$),
   jsonb_build_array($old$7f53c37dbb56f05efab661aae54700bc588878c4c6929ea90b59801bf8881113$old$,$new$6a51051e464046ec2c53467b00c11437fc521f96d1911fe94a098e1f4a7629da$new$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  'ccc9878439031361faf63c24b8664cf7b4509635fba26dccc49eb9e0c5d929df',
  '225dcc8e9896a4b01c19fac27af46529b1b1717f5055f910caf1ef60c68d3d39',
  jsonb_build_array(jsonb_build_array($old$7f53c37dbb56f05efab661aae54700bc588878c4c6929ea90b59801bf8881113$old$,$new$6a51051e464046ec2c53467b00c11437fc521f96d1911fe94a098e1f4a7629da$new$))),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  '7d0e3420ccef11f5b61a4a21d8043080042eaa28182c412dc3242527e04f941e',
  '78c6a9eac591221b303c56f9325596751f46f95133f4ed06bc5647773f8aa36f',
  jsonb_build_array(jsonb_build_array($old$ccc9878439031361faf63c24b8664cf7b4509635fba26dccc49eb9e0c5d929df$old$,$new$225dcc8e9896a4b01c19fac27af46529b1b1717f5055f910caf1ef60c68d3d39$new$)))
 ) AS expected(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
  OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'resource lock witness snapshot predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(after_body)-octet_length(replace(after_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'resource lock witness snapshot replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||before_body||marker)=0
  OR encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'resource lock witness snapshot body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
     IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'resource lock witness snapshot installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource lock witness snapshot storage seal failed' USING ERRCODE='55000';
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
DECLARE item record;edit jsonb;fn regprocedure;before_body text;after_body text;definition text;marker text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource lock witness snapshot requires intact storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  '78c6a9eac591221b303c56f9325596751f46f95133f4ed06bc5647773f8aa36f',
  '7d0e3420ccef11f5b61a4a21d8043080042eaa28182c412dc3242527e04f941e',
  jsonb_build_array(jsonb_build_array($old$225dcc8e9896a4b01c19fac27af46529b1b1717f5055f910caf1ef60c68d3d39$old$,$new$ccc9878439031361faf63c24b8664cf7b4509635fba26dccc49eb9e0c5d929df$new$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '225dcc8e9896a4b01c19fac27af46529b1b1717f5055f910caf1ef60c68d3d39',
  'ccc9878439031361faf63c24b8664cf7b4509635fba26dccc49eb9e0c5d929df',
  jsonb_build_array(jsonb_build_array($old$6a51051e464046ec2c53467b00c11437fc521f96d1911fe94a098e1f4a7629da$old$,$new$7f53c37dbb56f05efab661aae54700bc588878c4c6929ea90b59801bf8881113$new$))),
 ('authority_metadata_service_account_access_label_ready_v1()',
  'b9c5daad7002fa761fea0dc4343761b9cbc92eb5bd1479d90bcb8972dc3db615',
  '5550e3ae829d700e10471ba1b2d2218b679fd3437e9b20bacc99c8d811f2ebfd',
  jsonb_build_array(jsonb_build_array($old$6a51051e464046ec2c53467b00c11437fc521f96d1911fe94a098e1f4a7629da$old$,$new$7f53c37dbb56f05efab661aae54700bc588878c4c6929ea90b59801bf8881113$new$),
   jsonb_build_array($old$42a955e511f21b9c17ff9cdb7415044d9bf6ffd794700eb3df6e69cf6b220010$old$,$new$17fe9a299d081276a1e9b22eb37097e0ae7a22fffc882dac8a16012b40997fc4$new$))),
 ('_authority_full_contract_storage_v3()',
  '6a51051e464046ec2c53467b00c11437fc521f96d1911fe94a098e1f4a7629da',
  '7f53c37dbb56f05efab661aae54700bc588878c4c6929ea90b59801bf8881113',
  jsonb_build_array(jsonb_build_array($old$42a955e511f21b9c17ff9cdb7415044d9bf6ffd794700eb3df6e69cf6b220010$old$,$new$17fe9a299d081276a1e9b22eb37097e0ae7a22fffc882dac8a16012b40997fc4$new$))),
 ('_authority_crud_storage_v3()',
  '42a955e511f21b9c17ff9cdb7415044d9bf6ffd794700eb3df6e69cf6b220010',
  '17fe9a299d081276a1e9b22eb37097e0ae7a22fffc882dac8a16012b40997fc4',
  jsonb_build_array(jsonb_build_array($old$5f1ae33ca6f16c501858aaedfa13ed39cc44a89611641e7cfdbb23da5335e2e9$old$,$new$f1a145d022c58cd8ec8ca1403fcb5476ef49ee5d2f6670b7a844c91bb159846b$new$))),
 ('_authority_resource_manifest_v2()',
  '5f1ae33ca6f16c501858aaedfa13ed39cc44a89611641e7cfdbb23da5335e2e9',
  'f1a145d022c58cd8ec8ca1403fcb5476ef49ee5d2f6670b7a844c91bb159846b',
  jsonb_build_array(jsonb_build_array($old$ -- Проверяем все серверные свидетели по свежему снимку lock manager.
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
$old$,$new$ -- Все элементы записал сервер после успешного acquisition. Здесь допустима
 -- только проверка pg_locks, без попытки получить недостающий lock.
 FOR item IN SELECT value FROM jsonb_array_elements(manifest->'held_relations') LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_locks l WHERE l.pid=pg_backend_pid()
   AND l.locktype='relation' AND l.database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
   AND l.relation=(item->>'oid')::oid AND l.mode=item->>'mode' AND l.granted) THEN
   RAISE EXCEPTION 'resource preheld relation lock missing' USING ERRCODE='42501';
  END IF;
 END LOOP;
 FOR item IN SELECT value FROM jsonb_array_elements(manifest->'held_advisory') LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_locks l WHERE l.pid=pg_backend_pid()
   AND l.locktype='advisory' AND l.database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
   AND l.classid=(item->>'classid')::oid AND l.objid=(item->>'objid')::oid
   AND l.objsubid=(item->>'objsubid')::smallint AND l.mode=item->>'mode' AND l.granted) THEN
   RAISE EXCEPTION 'resource preheld advisory lock missing' USING ERRCODE='42501';
  END IF;
 END LOOP;
$new$),
   jsonb_build_array($old$DECLARE proof jsonb; manifest jsonb; storage oid; relation_missing boolean; advisory_missing boolean;$old$,$new$DECLARE proof jsonb; manifest jsonb; storage oid; item jsonb; expected_mode text;$new$)))
 ) AS expected(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT before_body,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(before_body,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
  OR octet_length(definition)-octet_length(replace(definition,before_body,''))<>octet_length(before_body) THEN
   RAISE EXCEPTION 'resource lock witness snapshot predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  after_body:=before_body;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(after_body)-octet_length(replace(after_body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'resource lock witness snapshot replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   after_body:=replace(after_body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,before_body)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||before_body||marker)=0
  OR encode(sha256(convert_to(after_body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'resource lock witness snapshot body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||before_body||marker,quote_literal(after_body));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
     IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'resource lock witness snapshot installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'resource lock witness snapshot storage seal failed' USING ERRCODE='55000';
 END IF;
END;
$repin$;
-- +goose StatementEnd
