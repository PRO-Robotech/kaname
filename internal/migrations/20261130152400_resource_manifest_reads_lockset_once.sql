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
  '804004ac2ef8e2937a5cb39d7d94efa95f406b180a1a7e6f3409d2b0fb837052',
  '21d1daaf14250fd4bdb42f486557535ff8a8d5d5637772cc7eaa8e5ce9865247',
  jsonb_build_array(jsonb_build_array($old$f1a145d022c58cd8ec8ca1403fcb5476ef49ee5d2f6670b7a844c91bb159846b$old$,$new$5f1ae33ca6f16c501858aaedfa13ed39cc44a89611641e7cfdbb23da5335e2e9$new$))),
 ('_authority_full_contract_storage_v3()',
  '15e77fadce3f10bea4ae18e95f5370b04f6fea72a1878606b19642edc5618865',
  'f53b615b1b51503108dc26bfbd999155e7f83bb261f25773e46884b09b213cc5',
  jsonb_build_array(jsonb_build_array($old$804004ac2ef8e2937a5cb39d7d94efa95f406b180a1a7e6f3409d2b0fb837052$old$,$new$21d1daaf14250fd4bdb42f486557535ff8a8d5d5637772cc7eaa8e5ce9865247$new$))),
 ('authority_metadata_service_account_access_label_ready_v1()',
  'bbd46bc62039ffa4dd8b3bb8d89400c6fd548b78815b7ae9f6ece0ae5dee4c63',
  '5923cdc740771c2458787583d33bfea4697003d1b97f1473e4eaa6b3251c6fc8',
  jsonb_build_array(jsonb_build_array($old$804004ac2ef8e2937a5cb39d7d94efa95f406b180a1a7e6f3409d2b0fb837052$old$,$new$21d1daaf14250fd4bdb42f486557535ff8a8d5d5637772cc7eaa8e5ce9865247$new$),
   jsonb_build_array($old$15e77fadce3f10bea4ae18e95f5370b04f6fea72a1878606b19642edc5618865$old$,$new$f53b615b1b51503108dc26bfbd999155e7f83bb261f25773e46884b09b213cc5$new$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '3b59a3dd8d81687b825b74897017bfd5b676a82ece485a97fa695955a5dbdb61',
  '0422d846b4188ccacf5e57f10d2954c34a984cef69d3c31433ba59e916f29081',
  jsonb_build_array(jsonb_build_array($old$15e77fadce3f10bea4ae18e95f5370b04f6fea72a1878606b19642edc5618865$old$,$new$f53b615b1b51503108dc26bfbd999155e7f83bb261f25773e46884b09b213cc5$new$))),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  '90cb4b9fb0c0ba4c23e3032ec3b626818cc43e83928ec113eff55e0d5ad26cb0',
  '32811d73f4b8cd6fe26f59121c5f6e272853e9f12a93f94b53aa1e3f5256a08e',
  jsonb_build_array(jsonb_build_array($old$3b59a3dd8d81687b825b74897017bfd5b676a82ece485a97fa695955a5dbdb61$old$,$new$0422d846b4188ccacf5e57f10d2954c34a984cef69d3c31433ba59e916f29081$new$)))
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
  '32811d73f4b8cd6fe26f59121c5f6e272853e9f12a93f94b53aa1e3f5256a08e',
  '90cb4b9fb0c0ba4c23e3032ec3b626818cc43e83928ec113eff55e0d5ad26cb0',
  jsonb_build_array(jsonb_build_array($old$0422d846b4188ccacf5e57f10d2954c34a984cef69d3c31433ba59e916f29081$old$,$new$3b59a3dd8d81687b825b74897017bfd5b676a82ece485a97fa695955a5dbdb61$new$))),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '0422d846b4188ccacf5e57f10d2954c34a984cef69d3c31433ba59e916f29081',
  '3b59a3dd8d81687b825b74897017bfd5b676a82ece485a97fa695955a5dbdb61',
  jsonb_build_array(jsonb_build_array($old$f53b615b1b51503108dc26bfbd999155e7f83bb261f25773e46884b09b213cc5$old$,$new$15e77fadce3f10bea4ae18e95f5370b04f6fea72a1878606b19642edc5618865$new$))),
 ('authority_metadata_service_account_access_label_ready_v1()',
  '5923cdc740771c2458787583d33bfea4697003d1b97f1473e4eaa6b3251c6fc8',
  'bbd46bc62039ffa4dd8b3bb8d89400c6fd548b78815b7ae9f6ece0ae5dee4c63',
  jsonb_build_array(jsonb_build_array($old$f53b615b1b51503108dc26bfbd999155e7f83bb261f25773e46884b09b213cc5$old$,$new$15e77fadce3f10bea4ae18e95f5370b04f6fea72a1878606b19642edc5618865$new$),
   jsonb_build_array($old$21d1daaf14250fd4bdb42f486557535ff8a8d5d5637772cc7eaa8e5ce9865247$old$,$new$804004ac2ef8e2937a5cb39d7d94efa95f406b180a1a7e6f3409d2b0fb837052$new$))),
 ('_authority_full_contract_storage_v3()',
  'f53b615b1b51503108dc26bfbd999155e7f83bb261f25773e46884b09b213cc5',
  '15e77fadce3f10bea4ae18e95f5370b04f6fea72a1878606b19642edc5618865',
  jsonb_build_array(jsonb_build_array($old$21d1daaf14250fd4bdb42f486557535ff8a8d5d5637772cc7eaa8e5ce9865247$old$,$new$804004ac2ef8e2937a5cb39d7d94efa95f406b180a1a7e6f3409d2b0fb837052$new$))),
 ('_authority_crud_storage_v3()',
  '21d1daaf14250fd4bdb42f486557535ff8a8d5d5637772cc7eaa8e5ce9865247',
  '804004ac2ef8e2937a5cb39d7d94efa95f406b180a1a7e6f3409d2b0fb837052',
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
