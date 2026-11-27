-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Начальная запись зеркала с пустыми метками проходит тот же одноразовый
-- шаг, что и запись с защищёнными метками. Права на запись не меняются.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registry$
DECLARE
 item record;edit jsonb;fn regprocedure;original text;replacement text;definition text;marker text;needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
  OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration mirror migration requires intact storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
  ('access_labels_immutable_v1()','24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1','d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509',
   jsonb_build_array(jsonb_build_array($old$  IF NEW.access_labels IS DISTINCT FROM '{}'::jsonb THEN
   IF TG_RELID='kaname.resource_mirror'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=2
    AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
    command:=kaname._authority_resource_first_registration_mirror_origin_v1();
    IF command->'new' IS DISTINCT FROM to_jsonb(NEW) THEN
     RAISE EXCEPTION 'first registration mirror trigger differs from frozen NEW' USING ERRCODE='42501';END IF;
    RETURN NEW;
   END IF;
$old$,$new$  -- Первый INSERT поглощает фазу и при пустых метках. Наличие TEMP только
  -- отсекает обычные вставки; происхождение проверяет закрытая функция.
  IF TG_RELID='kaname.resource_mirror'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=2
   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass)
   AND (NEW.access_labels IS DISTINCT FROM '{}'::jsonb
    OR to_regclass('pg_temp.kaname_authority_first_registration_executor') IS NOT NULL) THEN
   command:=kaname._authority_resource_first_registration_mirror_origin_v1();
   IF command->'new' IS DISTINCT FROM to_jsonb(NEW) THEN
    RAISE EXCEPTION 'first registration mirror trigger differs from frozen NEW' USING ERRCODE='42501';END IF;
   RETURN NEW;
  END IF;
  IF NEW.access_labels IS DISTINCT FROM '{}'::jsonb THEN
$new$))),
  ('authority_access_label_storage_valid_v1()','3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6','5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71',
   jsonb_build_array(jsonb_build_array($old$24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1$old$,$new$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$new$))),
  ('_authority_crud_storage_v3()','cdc2bbfd25fe5bb4c6fc13682535bf59c844c63d636ffe27caf258b6d70b7148','b95ee57cd3d92bf3aa79a30249c0818fabdf3af0b41883f4b3fba99839a9e1d2',
   jsonb_build_array(jsonb_build_array($old$24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1$old$,$new$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$new$))),
  ('_authority_full_contract_storage_v3()','e3e9cb96e9c64e58faa48413c88833125c53164ecd3aee1c72db1c92adebcdea','c152d2787ea87e6215aecb6dde4720642b503146beb2b3427f2235732a9ee333',
   jsonb_build_array(jsonb_build_array($old$cdc2bbfd25fe5bb4c6fc13682535bf59c844c63d636ffe27caf258b6d70b7148$old$,$new$b95ee57cd3d92bf3aa79a30249c0818fabdf3af0b41883f4b3fba99839a9e1d2$new$))),
  ('authority_metadata_service_account_access_label_ready_v1()','bfef37d5c174028959c382a838281c1e92514ccf320c2462610c48fd6244774a','a778269ffcf08ed1cf10d0c48a7447966a4a2f64dcf3277d39a39c5f1688ddec',
   jsonb_build_array(jsonb_build_array($old$24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1$old$,$new$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$new$),
    jsonb_build_array($old$3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6$old$,$new$5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71$new$),
    jsonb_build_array($old$cdc2bbfd25fe5bb4c6fc13682535bf59c844c63d636ffe27caf258b6d70b7148$old$,$new$b95ee57cd3d92bf3aa79a30249c0818fabdf3af0b41883f4b3fba99839a9e1d2$new$),
    jsonb_build_array($old$e3e9cb96e9c64e58faa48413c88833125c53164ecd3aee1c72db1c92adebcdea$old$,$new$c152d2787ea87e6215aecb6dde4720642b503146beb2b3427f2235732a9ee333$new$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','8322f695863006887ab2bb392d1aa5f251d0a5856e03fd161880444fd2cd05d1','753aa2051dfdbc4c9b235ca7ab316b73bfb6f45b2186a20cc8f666d3c90818e2',
   jsonb_build_array(jsonb_build_array($old$3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6$old$,$new$5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71$new$),
    jsonb_build_array($old$e3e9cb96e9c64e58faa48413c88833125c53164ecd3aee1c72db1c92adebcdea$old$,$new$c152d2787ea87e6215aecb6dde4720642b503146beb2b3427f2235732a9ee333$new$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','b98e783e065ee23f27b5de747496e3dd8a66c55b867ae927c9e84a8dbe8fd8c1','120942c233365af869e2e52eefaac4db97d4acc11bde2f980f7f4d1c1469904a',
   jsonb_build_array(jsonb_build_array($old$8322f695863006887ab2bb392d1aa5f251d0a5856e03fd161880444fd2cd05d1$old$,$new$753aa2051dfdbc4c9b235ca7ab316b73bfb6f45b2186a20cc8f666d3c90818e2$new$)))
 ) AS changes(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'first registration mirror predecessor differs: %',fn USING ERRCODE='55000';
  END IF;
  replacement:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   needle:=edit->>0;
   IF octet_length(replacement)-octet_length(replace(replacement,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'ambiguous first registration mirror edit: %',fn USING ERRCODE='55000';
   END IF;
   replacement:=replace(replacement,needle,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
   OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'first registration mirror replacement differs: %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(replacement));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
   IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'installed first registration mirror body differs: %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
  OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration mirror migration changed the signed storage graph' USING ERRCODE='55000';
 END IF;
END;
$registry$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registry$
DECLARE
 item record;edit jsonb;fn regprocedure;original text;replacement text;definition text;marker text;needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
  OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration mirror migration requires intact storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','120942c233365af869e2e52eefaac4db97d4acc11bde2f980f7f4d1c1469904a','b98e783e065ee23f27b5de747496e3dd8a66c55b867ae927c9e84a8dbe8fd8c1',
   jsonb_build_array(jsonb_build_array($old$753aa2051dfdbc4c9b235ca7ab316b73bfb6f45b2186a20cc8f666d3c90818e2$old$,$new$8322f695863006887ab2bb392d1aa5f251d0a5856e03fd161880444fd2cd05d1$new$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','753aa2051dfdbc4c9b235ca7ab316b73bfb6f45b2186a20cc8f666d3c90818e2','8322f695863006887ab2bb392d1aa5f251d0a5856e03fd161880444fd2cd05d1',
   jsonb_build_array(jsonb_build_array($old$c152d2787ea87e6215aecb6dde4720642b503146beb2b3427f2235732a9ee333$old$,$new$e3e9cb96e9c64e58faa48413c88833125c53164ecd3aee1c72db1c92adebcdea$new$),
    jsonb_build_array($old$5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71$old$,$new$3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6$new$))),
  ('authority_metadata_service_account_access_label_ready_v1()','a778269ffcf08ed1cf10d0c48a7447966a4a2f64dcf3277d39a39c5f1688ddec','bfef37d5c174028959c382a838281c1e92514ccf320c2462610c48fd6244774a',
   jsonb_build_array(jsonb_build_array($old$c152d2787ea87e6215aecb6dde4720642b503146beb2b3427f2235732a9ee333$old$,$new$e3e9cb96e9c64e58faa48413c88833125c53164ecd3aee1c72db1c92adebcdea$new$),
    jsonb_build_array($old$b95ee57cd3d92bf3aa79a30249c0818fabdf3af0b41883f4b3fba99839a9e1d2$old$,$new$cdc2bbfd25fe5bb4c6fc13682535bf59c844c63d636ffe27caf258b6d70b7148$new$),
    jsonb_build_array($old$5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71$old$,$new$3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6$new$),
    jsonb_build_array($old$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$old$,$new$24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1$new$))),
  ('_authority_full_contract_storage_v3()','c152d2787ea87e6215aecb6dde4720642b503146beb2b3427f2235732a9ee333','e3e9cb96e9c64e58faa48413c88833125c53164ecd3aee1c72db1c92adebcdea',
   jsonb_build_array(jsonb_build_array($old$b95ee57cd3d92bf3aa79a30249c0818fabdf3af0b41883f4b3fba99839a9e1d2$old$,$new$cdc2bbfd25fe5bb4c6fc13682535bf59c844c63d636ffe27caf258b6d70b7148$new$))),
  ('_authority_crud_storage_v3()','b95ee57cd3d92bf3aa79a30249c0818fabdf3af0b41883f4b3fba99839a9e1d2','cdc2bbfd25fe5bb4c6fc13682535bf59c844c63d636ffe27caf258b6d70b7148',
   jsonb_build_array(jsonb_build_array($old$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$old$,$new$24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1$new$))),
  ('authority_access_label_storage_valid_v1()','5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71','3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6',
   jsonb_build_array(jsonb_build_array($old$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$old$,$new$24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1$new$))),
  ('access_labels_immutable_v1()','d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509','24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1',
   jsonb_build_array(jsonb_build_array($old$  -- Первый INSERT поглощает фазу и при пустых метках. Наличие TEMP только
  -- отсекает обычные вставки; происхождение проверяет закрытая функция.
  IF TG_RELID='kaname.resource_mirror'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=2
   AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass)
   AND (NEW.access_labels IS DISTINCT FROM '{}'::jsonb
    OR to_regclass('pg_temp.kaname_authority_first_registration_executor') IS NOT NULL) THEN
   command:=kaname._authority_resource_first_registration_mirror_origin_v1();
   IF command->'new' IS DISTINCT FROM to_jsonb(NEW) THEN
    RAISE EXCEPTION 'first registration mirror trigger differs from frozen NEW' USING ERRCODE='42501';END IF;
   RETURN NEW;
  END IF;
  IF NEW.access_labels IS DISTINCT FROM '{}'::jsonb THEN
$old$,$new$  IF NEW.access_labels IS DISTINCT FROM '{}'::jsonb THEN
   IF TG_RELID='kaname.resource_mirror'::regclass AND TG_NAME='access_labels_immutable' AND pg_trigger_depth()=2
    AND current_user::regrole=(SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid='kaname.authority_writer_protocol'::regclass) THEN
    command:=kaname._authority_resource_first_registration_mirror_origin_v1();
    IF command->'new' IS DISTINCT FROM to_jsonb(NEW) THEN
     RAISE EXCEPTION 'first registration mirror trigger differs from frozen NEW' USING ERRCODE='42501';END IF;
    RETURN NEW;
   END IF;
$new$)))
 ) AS changes(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'first registration mirror predecessor differs: %',fn USING ERRCODE='55000';
  END IF;
  replacement:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   needle:=edit->>0;
   IF octet_length(replacement)-octet_length(replace(replacement,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'ambiguous first registration mirror edit: %',fn USING ERRCODE='55000';
   END IF;
   replacement:=replace(replacement,needle,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
   OR encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'first registration mirror replacement differs: %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(replacement));
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn)
   IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'installed first registration mirror body differs: %',fn USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true
  OR kaname.authority_access_label_storage_valid_v1() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'first registration mirror migration changed the signed storage graph' USING ERRCODE='55000';
 END IF;
END;
$registry$;
-- +goose StatementEnd
