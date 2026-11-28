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
  ('_authority_crud_storage_v3()','f70177b04272c89ab09582003319751d1259c805a0cced8cf34be4f4150c7c9a','5343de51e476dae5a747c2a0a9c37d2116559ec56759a19545233193a8c1fef4',
   jsonb_build_array(jsonb_build_array($old$24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1$old$,$new$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$new$))),
  ('_authority_full_contract_storage_v3()','f1ce0c20685c2a80e2b036a20294acb36a90cf769195ad92dd60ed8e2eb03e3b','97959f66f25e1744350ebc055527a8427862529e29cae89d96ec8dfb23ac936d',
   jsonb_build_array(jsonb_build_array($old$f70177b04272c89ab09582003319751d1259c805a0cced8cf34be4f4150c7c9a$old$,$new$5343de51e476dae5a747c2a0a9c37d2116559ec56759a19545233193a8c1fef4$new$))),
  ('authority_metadata_service_account_access_label_ready_v1()','5df43de6bcc3d7fc128ecdabaab5aae8771f4cf5d456288db37dece3513f83f5','a810a7f63966980680bc4e05d5da9f761d393113e775e8f21909791f8253aca7',
   jsonb_build_array(jsonb_build_array($old$24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1$old$,$new$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$new$),
    jsonb_build_array($old$3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6$old$,$new$5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71$new$),
    jsonb_build_array($old$f70177b04272c89ab09582003319751d1259c805a0cced8cf34be4f4150c7c9a$old$,$new$5343de51e476dae5a747c2a0a9c37d2116559ec56759a19545233193a8c1fef4$new$),
    jsonb_build_array($old$f1ce0c20685c2a80e2b036a20294acb36a90cf769195ad92dd60ed8e2eb03e3b$old$,$new$97959f66f25e1744350ebc055527a8427862529e29cae89d96ec8dfb23ac936d$new$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','5050acf8e87f3a41119e1437530dcbb7a43bbb1e0d7a74bc8ae687c424ce8cf9','fabd38e2fec6ce68c85a6f1f8f09a5e9182e2b2e521d1186afe22b559b02cb1e',
   jsonb_build_array(jsonb_build_array($old$3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6$old$,$new$5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71$new$),
    jsonb_build_array($old$f1ce0c20685c2a80e2b036a20294acb36a90cf769195ad92dd60ed8e2eb03e3b$old$,$new$97959f66f25e1744350ebc055527a8427862529e29cae89d96ec8dfb23ac936d$new$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','176f495a0e942b896ff31bd4e23743b0c70c4c994a67ee93084ca23b05f3ebdf','8a51fd1710ba31c489e7c52475084e7b4d5d89530754f040995414ecda9315ab',
   jsonb_build_array(jsonb_build_array($old$5050acf8e87f3a41119e1437530dcbb7a43bbb1e0d7a74bc8ae687c424ce8cf9$old$,$new$fabd38e2fec6ce68c85a6f1f8f09a5e9182e2b2e521d1186afe22b559b02cb1e$new$)))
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
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','8a51fd1710ba31c489e7c52475084e7b4d5d89530754f040995414ecda9315ab','176f495a0e942b896ff31bd4e23743b0c70c4c994a67ee93084ca23b05f3ebdf',
   jsonb_build_array(jsonb_build_array($old$fabd38e2fec6ce68c85a6f1f8f09a5e9182e2b2e521d1186afe22b559b02cb1e$old$,$new$5050acf8e87f3a41119e1437530dcbb7a43bbb1e0d7a74bc8ae687c424ce8cf9$new$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','fabd38e2fec6ce68c85a6f1f8f09a5e9182e2b2e521d1186afe22b559b02cb1e','5050acf8e87f3a41119e1437530dcbb7a43bbb1e0d7a74bc8ae687c424ce8cf9',
   jsonb_build_array(jsonb_build_array($old$97959f66f25e1744350ebc055527a8427862529e29cae89d96ec8dfb23ac936d$old$,$new$f1ce0c20685c2a80e2b036a20294acb36a90cf769195ad92dd60ed8e2eb03e3b$new$),
    jsonb_build_array($old$5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71$old$,$new$3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6$new$))),
  ('authority_metadata_service_account_access_label_ready_v1()','a810a7f63966980680bc4e05d5da9f761d393113e775e8f21909791f8253aca7','5df43de6bcc3d7fc128ecdabaab5aae8771f4cf5d456288db37dece3513f83f5',
   jsonb_build_array(jsonb_build_array($old$97959f66f25e1744350ebc055527a8427862529e29cae89d96ec8dfb23ac936d$old$,$new$f1ce0c20685c2a80e2b036a20294acb36a90cf769195ad92dd60ed8e2eb03e3b$new$),
    jsonb_build_array($old$5343de51e476dae5a747c2a0a9c37d2116559ec56759a19545233193a8c1fef4$old$,$new$f70177b04272c89ab09582003319751d1259c805a0cced8cf34be4f4150c7c9a$new$),
    jsonb_build_array($old$5c83069fdae4124c82bf1bc190d214165465a07738cb6dab9175f05e28dcec71$old$,$new$3e9b1a3220b1ab3ac4f27014f352aeb8f1aded84a14fa14e2a1968774c3453e6$new$),
    jsonb_build_array($old$d41215b76c3c78f9f49d62aa8a9cd73955807daf12cc469a682f26199d2a5509$old$,$new$24fc58275ffb768b7fd4fd8d3b172f3dfbf55da0c0f136aaae3d483786e3e4b1$new$))),
  ('_authority_full_contract_storage_v3()','97959f66f25e1744350ebc055527a8427862529e29cae89d96ec8dfb23ac936d','f1ce0c20685c2a80e2b036a20294acb36a90cf769195ad92dd60ed8e2eb03e3b',
   jsonb_build_array(jsonb_build_array($old$5343de51e476dae5a747c2a0a9c37d2116559ec56759a19545233193a8c1fef4$old$,$new$f70177b04272c89ab09582003319751d1259c805a0cced8cf34be4f4150c7c9a$new$))),
  ('_authority_crud_storage_v3()','5343de51e476dae5a747c2a0a9c37d2116559ec56759a19545233193a8c1fef4','f70177b04272c89ab09582003319751d1259c805a0cced8cf34be4f4150c7c9a',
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
