-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Исключаем typed Apply из обычного census выдачи и сохраняем проверку
-- полного множества координат и закрытый реестр владельца.

-- +goose Up

SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registry$
DECLARE
 item record;edit jsonb;fn regprocedure;original text;body text;definition text;needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'access label layout requires an intact authority registry' USING ERRCODE='55000';END IF;
 FOR item IN SELECT * FROM (VALUES
  ('_authority_resource_rule_layout_v2(jsonb,jsonb)','fcf600cf8eaafe1211e0b663bd798dbd025bb9429d06066507dd648256b8013d','a804df60d5bad3e64b1ec9e7bbdd9ec7a0224ece5f8fef056c09daa896074abf',$edits$[
 [
  " resource text;verb text;verbs jsonb;groups jsonb;group_key text;entry record;",
  " resource text;verb text;verbs jsonb;groups jsonb;group_key text;entry record;\n -- Тот же набор пробелов, что в domain.NormalizeVerb и compiler typed Apply.\n apply_whitespace constant text:=U&'\\0009\\000A\\000B\\000C\\000D\\0020\\0085\\00A0\\1680\\2000\\2001\\2002\\2003\\2004\\2005\\2006\\2007\\2008\\2009\\200A\\2028\\2029\\202F\\205F\\3000';"
 ],
 [
  "  IF legacy THEN layout:=layout||jsonb_build_array(rule);CONTINUE; END IF;",
  "  IF legacy THEN layout:=layout||jsonb_build_array(rule);CONTINUE; END IF;\n  -- Выделенный Apply живёт в typed projection. Go отбрасывает всю эту\n  -- ветвь из ordinary layout, включая некорректную смешанную форму.\n  IF rule->>'module'='iam' AND rule->'resources' ? 'accessLabel'\n   AND EXISTS(SELECT 1 FROM jsonb_array_elements_text(rule->'verbs') x\n    WHERE lower(btrim(x,apply_whitespace) COLLATE \"C\")='apply') THEN CONTINUE;END IF;"
 ],
 [
  "    OR (child_row->'resources' ? 'role' AND EXISTS(SELECT 1 FROM jsonb_array_elements_text(child_row->'verbs') x WHERE lower(btrim(x))='bind'))));",
  "    OR (child_row->'resources' ? 'role' AND EXISTS(SELECT 1 FROM jsonb_array_elements_text(child_row->'verbs') x WHERE lower(btrim(x))='bind'))\n    OR (child_row->'resources' ? 'accessLabel' AND EXISTS(SELECT 1 FROM jsonb_array_elements_text(child_row->'verbs') x\n     WHERE lower(btrim(x,apply_whitespace) COLLATE \"C\")='apply'))));"
 ]
]$edits$::jsonb),
  ('_authority_crud_storage_v3()','a63cd5f6a769cf856ef5d5316753228a7e3df87c9f83ee150b3e8d3431b156d9','10caa5596e47f44c15a6fbeeb1afa245b941c3c5b0d24462932f76d116c21f38',$edits$[
 [
  "fcf600cf8eaafe1211e0b663bd798dbd025bb9429d06066507dd648256b8013d",
  "a804df60d5bad3e64b1ec9e7bbdd9ec7a0224ece5f8fef056c09daa896074abf"
 ]
]$edits$::jsonb),
  ('_authority_full_contract_storage_v3()','c1cfc2eaf8a587445482c19d1325de07c6f9bf46eb19f920b483cb8be0019b29','8413f6a58dd04c584c47649dbc3e29a8ae665a898e03c3cf85a21e6bc97a4dc6',$edits$[
 [
  "a63cd5f6a769cf856ef5d5316753228a7e3df87c9f83ee150b3e8d3431b156d9",
  "10caa5596e47f44c15a6fbeeb1afa245b941c3c5b0d24462932f76d116c21f38"
 ]
]$edits$::jsonb),
  ('authority_metadata_service_account_access_label_ready_v1()','e65db07b2e73e649aceb261015fae08401c5ad1352d633269e486dbbdc5772ef','39b26e4cf74701c3ed31a36bf56b706c70aacbb4bd531f1bf19591742f124fa3',$edits$[
 [
  "a63cd5f6a769cf856ef5d5316753228a7e3df87c9f83ee150b3e8d3431b156d9",
  "10caa5596e47f44c15a6fbeeb1afa245b941c3c5b0d24462932f76d116c21f38"
 ],
 [
  "c1cfc2eaf8a587445482c19d1325de07c6f9bf46eb19f920b483cb8be0019b29",
  "8413f6a58dd04c584c47649dbc3e29a8ae665a898e03c3cf85a21e6bc97a4dc6"
 ]
]$edits$::jsonb),
  ('_authority_metadata_user_exports_v1(oid,boolean)','9e913feb6df701db6f3af3efd9676de4476e2d100b9757cc78795e5c3d5c64d1','ce2d6cbd7d1e64222b5feecb807747391b50330ce8a3d8d29a6acd766a650b7c',$edits$[
 [
  "c1cfc2eaf8a587445482c19d1325de07c6f9bf46eb19f920b483cb8be0019b29",
  "8413f6a58dd04c584c47649dbc3e29a8ae665a898e03c3cf85a21e6bc97a4dc6"
 ]
]$edits$::jsonb),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','fd9c42ece54228249820eea2f5405b262ec93f81846b51c9db28de47a6fce095','3fc6a02a5284561b62f0c5ff6a711a9ee3722d57b1d8199635ff4e57abb69b96',$edits$[
 [
  "9e913feb6df701db6f3af3efd9676de4476e2d100b9757cc78795e5c3d5c64d1",
  "ce2d6cbd7d1e64222b5feecb807747391b50330ce8a3d8d29a6acd766a650b7c"
 ]
]$edits$::jsonb)
 ) AS changes(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'unexpected prior authority body for %',fn USING ERRCODE='55000';END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   needle:=edit->>0;
   IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'ambiguous authority body edit for %',fn USING ERRCODE='55000';END IF;
   body:=replace(body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'unexpected replacement authority body for %',fn USING ERRCODE='55000';END IF;
  EXECUTE replace(definition,original,body);
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn) IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'unexpected installed authority body for %',fn USING ERRCODE='55000';END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'access label layout changed an untracked authority body' USING ERRCODE='55000';END IF;
END;
$registry$;
-- +goose StatementEnd

-- +goose Down

SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $registry$
DECLARE
 item record;edit jsonb;fn regprocedure;original text;body text;definition text;needle text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'access label layout requires an intact authority registry' USING ERRCODE='55000';END IF;
 FOR item IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','3fc6a02a5284561b62f0c5ff6a711a9ee3722d57b1d8199635ff4e57abb69b96','fd9c42ece54228249820eea2f5405b262ec93f81846b51c9db28de47a6fce095',$edits$[
 [
  "ce2d6cbd7d1e64222b5feecb807747391b50330ce8a3d8d29a6acd766a650b7c",
  "9e913feb6df701db6f3af3efd9676de4476e2d100b9757cc78795e5c3d5c64d1"
 ]
]$edits$::jsonb),
  ('_authority_metadata_user_exports_v1(oid,boolean)','ce2d6cbd7d1e64222b5feecb807747391b50330ce8a3d8d29a6acd766a650b7c','9e913feb6df701db6f3af3efd9676de4476e2d100b9757cc78795e5c3d5c64d1',$edits$[
 [
  "8413f6a58dd04c584c47649dbc3e29a8ae665a898e03c3cf85a21e6bc97a4dc6",
  "c1cfc2eaf8a587445482c19d1325de07c6f9bf46eb19f920b483cb8be0019b29"
 ]
]$edits$::jsonb),
  ('authority_metadata_service_account_access_label_ready_v1()','39b26e4cf74701c3ed31a36bf56b706c70aacbb4bd531f1bf19591742f124fa3','e65db07b2e73e649aceb261015fae08401c5ad1352d633269e486dbbdc5772ef',$edits$[
 [
  "8413f6a58dd04c584c47649dbc3e29a8ae665a898e03c3cf85a21e6bc97a4dc6",
  "c1cfc2eaf8a587445482c19d1325de07c6f9bf46eb19f920b483cb8be0019b29"
 ],
 [
  "10caa5596e47f44c15a6fbeeb1afa245b941c3c5b0d24462932f76d116c21f38",
  "a63cd5f6a769cf856ef5d5316753228a7e3df87c9f83ee150b3e8d3431b156d9"
 ]
]$edits$::jsonb),
  ('_authority_full_contract_storage_v3()','8413f6a58dd04c584c47649dbc3e29a8ae665a898e03c3cf85a21e6bc97a4dc6','c1cfc2eaf8a587445482c19d1325de07c6f9bf46eb19f920b483cb8be0019b29',$edits$[
 [
  "10caa5596e47f44c15a6fbeeb1afa245b941c3c5b0d24462932f76d116c21f38",
  "a63cd5f6a769cf856ef5d5316753228a7e3df87c9f83ee150b3e8d3431b156d9"
 ]
]$edits$::jsonb),
  ('_authority_crud_storage_v3()','10caa5596e47f44c15a6fbeeb1afa245b941c3c5b0d24462932f76d116c21f38','a63cd5f6a769cf856ef5d5316753228a7e3df87c9f83ee150b3e8d3431b156d9',$edits$[
 [
  "a804df60d5bad3e64b1ec9e7bbdd9ec7a0224ece5f8fef056c09daa896074abf",
  "fcf600cf8eaafe1211e0b663bd798dbd025bb9429d06066507dd648256b8013d"
 ]
]$edits$::jsonb),
  ('_authority_resource_rule_layout_v2(jsonb,jsonb)','a804df60d5bad3e64b1ec9e7bbdd9ec7a0224ece5f8fef056c09daa896074abf','fcf600cf8eaafe1211e0b663bd798dbd025bb9429d06066507dd648256b8013d',$edits$[
 [
  "    OR (child_row->'resources' ? 'role' AND EXISTS(SELECT 1 FROM jsonb_array_elements_text(child_row->'verbs') x WHERE lower(btrim(x))='bind'))\n    OR (child_row->'resources' ? 'accessLabel' AND EXISTS(SELECT 1 FROM jsonb_array_elements_text(child_row->'verbs') x\n     WHERE lower(btrim(x,apply_whitespace) COLLATE \"C\")='apply'))));",
  "    OR (child_row->'resources' ? 'role' AND EXISTS(SELECT 1 FROM jsonb_array_elements_text(child_row->'verbs') x WHERE lower(btrim(x))='bind'))));"
 ],
 [
  "  IF legacy THEN layout:=layout||jsonb_build_array(rule);CONTINUE; END IF;\n  -- Выделенный Apply живёт в typed projection. Go отбрасывает всю эту\n  -- ветвь из ordinary layout, включая некорректную смешанную форму.\n  IF rule->>'module'='iam' AND rule->'resources' ? 'accessLabel'\n   AND EXISTS(SELECT 1 FROM jsonb_array_elements_text(rule->'verbs') x\n    WHERE lower(btrim(x,apply_whitespace) COLLATE \"C\")='apply') THEN CONTINUE;END IF;",
  "  IF legacy THEN layout:=layout||jsonb_build_array(rule);CONTINUE; END IF;"
 ],
 [
  " resource text;verb text;verbs jsonb;groups jsonb;group_key text;entry record;\n -- Тот же набор пробелов, что в domain.NormalizeVerb и compiler typed Apply.\n apply_whitespace constant text:=U&'\\0009\\000A\\000B\\000C\\000D\\0020\\0085\\00A0\\1680\\2000\\2001\\2002\\2003\\2004\\2005\\2006\\2007\\2008\\2009\\200A\\2028\\2029\\202F\\205F\\3000';",
  " resource text;verb text;verbs jsonb;groups jsonb;group_key text;entry record;"
 ]
]$edits$::jsonb)
 ) AS changes(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition FROM pg_catalog.pg_proc p
   WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_hash
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'unexpected prior authority body for %',fn USING ERRCODE='55000';END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   needle:=edit->>0;
   IF octet_length(body)-octet_length(replace(body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'ambiguous authority body edit for %',fn USING ERRCODE='55000';END IF;
   body:=replace(body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'unexpected replacement authority body for %',fn USING ERRCODE='55000';END IF;
  EXECUTE replace(definition,original,body);
  IF (SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_catalog.pg_proc WHERE oid=fn) IS DISTINCT FROM item.after_hash THEN
   RAISE EXCEPTION 'unexpected installed authority body for %',fn USING ERRCODE='55000';END IF;
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'access label layout changed an untracked authority body' USING ERRCODE='55000';END IF;
END;
$registry$;
-- +goose StatementEnd
