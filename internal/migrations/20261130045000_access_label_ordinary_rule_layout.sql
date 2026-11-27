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
  ('_authority_crud_storage_v3()','59b1a68a5b3b709f75134bf7210ca3463d2f2707387dd8057bd32b2876eda992','b93b97e77828194c3cdc9c70c61a4720ed3d3f1ce700780d70fbd12919cd277b',$edits$[
 [
  "fcf600cf8eaafe1211e0b663bd798dbd025bb9429d06066507dd648256b8013d",
  "a804df60d5bad3e64b1ec9e7bbdd9ec7a0224ece5f8fef056c09daa896074abf"
 ]
]$edits$::jsonb),
  ('_authority_full_contract_storage_v3()','9378e0872d22fc72fb5238943642268727cbcb0fb8e8ea51a6fc15882253d819','b634384e051713f3b8a573ee6ac554d8e29d910f12f1ce2843236944e762899c',$edits$[
 [
  "59b1a68a5b3b709f75134bf7210ca3463d2f2707387dd8057bd32b2876eda992",
  "b93b97e77828194c3cdc9c70c61a4720ed3d3f1ce700780d70fbd12919cd277b"
 ]
]$edits$::jsonb),
  ('authority_metadata_service_account_access_label_ready_v1()','b588e4a05376901dca080da1c6ba14876480d519988fab4e1880a00e888816f6','c23c2be5aa5295cf5870e85dad1a868c418bc7ce6d2e0780fb03000c156847ae',$edits$[
 [
  "59b1a68a5b3b709f75134bf7210ca3463d2f2707387dd8057bd32b2876eda992",
  "b93b97e77828194c3cdc9c70c61a4720ed3d3f1ce700780d70fbd12919cd277b"
 ],
 [
  "9378e0872d22fc72fb5238943642268727cbcb0fb8e8ea51a6fc15882253d819",
  "b634384e051713f3b8a573ee6ac554d8e29d910f12f1ce2843236944e762899c"
 ]
]$edits$::jsonb),
  ('_authority_metadata_user_exports_v1(oid,boolean)','c03f505782395a94d2bec3fabb90b5f04e4469fa7c774addf84176e4689535a3','5ead6093fe0dcb44f49c45bd18b3ac3c4b7feaf16954cb5d7b4ff88fa8a06a9f',$edits$[
 [
  "9378e0872d22fc72fb5238943642268727cbcb0fb8e8ea51a6fc15882253d819",
  "b634384e051713f3b8a573ee6ac554d8e29d910f12f1ce2843236944e762899c"
 ]
]$edits$::jsonb),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','73c319b60bec50daa6a8a4bdf7c7eab770dfcda203a8222cb3ec6b47bd14c6da','c43422ca0b4e5e43518e659ba2347f7abffa23106b6db2b3897bf4b763e17bc3',$edits$[
 [
  "c03f505782395a94d2bec3fabb90b5f04e4469fa7c774addf84176e4689535a3",
  "5ead6093fe0dcb44f49c45bd18b3ac3c4b7feaf16954cb5d7b4ff88fa8a06a9f"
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
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','c43422ca0b4e5e43518e659ba2347f7abffa23106b6db2b3897bf4b763e17bc3','73c319b60bec50daa6a8a4bdf7c7eab770dfcda203a8222cb3ec6b47bd14c6da',$edits$[
 [
  "5ead6093fe0dcb44f49c45bd18b3ac3c4b7feaf16954cb5d7b4ff88fa8a06a9f",
  "c03f505782395a94d2bec3fabb90b5f04e4469fa7c774addf84176e4689535a3"
 ]
]$edits$::jsonb),
  ('_authority_metadata_user_exports_v1(oid,boolean)','5ead6093fe0dcb44f49c45bd18b3ac3c4b7feaf16954cb5d7b4ff88fa8a06a9f','c03f505782395a94d2bec3fabb90b5f04e4469fa7c774addf84176e4689535a3',$edits$[
 [
  "b634384e051713f3b8a573ee6ac554d8e29d910f12f1ce2843236944e762899c",
  "9378e0872d22fc72fb5238943642268727cbcb0fb8e8ea51a6fc15882253d819"
 ]
]$edits$::jsonb),
  ('authority_metadata_service_account_access_label_ready_v1()','c23c2be5aa5295cf5870e85dad1a868c418bc7ce6d2e0780fb03000c156847ae','b588e4a05376901dca080da1c6ba14876480d519988fab4e1880a00e888816f6',$edits$[
 [
  "b634384e051713f3b8a573ee6ac554d8e29d910f12f1ce2843236944e762899c",
  "9378e0872d22fc72fb5238943642268727cbcb0fb8e8ea51a6fc15882253d819"
 ],
 [
  "b93b97e77828194c3cdc9c70c61a4720ed3d3f1ce700780d70fbd12919cd277b",
  "59b1a68a5b3b709f75134bf7210ca3463d2f2707387dd8057bd32b2876eda992"
 ]
]$edits$::jsonb),
  ('_authority_full_contract_storage_v3()','b634384e051713f3b8a573ee6ac554d8e29d910f12f1ce2843236944e762899c','9378e0872d22fc72fb5238943642268727cbcb0fb8e8ea51a6fc15882253d819',$edits$[
 [
  "b93b97e77828194c3cdc9c70c61a4720ed3d3f1ce700780d70fbd12919cd277b",
  "59b1a68a5b3b709f75134bf7210ca3463d2f2707387dd8057bd32b2876eda992"
 ]
]$edits$::jsonb),
  ('_authority_crud_storage_v3()','b93b97e77828194c3cdc9c70c61a4720ed3d3f1ce700780d70fbd12919cd277b','59b1a68a5b3b709f75134bf7210ca3463d2f2707387dd8057bd32b2876eda992',$edits$[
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
