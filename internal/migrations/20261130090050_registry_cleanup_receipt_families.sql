-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Whole Registry Unregister retains owner receipts and publication receipts
-- in its private result. Only publication receipts enter the publication step.
-- docs/engineering/acceptance/unregistration-revokes-its-grants.md

-- +goose Up
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $cleanup_receipts$
DECLARE item record;edit jsonb;fn regprocedure;original text;body text;definition text;marker text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Registry cleanup requires intact authority storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('_authority_resource_unregistration_tail_program_v2(jsonb,jsonb,jsonb,jsonb,timestamptz)',
  '93238ccdb1002e80ed0651b7802a3c392c7a3714ca12bfb77053f6fd399dfe9b',
  '3a7b6e7d27620054aca997af8e5914de7d840461d1a3b21ca0439e350f56d6b7',
  jsonb_build_array(
   jsonb_build_array($old$publication jsonb;receipt_rows jsonb;fact jsonb;$old$,$new$publication jsonb;receipt_rows jsonb;publication_receipts jsonb;fact jsonb;$new$),
   jsonb_build_array($old$removed integer:=0;withdrawn integer;$old$,$new$removed integer:=0;withdrawn integer;receipt_count integer;$new$),
   jsonb_build_array($old$   fact_key:=jsonb_build_array(model,identifier,'v_get','system_class:anonymous')::text;
   FOR pass IN 1..2 LOOP
    publication:=coalesce(state_value->'publication'->object_key,'null'::jsonb);
    receipt_rows:=coalesce(receipts->object_key,'[]'::jsonb);fact:=coalesce(facts->fact_key,'null'::jsonb);
    physical:=kaname._authority_resource_publication_images_v2(model,identifier,false,version_value,publication,receipt_rows,p_transaction_at);$old$,$new$   fact_key:=jsonb_build_array(model,identifier,'v_get','system_class:anonymous')::text;
   receipt_rows:=coalesce(receipts->object_key,'[]'::jsonb);
   receipt_count:=jsonb_array_length(receipt_rows);
   IF receipt_count>100000 THEN
    RAISE EXCEPTION 'cleanup publication receipt census exceeded' USING ERRCODE='54000';END IF;
   -- Owner cleanup has already materialized its receipt images. Keep those
   -- rows in the private state and send the remaining rows to the publication
   -- compiler, which validates their family and full physical shape.
   SELECT coalesce(jsonb_agg(r.value ORDER BY r.ordinality),'[]'::jsonb) INTO publication_receipts
    FROM jsonb_array_elements(receipt_rows) WITH ORDINALITY r(value,ordinality)
    WHERE r.value->>'kind' IS DISTINCT FROM 'registration_owner';
   FOR pass IN 1..2 LOOP
    publication:=coalesce(state_value->'publication'->object_key,'null'::jsonb);
    fact:=coalesce(facts->fact_key,'null'::jsonb);
    physical:=kaname._authority_resource_publication_images_v2(model,identifier,false,version_value,
     publication,publication_receipts,p_transaction_at);$new$),
   jsonb_build_array($old$    receipts:=receipts||jsonb_build_object(object_key,physical->'receipts');$old$,$new$    publication_receipts:=physical->'receipts';$new$),
   jsonb_build_array($old$    version_value:=NULL;
   END LOOP;
  END IF;
  row_id:=p_reservations$old$,$new$    version_value:=NULL;
   END LOOP;
   -- Replace publication rows in place using the compiler's input order.
   -- Both receipt families stay in the private result in their original order.
   SELECT coalesce(jsonb_agg(
    CASE WHEN r.is_owner THEN r.value ELSE publication_receipts->(r.publication_index::integer-1) END
    ORDER BY r.ordinality),'[]'::jsonb) INTO rows_value
   FROM (
    SELECT v.value,v.ordinality,v.value->>'kind' IS NOT DISTINCT FROM 'registration_owner' AS is_owner,
     count(*) FILTER (WHERE v.value->>'kind' IS DISTINCT FROM 'registration_owner')
      OVER (ORDER BY v.ordinality ROWS UNBOUNDED PRECEDING) AS publication_index
    FROM jsonb_array_elements(receipt_rows) WITH ORDINALITY v(value,ordinality)
   ) r;
   receipts:=receipts||jsonb_build_object(object_key,rows_value);
   work:=work+2*receipt_count;
  END IF;
  row_id:=p_reservations$new$)
 )),
 ('_authority_crud_storage_v3()',
  '2e86ed69e55b2e3799b1ca41acaf81bf33f8f1c432869aa4741dab882885f372',
  '038bcb9c121b841064ec8e835853a220d7b5f0702a4af5b36ee7331b91685d36',
  jsonb_build_array(
   jsonb_build_array($old$93238ccdb1002e80ed0651b7802a3c392c7a3714ca12bfb77053f6fd399dfe9b$old$,$new$3a7b6e7d27620054aca997af8e5914de7d840461d1a3b21ca0439e350f56d6b7$new$)
 )),
 ('_authority_full_contract_storage_v3()',
  '54f485abea491369b346a1ea47eb6b9cd339f2b8aa2b283c19c370fcd1bc7be5',
  'e07c79f3b791f501c634e005e5d90f1641c4c9f9321270af9297390f358b10fb',
  jsonb_build_array(
   jsonb_build_array($old$2e86ed69e55b2e3799b1ca41acaf81bf33f8f1c432869aa4741dab882885f372$old$,$new$038bcb9c121b841064ec8e835853a220d7b5f0702a4af5b36ee7331b91685d36$new$)
 )),
 ('authority_metadata_service_account_access_label_ready_v1()',
  'ad8944399dfe59ae07f74d2986028bcf02fd2395acdff69e783850db346dcea3',
  'f7dc41adbf16f3913d8160b6ad261a26059919cdac85e732c43429d60528b608',
  jsonb_build_array(
   jsonb_build_array($old$2e86ed69e55b2e3799b1ca41acaf81bf33f8f1c432869aa4741dab882885f372$old$,$new$038bcb9c121b841064ec8e835853a220d7b5f0702a4af5b36ee7331b91685d36$new$),
   jsonb_build_array($old$54f485abea491369b346a1ea47eb6b9cd339f2b8aa2b283c19c370fcd1bc7be5$old$,$new$e07c79f3b791f501c634e005e5d90f1641c4c9f9321270af9297390f358b10fb$new$)
 )),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '58a2b9ae4f1c62c55b9f9d22accc482b472890fb216bc139602dabfa62327f6d',
  '737faa4d34dcf0b9a2320b98ad757e89e16a673a126c256fb4cf24c435922f15',
  jsonb_build_array(
   jsonb_build_array($old$54f485abea491369b346a1ea47eb6b9cd339f2b8aa2b283c19c370fcd1bc7be5$old$,$new$e07c79f3b791f501c634e005e5d90f1641c4c9f9321270af9297390f358b10fb$new$)
 )),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  '14fd2f8e20729ea325d9c6c5487d0cf6e215e9bcc121116720adb3f46e52752e',
  'e4ce2ee82b21b53f9d5893fa799d04e95679e9bca04cb9ef036dbc23903a33d7',
  jsonb_build_array(
   jsonb_build_array($old$58a2b9ae4f1c62c55b9f9d22accc482b472890fb216bc139602dabfa62327f6d$old$,$new$737faa4d34dcf0b9a2320b98ad757e89e16a673a126c256fb4cf24c435922f15$new$)
 ))
 ) AS x(signature,prior,installed,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'Registry cleanup predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'Registry cleanup replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
   OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'Registry cleanup replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(body));
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Registry cleanup storage seal failed' USING ERRCODE='55000';
 END IF;
END;
$cleanup_receipts$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();
SELECT kaname.authority_protocol_drain();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
DO $cleanup_receipts$
DECLARE item record;edit jsonb;fn regprocedure;original text;body text;definition text;marker text;
BEGIN
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Registry cleanup requires intact authority storage' USING ERRCODE='55000';
 END IF;
 FOR item IN SELECT * FROM (VALUES
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  'e4ce2ee82b21b53f9d5893fa799d04e95679e9bca04cb9ef036dbc23903a33d7',
  '14fd2f8e20729ea325d9c6c5487d0cf6e215e9bcc121116720adb3f46e52752e',
  jsonb_build_array(
   jsonb_build_array($old$737faa4d34dcf0b9a2320b98ad757e89e16a673a126c256fb4cf24c435922f15$old$,$new$58a2b9ae4f1c62c55b9f9d22accc482b472890fb216bc139602dabfa62327f6d$new$)
 )),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '737faa4d34dcf0b9a2320b98ad757e89e16a673a126c256fb4cf24c435922f15',
  '58a2b9ae4f1c62c55b9f9d22accc482b472890fb216bc139602dabfa62327f6d',
  jsonb_build_array(
   jsonb_build_array($old$e07c79f3b791f501c634e005e5d90f1641c4c9f9321270af9297390f358b10fb$old$,$new$54f485abea491369b346a1ea47eb6b9cd339f2b8aa2b283c19c370fcd1bc7be5$new$)
 )),
 ('authority_metadata_service_account_access_label_ready_v1()',
  'f7dc41adbf16f3913d8160b6ad261a26059919cdac85e732c43429d60528b608',
  'ad8944399dfe59ae07f74d2986028bcf02fd2395acdff69e783850db346dcea3',
  jsonb_build_array(
   jsonb_build_array($old$e07c79f3b791f501c634e005e5d90f1641c4c9f9321270af9297390f358b10fb$old$,$new$54f485abea491369b346a1ea47eb6b9cd339f2b8aa2b283c19c370fcd1bc7be5$new$),
   jsonb_build_array($old$038bcb9c121b841064ec8e835853a220d7b5f0702a4af5b36ee7331b91685d36$old$,$new$2e86ed69e55b2e3799b1ca41acaf81bf33f8f1c432869aa4741dab882885f372$new$)
 )),
 ('_authority_full_contract_storage_v3()',
  'e07c79f3b791f501c634e005e5d90f1641c4c9f9321270af9297390f358b10fb',
  '54f485abea491369b346a1ea47eb6b9cd339f2b8aa2b283c19c370fcd1bc7be5',
  jsonb_build_array(
   jsonb_build_array($old$038bcb9c121b841064ec8e835853a220d7b5f0702a4af5b36ee7331b91685d36$old$,$new$2e86ed69e55b2e3799b1ca41acaf81bf33f8f1c432869aa4741dab882885f372$new$)
 )),
 ('_authority_crud_storage_v3()',
  '038bcb9c121b841064ec8e835853a220d7b5f0702a4af5b36ee7331b91685d36',
  '2e86ed69e55b2e3799b1ca41acaf81bf33f8f1c432869aa4741dab882885f372',
  jsonb_build_array(
   jsonb_build_array($old$3a7b6e7d27620054aca997af8e5914de7d840461d1a3b21ca0439e350f56d6b7$old$,$new$93238ccdb1002e80ed0651b7802a3c392c7a3714ca12bfb77053f6fd399dfe9b$new$)
 )),
 ('_authority_resource_unregistration_tail_program_v2(jsonb,jsonb,jsonb,jsonb,timestamptz)',
  '3a7b6e7d27620054aca997af8e5914de7d840461d1a3b21ca0439e350f56d6b7',
  '93238ccdb1002e80ed0651b7802a3c392c7a3714ca12bfb77053f6fd399dfe9b',
  jsonb_build_array(
   jsonb_build_array($old$    version_value:=NULL;
   END LOOP;
   -- Replace publication rows in place using the compiler's input order.
   -- Both receipt families stay in the private result in their original order.
   SELECT coalesce(jsonb_agg(
    CASE WHEN r.is_owner THEN r.value ELSE publication_receipts->(r.publication_index::integer-1) END
    ORDER BY r.ordinality),'[]'::jsonb) INTO rows_value
   FROM (
    SELECT v.value,v.ordinality,v.value->>'kind' IS NOT DISTINCT FROM 'registration_owner' AS is_owner,
     count(*) FILTER (WHERE v.value->>'kind' IS DISTINCT FROM 'registration_owner')
      OVER (ORDER BY v.ordinality ROWS UNBOUNDED PRECEDING) AS publication_index
    FROM jsonb_array_elements(receipt_rows) WITH ORDINALITY v(value,ordinality)
   ) r;
   receipts:=receipts||jsonb_build_object(object_key,rows_value);
   work:=work+2*receipt_count;
  END IF;
  row_id:=p_reservations$old$,$new$    version_value:=NULL;
   END LOOP;
  END IF;
  row_id:=p_reservations$new$),
   jsonb_build_array($old$    publication_receipts:=physical->'receipts';$old$,$new$    receipts:=receipts||jsonb_build_object(object_key,physical->'receipts');$new$),
   jsonb_build_array($old$   fact_key:=jsonb_build_array(model,identifier,'v_get','system_class:anonymous')::text;
   receipt_rows:=coalesce(receipts->object_key,'[]'::jsonb);
   receipt_count:=jsonb_array_length(receipt_rows);
   IF receipt_count>100000 THEN
    RAISE EXCEPTION 'cleanup publication receipt census exceeded' USING ERRCODE='54000';END IF;
   -- Owner cleanup has already materialized its receipt images. Keep those
   -- rows in the private state and send the remaining rows to the publication
   -- compiler, which validates their family and full physical shape.
   SELECT coalesce(jsonb_agg(r.value ORDER BY r.ordinality),'[]'::jsonb) INTO publication_receipts
    FROM jsonb_array_elements(receipt_rows) WITH ORDINALITY r(value,ordinality)
    WHERE r.value->>'kind' IS DISTINCT FROM 'registration_owner';
   FOR pass IN 1..2 LOOP
    publication:=coalesce(state_value->'publication'->object_key,'null'::jsonb);
    fact:=coalesce(facts->fact_key,'null'::jsonb);
    physical:=kaname._authority_resource_publication_images_v2(model,identifier,false,version_value,
     publication,publication_receipts,p_transaction_at);$old$,$new$   fact_key:=jsonb_build_array(model,identifier,'v_get','system_class:anonymous')::text;
   FOR pass IN 1..2 LOOP
    publication:=coalesce(state_value->'publication'->object_key,'null'::jsonb);
    receipt_rows:=coalesce(receipts->object_key,'[]'::jsonb);fact:=coalesce(facts->fact_key,'null'::jsonb);
    physical:=kaname._authority_resource_publication_images_v2(model,identifier,false,version_value,publication,receipt_rows,p_transaction_at);$new$),
   jsonb_build_array($old$removed integer:=0;withdrawn integer;receipt_count integer;$old$,$new$removed integer:=0;withdrawn integer;$new$),
   jsonb_build_array($old$publication jsonb;receipt_rows jsonb;publication_receipts jsonb;fact jsonb;$old$,$new$publication jsonb;receipt_rows jsonb;fact jsonb;$new$)
 ))
 ) AS x(signature,prior,installed,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.prior
   OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'Registry cleanup predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOR edit IN SELECT value FROM jsonb_array_elements(item.edits) LOOP
   IF octet_length(body)-octet_length(replace(body,edit->>0,''))<>octet_length(edit->>0) THEN
    RAISE EXCEPTION 'Registry cleanup replacement is ambiguous: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,edit->>0,edit->>1);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
   OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
   RAISE EXCEPTION 'Registry cleanup replacement differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(body));
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'Registry cleanup storage seal failed' USING ERRCODE='55000';
 END IF;
END;
$cleanup_receipts$;
-- +goose StatementEnd
