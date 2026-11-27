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
  '7ea7d87e1cf16befaed418f58f4b61684dab8dcf72f31acd45c1a029773a9374',
  '750c64f5abbe7b4133d3d28b6e71299a11e1e90ef299f3226d6de60ec4422a0e',
  jsonb_build_array(
   jsonb_build_array($old$93238ccdb1002e80ed0651b7802a3c392c7a3714ca12bfb77053f6fd399dfe9b$old$,$new$3a7b6e7d27620054aca997af8e5914de7d840461d1a3b21ca0439e350f56d6b7$new$)
 )),
 ('_authority_full_contract_storage_v3()',
  '7a882be7b7a33ee95f131cd110c4a1843692bfe4b9eeeb09d2b14be886347a50',
  'a7ab9b5c4c0969b96b37b16efe70d4420d64e48fcaa84216278a56bb8464e32d',
  jsonb_build_array(
   jsonb_build_array($old$7ea7d87e1cf16befaed418f58f4b61684dab8dcf72f31acd45c1a029773a9374$old$,$new$750c64f5abbe7b4133d3d28b6e71299a11e1e90ef299f3226d6de60ec4422a0e$new$)
 )),
 ('authority_metadata_service_account_access_label_ready_v1()',
  '38baee32c69c12c86bbf83bff1405be31169ef90fab60fe196c798fc4eebae45',
  'b271ba1986ba27892bc6784f06898a8b88e1828693fced7828987318b3b73080',
  jsonb_build_array(
   jsonb_build_array($old$7ea7d87e1cf16befaed418f58f4b61684dab8dcf72f31acd45c1a029773a9374$old$,$new$750c64f5abbe7b4133d3d28b6e71299a11e1e90ef299f3226d6de60ec4422a0e$new$),
   jsonb_build_array($old$7a882be7b7a33ee95f131cd110c4a1843692bfe4b9eeeb09d2b14be886347a50$old$,$new$a7ab9b5c4c0969b96b37b16efe70d4420d64e48fcaa84216278a56bb8464e32d$new$)
 )),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  'e42d609d05fc403c8a6a7ddc4694d405be869a655b4df8c94dd7e444110e03f9',
  '395921404d86f36e4260f77f24c42d72ea7f779c2de82a56b636413a500adcb2',
  jsonb_build_array(
   jsonb_build_array($old$7a882be7b7a33ee95f131cd110c4a1843692bfe4b9eeeb09d2b14be886347a50$old$,$new$a7ab9b5c4c0969b96b37b16efe70d4420d64e48fcaa84216278a56bb8464e32d$new$)
 )),
 ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
  'a3e6dc534b0e2024bd86ef1379efc10c7dc748df2732ca179a014323de956f52',
  'f052f25f2bb96793fcc674cfa20c1184d792d83f5bcfa9bff9805ccd1808b5b9',
  jsonb_build_array(
   jsonb_build_array($old$e42d609d05fc403c8a6a7ddc4694d405be869a655b4df8c94dd7e444110e03f9$old$,$new$395921404d86f36e4260f77f24c42d72ea7f779c2de82a56b636413a500adcb2$new$)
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
  'f052f25f2bb96793fcc674cfa20c1184d792d83f5bcfa9bff9805ccd1808b5b9',
  'a3e6dc534b0e2024bd86ef1379efc10c7dc748df2732ca179a014323de956f52',
  jsonb_build_array(
   jsonb_build_array($old$395921404d86f36e4260f77f24c42d72ea7f779c2de82a56b636413a500adcb2$old$,$new$e42d609d05fc403c8a6a7ddc4694d405be869a655b4df8c94dd7e444110e03f9$new$)
 )),
 ('_authority_metadata_user_exports_v1(oid,boolean)',
  '395921404d86f36e4260f77f24c42d72ea7f779c2de82a56b636413a500adcb2',
  'e42d609d05fc403c8a6a7ddc4694d405be869a655b4df8c94dd7e444110e03f9',
  jsonb_build_array(
   jsonb_build_array($old$a7ab9b5c4c0969b96b37b16efe70d4420d64e48fcaa84216278a56bb8464e32d$old$,$new$7a882be7b7a33ee95f131cd110c4a1843692bfe4b9eeeb09d2b14be886347a50$new$)
 )),
 ('authority_metadata_service_account_access_label_ready_v1()',
  'b271ba1986ba27892bc6784f06898a8b88e1828693fced7828987318b3b73080',
  '38baee32c69c12c86bbf83bff1405be31169ef90fab60fe196c798fc4eebae45',
  jsonb_build_array(
   jsonb_build_array($old$a7ab9b5c4c0969b96b37b16efe70d4420d64e48fcaa84216278a56bb8464e32d$old$,$new$7a882be7b7a33ee95f131cd110c4a1843692bfe4b9eeeb09d2b14be886347a50$new$),
   jsonb_build_array($old$750c64f5abbe7b4133d3d28b6e71299a11e1e90ef299f3226d6de60ec4422a0e$old$,$new$7ea7d87e1cf16befaed418f58f4b61684dab8dcf72f31acd45c1a029773a9374$new$)
 )),
 ('_authority_full_contract_storage_v3()',
  'a7ab9b5c4c0969b96b37b16efe70d4420d64e48fcaa84216278a56bb8464e32d',
  '7a882be7b7a33ee95f131cd110c4a1843692bfe4b9eeeb09d2b14be886347a50',
  jsonb_build_array(
   jsonb_build_array($old$750c64f5abbe7b4133d3d28b6e71299a11e1e90ef299f3226d6de60ec4422a0e$old$,$new$7ea7d87e1cf16befaed418f58f4b61684dab8dcf72f31acd45c1a029773a9374$new$)
 )),
 ('_authority_crud_storage_v3()',
  '750c64f5abbe7b4133d3d28b6e71299a11e1e90ef299f3226d6de60ec4422a0e',
  '7ea7d87e1cf16befaed418f58f4b61684dab8dcf72f31acd45c1a029773a9374',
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
