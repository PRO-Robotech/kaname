-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The subject-change reader treats the table writer lock as a fence for
-- every allocated position. Reserve positions while both queues are held.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
-- +goose StatementBegin
DO $runtime_contract$
DECLARE patch record; fn regprocedure; previous text; definition text; current_body text; edit jsonb; needle text;
BEGIN
 FOR patch IN SELECT * FROM (VALUES
  ('authority_binding_gen1_create_phase_v1(text,text,integer,integer)','d326df2ef61f2d36f267ac51e2d4b11166fa652d0729c0a38ccaa34e5293d14e','75e9d880efccf64cc9ac114241f2ad6e67ce0fb19d5a4a236ede338889921752',
   jsonb_build_array(jsonb_build_array($from$        reserved_reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        FOR i IN 1..cardinality(audit_ids) LOOP
            reserved_subject_ids:=array_append(reserved_subject_ids,nextval('kaname.subject_change_outbox_id_seq'::regclass));
        END LOOP;
        -- The ID triggers use these same exact keys on INSERT and id UPDATE.
        -- ROW EXCLUSIVE permits a drainer to acknowledge unrelated rows.
        LOCK TABLE ONLY kaname.resource_reconcile_outbox, ONLY kaname.subject_change_outbox IN ROW EXCLUSIVE MODE NOWAIT;
$from$,$to$        -- Hold both queues before assigning a position. The settled watermark
        -- observes table writers and must see any transaction that owns an ID.
        -- ROW EXCLUSIVE permits a drainer to acknowledge unrelated rows.
        LOCK TABLE ONLY kaname.resource_reconcile_outbox, ONLY kaname.subject_change_outbox IN ROW EXCLUSIVE MODE NOWAIT;
        reserved_reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        FOR i IN 1..cardinality(audit_ids) LOOP
            reserved_subject_ids:=array_append(reserved_subject_ids,nextval('kaname.subject_change_outbox_id_seq'::regclass));
        END LOOP;
$to$))),
  ('_authority_crud_storage_v3()','32a09fe6a8b8dcd19ffab609a46410390fd6da5eb7f8e97add726f40100ef19a','053a9fa82c118ed2994dd30cfc119e0ab131e421f37c10d7222899682f1ec243',
   jsonb_build_array(jsonb_build_array($from$d326df2ef61f2d36f267ac51e2d4b11166fa652d0729c0a38ccaa34e5293d14e$from$,$to$75e9d880efccf64cc9ac114241f2ad6e67ce0fb19d5a4a236ede338889921752$to$))),
  ('_authority_full_contract_storage_v3()','7d18fc9dfeddca83aa28150576498110458226b1bc2f4222a12403b88ec8c6a1','d64c8cb691606250e8c770148b03978a025cb11602efe78db0875e06dd3d95a6',
   jsonb_build_array(jsonb_build_array($from$32a09fe6a8b8dcd19ffab609a46410390fd6da5eb7f8e97add726f40100ef19a$from$,$to$053a9fa82c118ed2994dd30cfc119e0ab131e421f37c10d7222899682f1ec243$to$))),
  ('authority_metadata_service_account_access_label_ready_v1()','ff34ffaa89236dd8d695b9919268361e58218b0962330f5694cc4fdc9befd8af','f9be4e896c9e1b050671f5c397d8489b84ffa999f00eebe829e936a224d89af1',
   jsonb_build_array(jsonb_build_array($from$32a09fe6a8b8dcd19ffab609a46410390fd6da5eb7f8e97add726f40100ef19a$from$,$to$053a9fa82c118ed2994dd30cfc119e0ab131e421f37c10d7222899682f1ec243$to$),
    jsonb_build_array($from$7d18fc9dfeddca83aa28150576498110458226b1bc2f4222a12403b88ec8c6a1$from$,$to$d64c8cb691606250e8c770148b03978a025cb11602efe78db0875e06dd3d95a6$to$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','fdc0fd5c5cebb30de8eacf5d308440341e6674c2f4b8f5e979d6977eb06c2099','7c37968839ac7b64dcbd1e2c2eca892593d53367a6c618b9ca9ae0a8847a575a',
   jsonb_build_array(jsonb_build_array($from$7d18fc9dfeddca83aa28150576498110458226b1bc2f4222a12403b88ec8c6a1$from$,$to$d64c8cb691606250e8c770148b03978a025cb11602efe78db0875e06dd3d95a6$to$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','8d613d5a603f9ab1a06e935d35080170b1c325718256a1a59e6d17f730e00df6','2f5bd604d14c517c972b8e656882e3e821da94786a652ff379a7bf24246d8abb',
   jsonb_build_array(jsonb_build_array($from$fdc0fd5c5cebb30de8eacf5d308440341e6674c2f4b8f5e979d6977eb06c2099$from$,$to$7c37968839ac7b64dcbd1e2c2eca892593d53367a6c618b9ca9ae0a8847a575a$to$)))
 ) rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'binding create queue position predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'binding create queue position edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'binding create queue position result differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
 END LOOP;
END;
$runtime_contract$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
-- +goose StatementBegin
DO $runtime_contract$
DECLARE patch record; fn regprocedure; previous text; definition text; current_body text; edit jsonb; needle text;
BEGIN
 FOR patch IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','2f5bd604d14c517c972b8e656882e3e821da94786a652ff379a7bf24246d8abb','8d613d5a603f9ab1a06e935d35080170b1c325718256a1a59e6d17f730e00df6',
   jsonb_build_array(jsonb_build_array($from$7c37968839ac7b64dcbd1e2c2eca892593d53367a6c618b9ca9ae0a8847a575a$from$,$to$fdc0fd5c5cebb30de8eacf5d308440341e6674c2f4b8f5e979d6977eb06c2099$to$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','7c37968839ac7b64dcbd1e2c2eca892593d53367a6c618b9ca9ae0a8847a575a','fdc0fd5c5cebb30de8eacf5d308440341e6674c2f4b8f5e979d6977eb06c2099',
   jsonb_build_array(jsonb_build_array($from$d64c8cb691606250e8c770148b03978a025cb11602efe78db0875e06dd3d95a6$from$,$to$7d18fc9dfeddca83aa28150576498110458226b1bc2f4222a12403b88ec8c6a1$to$))),
  ('authority_metadata_service_account_access_label_ready_v1()','f9be4e896c9e1b050671f5c397d8489b84ffa999f00eebe829e936a224d89af1','ff34ffaa89236dd8d695b9919268361e58218b0962330f5694cc4fdc9befd8af',
   jsonb_build_array(jsonb_build_array($from$d64c8cb691606250e8c770148b03978a025cb11602efe78db0875e06dd3d95a6$from$,$to$7d18fc9dfeddca83aa28150576498110458226b1bc2f4222a12403b88ec8c6a1$to$),
    jsonb_build_array($from$053a9fa82c118ed2994dd30cfc119e0ab131e421f37c10d7222899682f1ec243$from$,$to$32a09fe6a8b8dcd19ffab609a46410390fd6da5eb7f8e97add726f40100ef19a$to$))),
  ('_authority_full_contract_storage_v3()','d64c8cb691606250e8c770148b03978a025cb11602efe78db0875e06dd3d95a6','7d18fc9dfeddca83aa28150576498110458226b1bc2f4222a12403b88ec8c6a1',
   jsonb_build_array(jsonb_build_array($from$053a9fa82c118ed2994dd30cfc119e0ab131e421f37c10d7222899682f1ec243$from$,$to$32a09fe6a8b8dcd19ffab609a46410390fd6da5eb7f8e97add726f40100ef19a$to$))),
  ('_authority_crud_storage_v3()','053a9fa82c118ed2994dd30cfc119e0ab131e421f37c10d7222899682f1ec243','32a09fe6a8b8dcd19ffab609a46410390fd6da5eb7f8e97add726f40100ef19a',
   jsonb_build_array(jsonb_build_array($from$75e9d880efccf64cc9ac114241f2ad6e67ce0fb19d5a4a236ede338889921752$from$,$to$d326df2ef61f2d36f267ac51e2d4b11166fa652d0729c0a38ccaa34e5293d14e$to$))),
  ('authority_binding_gen1_create_phase_v1(text,text,integer,integer)','75e9d880efccf64cc9ac114241f2ad6e67ce0fb19d5a4a236ede338889921752','d326df2ef61f2d36f267ac51e2d4b11166fa652d0729c0a38ccaa34e5293d14e',
   jsonb_build_array(jsonb_build_array($from$        -- Hold both queues before assigning a position. The settled watermark
        -- observes table writers and must see any transaction that owns an ID.
        -- ROW EXCLUSIVE permits a drainer to acknowledge unrelated rows.
        LOCK TABLE ONLY kaname.resource_reconcile_outbox, ONLY kaname.subject_change_outbox IN ROW EXCLUSIVE MODE NOWAIT;
        reserved_reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        FOR i IN 1..cardinality(audit_ids) LOOP
            reserved_subject_ids:=array_append(reserved_subject_ids,nextval('kaname.subject_change_outbox_id_seq'::regclass));
        END LOOP;
$from$,$to$        reserved_reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        FOR i IN 1..cardinality(audit_ids) LOOP
            reserved_subject_ids:=array_append(reserved_subject_ids,nextval('kaname.subject_change_outbox_id_seq'::regclass));
        END LOOP;
        -- The ID triggers use these same exact keys on INSERT and id UPDATE.
        -- ROW EXCLUSIVE permits a drainer to acknowledge unrelated rows.
        LOCK TABLE ONLY kaname.resource_reconcile_outbox, ONLY kaname.subject_change_outbox IN ROW EXCLUSIVE MODE NOWAIT;
$to$)))
 ) rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'binding create queue position predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'binding create queue position edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'binding create queue position result differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
 END LOOP;
END;
$runtime_contract$;
-- +goose StatementEnd
