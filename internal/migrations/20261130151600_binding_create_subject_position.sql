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
  ('_authority_crud_storage_v3()','2301af0bc598ab124ce82d6eb81763cc556ec8c2b731883fce2d79b3d25d6534','9c04c8abd6beddf7311439e7792052005bb8176b70c278ddb3fa7894749d9e85',
   jsonb_build_array(jsonb_build_array($from$d326df2ef61f2d36f267ac51e2d4b11166fa652d0729c0a38ccaa34e5293d14e$from$,$to$75e9d880efccf64cc9ac114241f2ad6e67ce0fb19d5a4a236ede338889921752$to$))),
  ('_authority_full_contract_storage_v3()','e09badc4150bb249f7b40a78a423a81a6ad8153c143e1c7de01c99dc75709141','24acfde6352382c5a30052601b151188cdab6c910d6670b074b9d3150320b7e8',
   jsonb_build_array(jsonb_build_array($from$2301af0bc598ab124ce82d6eb81763cc556ec8c2b731883fce2d79b3d25d6534$from$,$to$9c04c8abd6beddf7311439e7792052005bb8176b70c278ddb3fa7894749d9e85$to$))),
  ('authority_metadata_service_account_access_label_ready_v1()','3e7adf9b2a07d18bb0ee9ddd861340fe860688c9017680ed5711f4302945c1df','0c15a9d315b614718b694447749178e0a897692a0da761e22ca3c7e1f4797d7d',
   jsonb_build_array(jsonb_build_array($from$2301af0bc598ab124ce82d6eb81763cc556ec8c2b731883fce2d79b3d25d6534$from$,$to$9c04c8abd6beddf7311439e7792052005bb8176b70c278ddb3fa7894749d9e85$to$),
    jsonb_build_array($from$e09badc4150bb249f7b40a78a423a81a6ad8153c143e1c7de01c99dc75709141$from$,$to$24acfde6352382c5a30052601b151188cdab6c910d6670b074b9d3150320b7e8$to$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','5036295c09b74088678be371b4e9afc9f47450505e9de3dfa98bc8f47bdde8b6','c99313a438fd1b35a7293170f8ec42c02d883c460e1047914275c2e6be1faef9',
   jsonb_build_array(jsonb_build_array($from$e09badc4150bb249f7b40a78a423a81a6ad8153c143e1c7de01c99dc75709141$from$,$to$24acfde6352382c5a30052601b151188cdab6c910d6670b074b9d3150320b7e8$to$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','9424ed05f417df627816c92482a75c59d6f8990c29acfccd26060c407afcb724','8474c7a2c1994ac75c49a4c702b121f0d8d94bd92c1d1e04e4d94b1b9ea08ff2',
   jsonb_build_array(jsonb_build_array($from$5036295c09b74088678be371b4e9afc9f47450505e9de3dfa98bc8f47bdde8b6$from$,$to$c99313a438fd1b35a7293170f8ec42c02d883c460e1047914275c2e6be1faef9$to$)))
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
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','8474c7a2c1994ac75c49a4c702b121f0d8d94bd92c1d1e04e4d94b1b9ea08ff2','9424ed05f417df627816c92482a75c59d6f8990c29acfccd26060c407afcb724',
   jsonb_build_array(jsonb_build_array($from$c99313a438fd1b35a7293170f8ec42c02d883c460e1047914275c2e6be1faef9$from$,$to$5036295c09b74088678be371b4e9afc9f47450505e9de3dfa98bc8f47bdde8b6$to$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','c99313a438fd1b35a7293170f8ec42c02d883c460e1047914275c2e6be1faef9','5036295c09b74088678be371b4e9afc9f47450505e9de3dfa98bc8f47bdde8b6',
   jsonb_build_array(jsonb_build_array($from$24acfde6352382c5a30052601b151188cdab6c910d6670b074b9d3150320b7e8$from$,$to$e09badc4150bb249f7b40a78a423a81a6ad8153c143e1c7de01c99dc75709141$to$))),
  ('authority_metadata_service_account_access_label_ready_v1()','0c15a9d315b614718b694447749178e0a897692a0da761e22ca3c7e1f4797d7d','3e7adf9b2a07d18bb0ee9ddd861340fe860688c9017680ed5711f4302945c1df',
   jsonb_build_array(jsonb_build_array($from$24acfde6352382c5a30052601b151188cdab6c910d6670b074b9d3150320b7e8$from$,$to$e09badc4150bb249f7b40a78a423a81a6ad8153c143e1c7de01c99dc75709141$to$),
    jsonb_build_array($from$9c04c8abd6beddf7311439e7792052005bb8176b70c278ddb3fa7894749d9e85$from$,$to$2301af0bc598ab124ce82d6eb81763cc556ec8c2b731883fce2d79b3d25d6534$to$))),
  ('_authority_full_contract_storage_v3()','24acfde6352382c5a30052601b151188cdab6c910d6670b074b9d3150320b7e8','e09badc4150bb249f7b40a78a423a81a6ad8153c143e1c7de01c99dc75709141',
   jsonb_build_array(jsonb_build_array($from$9c04c8abd6beddf7311439e7792052005bb8176b70c278ddb3fa7894749d9e85$from$,$to$2301af0bc598ab124ce82d6eb81763cc556ec8c2b731883fce2d79b3d25d6534$to$))),
  ('_authority_crud_storage_v3()','9c04c8abd6beddf7311439e7792052005bb8176b70c278ddb3fa7894749d9e85','2301af0bc598ab124ce82d6eb81763cc556ec8c2b731883fce2d79b3d25d6534',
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
