-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Authorize without durable sequence allocations. Hold mutation queue keys
-- after live authority sources and leave unrelated acknowledgements runnable.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $binding_create_contract$
DECLARE patch record; fn regprocedure; previous text; definition text; current_body text; edit jsonb; needle text;
BEGIN
 FOR patch IN SELECT * FROM (VALUES
  ('authority_binding_sequence_prepare_v3(text,jsonb)','38b1c0508d7e6be4a40a778810cc96eb178357518d96382a9bd8d9166c476f26','38b9132884d5277c2ee85ca2978f9d2fdc25dc88587ef3faf386c2b8e054592f',
   jsonb_build_array(jsonb_build_array($from$source_store oid;gen1 jsonb;$from$,$to$source_store oid;gen1 jsonb;check_only boolean;$to$),
    jsonb_build_array($from$ gen1:=kaname._authority_binding_gen1_create_frame_v1(proof);$from$,$to$ gen1:=kaname._authority_binding_gen1_create_frame_v1(proof);
 check_only:=coalesce(gen1->>'check_only'='true',false);$to$),
    jsonb_build_array($from$actor IS NOT NULL AND (proof->>'writer_contract'='2' OR gen1 IS NOT NULL));$from$,$to$actor IS NOT NULL AND (proof->>'writer_contract'='2' OR (gen1 IS NOT NULL AND NOT check_only)));$to$),
    jsonb_build_array($from$ cost:=kaname._authority_sequence_reserve_v3('binding',maximum,256);
 frozen:=jsonb_build_object('kind','binding.decision','mode',p_mode,'id',p_input->>'id','created_at',created);$from$,$to$ cost:=kaname._authority_sequence_reserve_v3('binding',CASE WHEN check_only THEN '[]'::jsonb ELSE maximum END,256);
 frozen:=jsonb_build_object('kind','binding.decision','mode',CASE WHEN check_only THEN 'authorize' ELSE p_mode END,
  'id',p_input->>'id','created_at',created);$to$),
    jsonb_build_array($from$IF p_mode='create' AND (proof->>'writer_contract'='2' OR gen1 IS NOT NULL) THEN$from$,$to$IF p_mode='create' AND (proof->>'writer_contract'='2' OR (gen1 IS NOT NULL AND NOT check_only)) THEN$to$))),
  ('authority_binding_gen1_create_prepare_v1(jsonb,jsonb,text[])','9e35e578769bc06faa1c193b4d63d329e37d5aba10a32336a2bcca9766fd16f9','7fcccdbb43640513eb2bb33f1bdc63f64f07671c1f1a8f0a0d567c16c19a53fb',
   jsonb_build_array(jsonb_build_array($from$    reserved_subject_ids bigint[]:=ARRAY[]::bigint[]; reserved_reconcile_id bigint; audit_id text; identifier bigint;
    kind text;$from$,$to$    kind text;$to$),
    jsonb_build_array($from$p_input->'target'-'resources'$from$,$to$(p_input->'target')-'resources'::text$to$),
    jsonb_build_array($from$    PERFORM kaname.authority_grant_mutation_preflight('binding');$from$,$to$    PERFORM kaname._authority_sequence_expect_v3('binding');
    IF frame->>'check_only'='false' THEN
        -- Hold the ordinary write graph. Queue tables and sequences are opened
        -- separately, after actor and issuer source waits.
        LOCK TABLE kaname.access_binding_emitted_tuples,kaname.access_binding_subjects,
          kaname.access_binding_target_members,kaname.access_bindings,kaname.audit_outbox,
          kaname.authority_binding_epoch,kaname.authority_policy_carrier_pending,
          kaname.authority_policy_epoch,kaname.fga_outbox,kaname.relation_fact,
          kaname.resource_journal IN ROW EXCLUSIVE MODE;
    END IF;$to$),
    jsonb_build_array($from$    -- Epoch rows and outbox key gaps are held before refreshing the signed
    -- clock. NOWAIT on outbox table upgrades prevents a wait cycle with drains.$from$,$to$    -- Hold the exact policy/epoch write keys before refreshing the signed clock.$to$),
    jsonb_build_array($from$    LOCK TABLE ONLY kaname.resource_reconcile_outbox, ONLY kaname.subject_change_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    FOR identifier IN SELECT DISTINCT hashtext(id) FROM unnest(p_audit_ids) q(id) ORDER BY 1 LOOP
        PERFORM pg_advisory_xact_lock(1262569298,identifier::integer);
    END LOOP;
    FOREACH audit_id IN ARRAY p_audit_ids LOOP
        IF EXISTS(SELECT FROM ONLY kaname.audit_outbox o WHERE o.id=audit_id FOR UPDATE NOWAIT) THEN
            RAISE EXCEPTION 'binding create audit slot occupied' USING ERRCODE='40001';
        END IF;
    END LOOP;
    reserved_reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
    PERFORM pg_advisory_xact_lock(1262569299,hashtext(reserved_reconcile_id::text));
    IF EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox o WHERE o.id=reserved_reconcile_id) THEN
        RAISE EXCEPTION 'binding create reconcile slot occupied' USING ERRCODE='40001';
    END IF;
    FOR i IN 1..n LOOP
        identifier:=nextval('kaname.subject_change_outbox_id_seq'::regclass);
        IF EXISTS(SELECT FROM ONLY kaname.subject_change_outbox o WHERE o.id=identifier) THEN
            RAISE EXCEPTION 'binding create subject-change slot occupied' USING ERRCODE='40001';
        END IF;
        reserved_subject_ids:=array_append(reserved_subject_ids,identifier);
    END LOOP;
    FOR identifier IN SELECT DISTINCT hashtext(id::text) FROM unnest(reserved_subject_ids) q(id) ORDER BY 1 LOOP
        PERFORM pg_advisory_xact_lock(1262569301,identifier::integer);
    END LOOP;
    UPDATE ONLY pg_temp.kaname_binding_gen1_create f
       SET subject_ids=reserved_subject_ids,audit_ids=p_audit_ids,reconcile_id=reserved_reconcile_id
     WHERE f.nonce=(proof->>'nonce')::uuid AND f.subject_ids IS NULL AND f.audit_ids IS NULL AND f.reconcile_id IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'binding create reservations already held' USING ERRCODE='42501'; END IF;
$from$,$to$    UPDATE ONLY pg_temp.kaname_binding_gen1_create f SET audit_ids=p_audit_ids
     WHERE f.nonce=(proof->>'nonce')::uuid AND f.subject_ids IS NULL AND f.audit_ids IS NULL AND f.reconcile_id IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'binding create intent already staged' USING ERRCODE='42501'; END IF;
$to$))),
  ('authority_binding_create_labels_v1(text,text,integer,integer)','ed12d47afee9ecca78f525a95fb2b08f5547503a36331eb9af7eb556354920dc','c37dfc5b133f6fdd151df906c5da43f8fa5d74c1cf3102c385a36878a877d142',
   jsonb_build_array(jsonb_build_array($from$OR program->>'nonce' IS DISTINCT FROM proof->>'nonce' OR staged->>'mode' IS DISTINCT FROM 'create'$from$,$to$OR program->>'nonce' IS DISTINCT FROM proof->>'nonce'
       OR (staged->>'mode' IS DISTINCT FROM 'create' AND (
           staged->>'mode' IS DISTINCT FROM 'authorize'
           OR (kaname._authority_binding_gen1_create_frame_v1(proof)->>'check_only') IS DISTINCT FROM 'true'))$to$))),
  ('authority_binding_gen1_create_phase_v1(text,text,integer,integer)','9e21b465483f59b4b144b206e39c3426718842713a93e3aa40a7b9e0865abf7c','d326df2ef61f2d36f267ac51e2d4b11166fa652d0729c0a38ccaa34e5293d14e',
   jsonb_build_array(jsonb_build_array($from$DECLARE proof jsonb; frame jsonb; program jsonb;$from$,$to$DECLARE
    proof jsonb; frame jsonb; program jsonb; audit_ids text[]; audit_id text;
    subject_ids bigint[]:=ARRAY[]::bigint[]; reconcile_id bigint; identifier bigint; i integer;$to$),
    jsonb_build_array($from$OR program#>>'{frozen,mode}' IS DISTINCT FROM 'create'$from$,$to$OR program#>>'{frozen,mode}' IS DISTINCT FROM (CASE WHEN frame->>'check_only'='true' THEN 'authorize' ELSE 'create' END)$to$),
    jsonb_build_array($from$    IF p_phase='finalize' AND p_id IS NULL AND p_rows=0 AND p_reads=0 THEN
        PERFORM kaname.authority_binding_sequence_finalize_v3();
        RETURN '{}'::jsonb;
    END IF;
    IF p_phase IN ('hold','require') AND frame->>'check_only'='false' AND p_id=frame->>'binding_id' THEN
        RETURN kaname.authority_binding_create_labels_v1(p_phase,p_id,p_rows,p_reads);
    END IF;$from$,$to$    IF p_phase IN ('hold','require') AND p_id=frame->>'binding_id' THEN
        RETURN kaname.authority_binding_create_labels_v1(p_phase,p_id,p_rows,p_reads);
    END IF;
    IF p_phase='finalize' AND p_id IS NULL AND p_rows=0 AND p_reads=0 THEN
        IF NOT (program->'frozen' ? 'binding_object_label_receipt')
           OR (frame->>'check_only'='false' AND (frame->>'reconcile_id' IS NULL OR frame->>'subject_ids' IS NULL)) THEN
            RAISE EXCEPTION 'binding create final clock requires held Apply and complete reservations' USING ERRCODE='42501';
        END IF;
        PERFORM kaname.authority_binding_sequence_finalize_v3();
        RETURN '{}'::jsonb;
    END IF;
    IF p_phase='reserve' AND p_id=frame->>'binding_id' AND p_rows=0 AND p_reads=0 THEN
        IF frame->>'check_only' IS DISTINCT FROM 'false'
           OR program->'selected' IS DISTINCT FROM 'null'::jsonb OR program->>'decision_at' IS NOT NULL
           OR NOT (program->'frozen' ? 'binding_object_label_receipt')
           OR frame->>'subject_ids' IS NOT NULL OR frame->>'reconcile_id' IS NOT NULL
           OR jsonb_typeof(frame->'audit_ids') IS DISTINCT FROM 'array'
           OR jsonb_array_length(frame->'audit_ids') NOT BETWEEN 1 AND 32 THEN
            RAISE EXCEPTION 'binding create queue reservation lacks its held request' USING ERRCODE='42501';
        END IF;
        SELECT ARRAY(SELECT jsonb_array_elements_text(frame->'audit_ids')) INTO audit_ids;
        -- Audit IDs can wait. Neither queue has been opened for write here.
        FOR identifier IN SELECT DISTINCT hashtext(id) FROM unnest(audit_ids) q(id) ORDER BY 1 LOOP
            PERFORM pg_advisory_xact_lock(1262569298,identifier::integer);
        END LOOP;
        FOREACH audit_id IN ARRAY audit_ids LOOP
            IF EXISTS(SELECT FROM ONLY kaname.audit_outbox o WHERE o.id=audit_id FOR UPDATE NOWAIT) THEN
                RAISE EXCEPTION 'binding create audit slot occupied' USING ERRCODE='40001';
            END IF;
        END LOOP;
        reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        FOR i IN 1..cardinality(audit_ids) LOOP
            subject_ids:=array_append(subject_ids,nextval('kaname.subject_change_outbox_id_seq'::regclass));
        END LOOP;
        -- The ID triggers use these same exact keys on INSERT and id UPDATE.
        -- ROW EXCLUSIVE permits a drainer to acknowledge unrelated rows.
        LOCK TABLE ONLY kaname.resource_reconcile_outbox, ONLY kaname.subject_change_outbox IN ROW EXCLUSIVE MODE NOWAIT;
        IF NOT pg_try_advisory_xact_lock(1262569299,hashtext(reconcile_id::text)) THEN
            RAISE EXCEPTION 'binding create reconcile key is busy' USING ERRCODE='55P03';
        END IF;
        FOR identifier IN SELECT DISTINCT hashtext(id::text) FROM unnest(subject_ids) q(id) ORDER BY 1 LOOP
            IF NOT pg_try_advisory_xact_lock(1262569301,identifier::integer) THEN
                RAISE EXCEPTION 'binding create subject-change key is busy' USING ERRCODE='55P03';
            END IF;
        END LOOP;
        IF EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox o WHERE o.id=reconcile_id)
           OR EXISTS(SELECT FROM ONLY kaname.subject_change_outbox o WHERE o.id=ANY(subject_ids)) THEN
            RAISE EXCEPTION 'binding create queue slot occupied' USING ERRCODE='40001';
        END IF;
        UPDATE ONLY pg_temp.kaname_binding_gen1_create f
           SET subject_ids=subject_ids,reconcile_id=reconcile_id
         WHERE f.nonce=(proof->>'nonce')::uuid;
        IF NOT FOUND THEN RAISE EXCEPTION 'binding create queue reservation changed' USING ERRCODE='42501'; END IF;
        RETURN '{}'::jsonb;
    END IF;$to$),
    jsonb_build_array($from$    subject_ids bigint[]:=ARRAY[]::bigint[]; reconcile_id bigint;$from$,$to$    reserved_subject_ids bigint[]:=ARRAY[]::bigint[]; reserved_reconcile_id bigint;$to$),
    jsonb_build_array($from$        reconcile_id:=nextval$from$,$to$        reserved_reconcile_id:=nextval$to$),
    jsonb_build_array($from$            subject_ids:=array_append(subject_ids,$from$,$to$            reserved_subject_ids:=array_append(reserved_subject_ids,$to$),
    jsonb_build_array($from$hashtext(reconcile_id::text)$from$,$to$hashtext(reserved_reconcile_id::text)$to$),
    jsonb_build_array($from$unnest(subject_ids)$from$,$to$unnest(reserved_subject_ids)$to$),
    jsonb_build_array($from$o.id=reconcile_id)$from$,$to$o.id=reserved_reconcile_id)$to$),
    jsonb_build_array($from$o.id=ANY(subject_ids)$from$,$to$o.id=ANY(reserved_subject_ids)$to$),
    jsonb_build_array($from$SET subject_ids=subject_ids,reconcile_id=reconcile_id$from$,$to$SET subject_ids=reserved_subject_ids,reconcile_id=reserved_reconcile_id$to$))),
  ('_authority_crud_storage_v3()','17370f2980e3467f87042331c634e96ccf83f65ac72ae24d4ef472acdeb1efc1','2301af0bc598ab124ce82d6eb81763cc556ec8c2b731883fce2d79b3d25d6534',
   jsonb_build_array(jsonb_build_array($from$38b1c0508d7e6be4a40a778810cc96eb178357518d96382a9bd8d9166c476f26$from$,$to$38b9132884d5277c2ee85ca2978f9d2fdc25dc88587ef3faf386c2b8e054592f$to$),
    jsonb_build_array($from$9e35e578769bc06faa1c193b4d63d329e37d5aba10a32336a2bcca9766fd16f9$from$,$to$7fcccdbb43640513eb2bb33f1bdc63f64f07671c1f1a8f0a0d567c16c19a53fb$to$),
    jsonb_build_array($from$ed12d47afee9ecca78f525a95fb2b08f5547503a36331eb9af7eb556354920dc$from$,$to$c37dfc5b133f6fdd151df906c5da43f8fa5d74c1cf3102c385a36878a877d142$to$),
    jsonb_build_array($from$9e21b465483f59b4b144b206e39c3426718842713a93e3aa40a7b9e0865abf7c$from$,$to$d326df2ef61f2d36f267ac51e2d4b11166fa652d0729c0a38ccaa34e5293d14e$to$))),
  ('_authority_full_contract_storage_v3()','52886960258d6b1fa1187fd3ded98d6eb8df249544f36e44e33b32fc54d6f8ca','e09badc4150bb249f7b40a78a423a81a6ad8153c143e1c7de01c99dc75709141',
   jsonb_build_array(jsonb_build_array($from$17370f2980e3467f87042331c634e96ccf83f65ac72ae24d4ef472acdeb1efc1$from$,$to$2301af0bc598ab124ce82d6eb81763cc556ec8c2b731883fce2d79b3d25d6534$to$))),
  ('authority_metadata_service_account_access_label_ready_v1()','3f6b3905dc5cd13858ae7316914aa99b07195f8c6417b09fbf3485aaadbd578c','3e7adf9b2a07d18bb0ee9ddd861340fe860688c9017680ed5711f4302945c1df',
   jsonb_build_array(jsonb_build_array($from$17370f2980e3467f87042331c634e96ccf83f65ac72ae24d4ef472acdeb1efc1$from$,$to$2301af0bc598ab124ce82d6eb81763cc556ec8c2b731883fce2d79b3d25d6534$to$),
    jsonb_build_array($from$52886960258d6b1fa1187fd3ded98d6eb8df249544f36e44e33b32fc54d6f8ca$from$,$to$e09badc4150bb249f7b40a78a423a81a6ad8153c143e1c7de01c99dc75709141$to$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','4bba0509cdb6b7ac5f08f993f6656c999deb699f98c01d2fc849d0c419440104','5036295c09b74088678be371b4e9afc9f47450505e9de3dfa98bc8f47bdde8b6',
   jsonb_build_array(jsonb_build_array($from$52886960258d6b1fa1187fd3ded98d6eb8df249544f36e44e33b32fc54d6f8ca$from$,$to$e09badc4150bb249f7b40a78a423a81a6ad8153c143e1c7de01c99dc75709141$to$))),
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','d82d5eca78ed589006a17aa19902e5c017b66516e4645a6fa9dcedabda4ee356','9424ed05f417df627816c92482a75c59d6f8990c29acfccd26060c407afcb724',
   jsonb_build_array(jsonb_build_array($from$4bba0509cdb6b7ac5f08f993f6656c999deb699f98c01d2fc849d0c419440104$from$,$to$5036295c09b74088678be371b4e9afc9f47450505e9de3dfa98bc8f47bdde8b6$to$)))
 ) rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'binding create lock and authorization predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'binding create edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'binding create resulting body differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'binding create lock and authorization storage differs' USING ERRCODE='55000';
 END IF;
END;
$binding_create_contract$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $binding_create_contract$
DECLARE patch record; fn regprocedure; previous text; definition text; current_body text; edit jsonb; needle text;
BEGIN
 FOR patch IN SELECT * FROM (VALUES
  ('authority_metadata_user_install_v1(regrole,regrole,boolean)','9424ed05f417df627816c92482a75c59d6f8990c29acfccd26060c407afcb724','d82d5eca78ed589006a17aa19902e5c017b66516e4645a6fa9dcedabda4ee356',
   jsonb_build_array(jsonb_build_array($from$5036295c09b74088678be371b4e9afc9f47450505e9de3dfa98bc8f47bdde8b6$from$,$to$4bba0509cdb6b7ac5f08f993f6656c999deb699f98c01d2fc849d0c419440104$to$))),
  ('_authority_metadata_user_exports_v1(oid,boolean)','5036295c09b74088678be371b4e9afc9f47450505e9de3dfa98bc8f47bdde8b6','4bba0509cdb6b7ac5f08f993f6656c999deb699f98c01d2fc849d0c419440104',
   jsonb_build_array(jsonb_build_array($from$e09badc4150bb249f7b40a78a423a81a6ad8153c143e1c7de01c99dc75709141$from$,$to$52886960258d6b1fa1187fd3ded98d6eb8df249544f36e44e33b32fc54d6f8ca$to$))),
  ('authority_metadata_service_account_access_label_ready_v1()','3e7adf9b2a07d18bb0ee9ddd861340fe860688c9017680ed5711f4302945c1df','3f6b3905dc5cd13858ae7316914aa99b07195f8c6417b09fbf3485aaadbd578c',
   jsonb_build_array(jsonb_build_array($from$e09badc4150bb249f7b40a78a423a81a6ad8153c143e1c7de01c99dc75709141$from$,$to$52886960258d6b1fa1187fd3ded98d6eb8df249544f36e44e33b32fc54d6f8ca$to$),
    jsonb_build_array($from$2301af0bc598ab124ce82d6eb81763cc556ec8c2b731883fce2d79b3d25d6534$from$,$to$17370f2980e3467f87042331c634e96ccf83f65ac72ae24d4ef472acdeb1efc1$to$))),
  ('_authority_full_contract_storage_v3()','e09badc4150bb249f7b40a78a423a81a6ad8153c143e1c7de01c99dc75709141','52886960258d6b1fa1187fd3ded98d6eb8df249544f36e44e33b32fc54d6f8ca',
   jsonb_build_array(jsonb_build_array($from$2301af0bc598ab124ce82d6eb81763cc556ec8c2b731883fce2d79b3d25d6534$from$,$to$17370f2980e3467f87042331c634e96ccf83f65ac72ae24d4ef472acdeb1efc1$to$))),
  ('_authority_crud_storage_v3()','2301af0bc598ab124ce82d6eb81763cc556ec8c2b731883fce2d79b3d25d6534','17370f2980e3467f87042331c634e96ccf83f65ac72ae24d4ef472acdeb1efc1',
   jsonb_build_array(jsonb_build_array($from$d326df2ef61f2d36f267ac51e2d4b11166fa652d0729c0a38ccaa34e5293d14e$from$,$to$9e21b465483f59b4b144b206e39c3426718842713a93e3aa40a7b9e0865abf7c$to$),
    jsonb_build_array($from$c37dfc5b133f6fdd151df906c5da43f8fa5d74c1cf3102c385a36878a877d142$from$,$to$ed12d47afee9ecca78f525a95fb2b08f5547503a36331eb9af7eb556354920dc$to$),
    jsonb_build_array($from$7fcccdbb43640513eb2bb33f1bdc63f64f07671c1f1a8f0a0d567c16c19a53fb$from$,$to$9e35e578769bc06faa1c193b4d63d329e37d5aba10a32336a2bcca9766fd16f9$to$),
    jsonb_build_array($from$38b9132884d5277c2ee85ca2978f9d2fdc25dc88587ef3faf386c2b8e054592f$from$,$to$38b1c0508d7e6be4a40a778810cc96eb178357518d96382a9bd8d9166c476f26$to$))),
  ('authority_binding_gen1_create_phase_v1(text,text,integer,integer)','d326df2ef61f2d36f267ac51e2d4b11166fa652d0729c0a38ccaa34e5293d14e','9e21b465483f59b4b144b206e39c3426718842713a93e3aa40a7b9e0865abf7c',
   jsonb_build_array(jsonb_build_array($from$SET subject_ids=reserved_subject_ids,reconcile_id=reserved_reconcile_id$from$,$to$SET subject_ids=subject_ids,reconcile_id=reconcile_id$to$),
    jsonb_build_array($from$o.id=ANY(reserved_subject_ids)$from$,$to$o.id=ANY(subject_ids)$to$),
    jsonb_build_array($from$o.id=reserved_reconcile_id)$from$,$to$o.id=reconcile_id)$to$),
    jsonb_build_array($from$unnest(reserved_subject_ids)$from$,$to$unnest(subject_ids)$to$),
    jsonb_build_array($from$hashtext(reserved_reconcile_id::text)$from$,$to$hashtext(reconcile_id::text)$to$),
    jsonb_build_array($from$            reserved_subject_ids:=array_append(reserved_subject_ids,$from$,$to$            subject_ids:=array_append(subject_ids,$to$),
    jsonb_build_array($from$        reserved_reconcile_id:=nextval$from$,$to$        reconcile_id:=nextval$to$),
    jsonb_build_array($from$    reserved_subject_ids bigint[]:=ARRAY[]::bigint[]; reserved_reconcile_id bigint;$from$,$to$    subject_ids bigint[]:=ARRAY[]::bigint[]; reconcile_id bigint;$to$),
    jsonb_build_array($from$    IF p_phase IN ('hold','require') AND p_id=frame->>'binding_id' THEN
        RETURN kaname.authority_binding_create_labels_v1(p_phase,p_id,p_rows,p_reads);
    END IF;
    IF p_phase='finalize' AND p_id IS NULL AND p_rows=0 AND p_reads=0 THEN
        IF NOT (program->'frozen' ? 'binding_object_label_receipt')
           OR (frame->>'check_only'='false' AND (frame->>'reconcile_id' IS NULL OR frame->>'subject_ids' IS NULL)) THEN
            RAISE EXCEPTION 'binding create final clock requires held Apply and complete reservations' USING ERRCODE='42501';
        END IF;
        PERFORM kaname.authority_binding_sequence_finalize_v3();
        RETURN '{}'::jsonb;
    END IF;
    IF p_phase='reserve' AND p_id=frame->>'binding_id' AND p_rows=0 AND p_reads=0 THEN
        IF frame->>'check_only' IS DISTINCT FROM 'false'
           OR program->'selected' IS DISTINCT FROM 'null'::jsonb OR program->>'decision_at' IS NOT NULL
           OR NOT (program->'frozen' ? 'binding_object_label_receipt')
           OR frame->>'subject_ids' IS NOT NULL OR frame->>'reconcile_id' IS NOT NULL
           OR jsonb_typeof(frame->'audit_ids') IS DISTINCT FROM 'array'
           OR jsonb_array_length(frame->'audit_ids') NOT BETWEEN 1 AND 32 THEN
            RAISE EXCEPTION 'binding create queue reservation lacks its held request' USING ERRCODE='42501';
        END IF;
        SELECT ARRAY(SELECT jsonb_array_elements_text(frame->'audit_ids')) INTO audit_ids;
        -- Audit IDs can wait. Neither queue has been opened for write here.
        FOR identifier IN SELECT DISTINCT hashtext(id) FROM unnest(audit_ids) q(id) ORDER BY 1 LOOP
            PERFORM pg_advisory_xact_lock(1262569298,identifier::integer);
        END LOOP;
        FOREACH audit_id IN ARRAY audit_ids LOOP
            IF EXISTS(SELECT FROM ONLY kaname.audit_outbox o WHERE o.id=audit_id FOR UPDATE NOWAIT) THEN
                RAISE EXCEPTION 'binding create audit slot occupied' USING ERRCODE='40001';
            END IF;
        END LOOP;
        reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
        FOR i IN 1..cardinality(audit_ids) LOOP
            subject_ids:=array_append(subject_ids,nextval('kaname.subject_change_outbox_id_seq'::regclass));
        END LOOP;
        -- The ID triggers use these same exact keys on INSERT and id UPDATE.
        -- ROW EXCLUSIVE permits a drainer to acknowledge unrelated rows.
        LOCK TABLE ONLY kaname.resource_reconcile_outbox, ONLY kaname.subject_change_outbox IN ROW EXCLUSIVE MODE NOWAIT;
        IF NOT pg_try_advisory_xact_lock(1262569299,hashtext(reconcile_id::text)) THEN
            RAISE EXCEPTION 'binding create reconcile key is busy' USING ERRCODE='55P03';
        END IF;
        FOR identifier IN SELECT DISTINCT hashtext(id::text) FROM unnest(subject_ids) q(id) ORDER BY 1 LOOP
            IF NOT pg_try_advisory_xact_lock(1262569301,identifier::integer) THEN
                RAISE EXCEPTION 'binding create subject-change key is busy' USING ERRCODE='55P03';
            END IF;
        END LOOP;
        IF EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox o WHERE o.id=reconcile_id)
           OR EXISTS(SELECT FROM ONLY kaname.subject_change_outbox o WHERE o.id=ANY(subject_ids)) THEN
            RAISE EXCEPTION 'binding create queue slot occupied' USING ERRCODE='40001';
        END IF;
        UPDATE ONLY pg_temp.kaname_binding_gen1_create f
           SET subject_ids=subject_ids,reconcile_id=reconcile_id
         WHERE f.nonce=(proof->>'nonce')::uuid;
        IF NOT FOUND THEN RAISE EXCEPTION 'binding create queue reservation changed' USING ERRCODE='42501'; END IF;
        RETURN '{}'::jsonb;
    END IF;$from$,$to$    IF p_phase='finalize' AND p_id IS NULL AND p_rows=0 AND p_reads=0 THEN
        PERFORM kaname.authority_binding_sequence_finalize_v3();
        RETURN '{}'::jsonb;
    END IF;
    IF p_phase IN ('hold','require') AND frame->>'check_only'='false' AND p_id=frame->>'binding_id' THEN
        RETURN kaname.authority_binding_create_labels_v1(p_phase,p_id,p_rows,p_reads);
    END IF;$to$),
    jsonb_build_array($from$OR program#>>'{frozen,mode}' IS DISTINCT FROM (CASE WHEN frame->>'check_only'='true' THEN 'authorize' ELSE 'create' END)$from$,$to$OR program#>>'{frozen,mode}' IS DISTINCT FROM 'create'$to$),
    jsonb_build_array($from$DECLARE
    proof jsonb; frame jsonb; program jsonb; audit_ids text[]; audit_id text;
    subject_ids bigint[]:=ARRAY[]::bigint[]; reconcile_id bigint; identifier bigint; i integer;$from$,$to$DECLARE proof jsonb; frame jsonb; program jsonb;$to$))),
  ('authority_binding_create_labels_v1(text,text,integer,integer)','c37dfc5b133f6fdd151df906c5da43f8fa5d74c1cf3102c385a36878a877d142','ed12d47afee9ecca78f525a95fb2b08f5547503a36331eb9af7eb556354920dc',
   jsonb_build_array(jsonb_build_array($from$OR program->>'nonce' IS DISTINCT FROM proof->>'nonce'
       OR (staged->>'mode' IS DISTINCT FROM 'create' AND (
           staged->>'mode' IS DISTINCT FROM 'authorize'
           OR (kaname._authority_binding_gen1_create_frame_v1(proof)->>'check_only') IS DISTINCT FROM 'true'))$from$,$to$OR program->>'nonce' IS DISTINCT FROM proof->>'nonce' OR staged->>'mode' IS DISTINCT FROM 'create'$to$))),
  ('authority_binding_gen1_create_prepare_v1(jsonb,jsonb,text[])','7fcccdbb43640513eb2bb33f1bdc63f64f07671c1f1a8f0a0d567c16c19a53fb','9e35e578769bc06faa1c193b4d63d329e37d5aba10a32336a2bcca9766fd16f9',
   jsonb_build_array(jsonb_build_array($from$    UPDATE ONLY pg_temp.kaname_binding_gen1_create f SET audit_ids=p_audit_ids
     WHERE f.nonce=(proof->>'nonce')::uuid AND f.subject_ids IS NULL AND f.audit_ids IS NULL AND f.reconcile_id IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'binding create intent already staged' USING ERRCODE='42501'; END IF;
$from$,$to$    LOCK TABLE ONLY kaname.resource_reconcile_outbox, ONLY kaname.subject_change_outbox IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    FOR identifier IN SELECT DISTINCT hashtext(id) FROM unnest(p_audit_ids) q(id) ORDER BY 1 LOOP
        PERFORM pg_advisory_xact_lock(1262569298,identifier::integer);
    END LOOP;
    FOREACH audit_id IN ARRAY p_audit_ids LOOP
        IF EXISTS(SELECT FROM ONLY kaname.audit_outbox o WHERE o.id=audit_id FOR UPDATE NOWAIT) THEN
            RAISE EXCEPTION 'binding create audit slot occupied' USING ERRCODE='40001';
        END IF;
    END LOOP;
    reserved_reconcile_id:=nextval('kaname.resource_reconcile_outbox_id_seq'::regclass);
    PERFORM pg_advisory_xact_lock(1262569299,hashtext(reserved_reconcile_id::text));
    IF EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox o WHERE o.id=reserved_reconcile_id) THEN
        RAISE EXCEPTION 'binding create reconcile slot occupied' USING ERRCODE='40001';
    END IF;
    FOR i IN 1..n LOOP
        identifier:=nextval('kaname.subject_change_outbox_id_seq'::regclass);
        IF EXISTS(SELECT FROM ONLY kaname.subject_change_outbox o WHERE o.id=identifier) THEN
            RAISE EXCEPTION 'binding create subject-change slot occupied' USING ERRCODE='40001';
        END IF;
        reserved_subject_ids:=array_append(reserved_subject_ids,identifier);
    END LOOP;
    FOR identifier IN SELECT DISTINCT hashtext(id::text) FROM unnest(reserved_subject_ids) q(id) ORDER BY 1 LOOP
        PERFORM pg_advisory_xact_lock(1262569301,identifier::integer);
    END LOOP;
    UPDATE ONLY pg_temp.kaname_binding_gen1_create f
       SET subject_ids=reserved_subject_ids,audit_ids=p_audit_ids,reconcile_id=reserved_reconcile_id
     WHERE f.nonce=(proof->>'nonce')::uuid AND f.subject_ids IS NULL AND f.audit_ids IS NULL AND f.reconcile_id IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'binding create reservations already held' USING ERRCODE='42501'; END IF;
$to$),
    jsonb_build_array($from$    -- Hold the exact policy/epoch write keys before refreshing the signed clock.$from$,$to$    -- Epoch rows and outbox key gaps are held before refreshing the signed
    -- clock. NOWAIT on outbox table upgrades prevents a wait cycle with drains.$to$),
    jsonb_build_array($from$    PERFORM kaname._authority_sequence_expect_v3('binding');
    IF frame->>'check_only'='false' THEN
        -- Hold the ordinary write graph. Queue tables and sequences are opened
        -- separately, after actor and issuer source waits.
        LOCK TABLE kaname.access_binding_emitted_tuples,kaname.access_binding_subjects,
          kaname.access_binding_target_members,kaname.access_bindings,kaname.audit_outbox,
          kaname.authority_binding_epoch,kaname.authority_policy_carrier_pending,
          kaname.authority_policy_epoch,kaname.fga_outbox,kaname.relation_fact,
          kaname.resource_journal IN ROW EXCLUSIVE MODE;
    END IF;$from$,$to$    PERFORM kaname.authority_grant_mutation_preflight('binding');$to$),
    jsonb_build_array($from$(p_input->'target')-'resources'::text$from$,$to$p_input->'target'-'resources'$to$),
    jsonb_build_array($from$    kind text;$from$,$to$    reserved_subject_ids bigint[]:=ARRAY[]::bigint[]; reserved_reconcile_id bigint; audit_id text; identifier bigint;
    kind text;$to$))),
  ('authority_binding_sequence_prepare_v3(text,jsonb)','38b9132884d5277c2ee85ca2978f9d2fdc25dc88587ef3faf386c2b8e054592f','38b1c0508d7e6be4a40a778810cc96eb178357518d96382a9bd8d9166c476f26',
   jsonb_build_array(jsonb_build_array($from$IF p_mode='create' AND (proof->>'writer_contract'='2' OR (gen1 IS NOT NULL AND NOT check_only)) THEN$from$,$to$IF p_mode='create' AND (proof->>'writer_contract'='2' OR gen1 IS NOT NULL) THEN$to$),
    jsonb_build_array($from$ cost:=kaname._authority_sequence_reserve_v3('binding',CASE WHEN check_only THEN '[]'::jsonb ELSE maximum END,256);
 frozen:=jsonb_build_object('kind','binding.decision','mode',CASE WHEN check_only THEN 'authorize' ELSE p_mode END,
  'id',p_input->>'id','created_at',created);$from$,$to$ cost:=kaname._authority_sequence_reserve_v3('binding',maximum,256);
 frozen:=jsonb_build_object('kind','binding.decision','mode',p_mode,'id',p_input->>'id','created_at',created);$to$),
    jsonb_build_array($from$actor IS NOT NULL AND (proof->>'writer_contract'='2' OR (gen1 IS NOT NULL AND NOT check_only)));$from$,$to$actor IS NOT NULL AND (proof->>'writer_contract'='2' OR gen1 IS NOT NULL));$to$),
    jsonb_build_array($from$ gen1:=kaname._authority_binding_gen1_create_frame_v1(proof);
 check_only:=coalesce(gen1->>'check_only'='true',false);$from$,$to$ gen1:=kaname._authority_binding_gen1_create_frame_v1(proof);$to$),
    jsonb_build_array($from$source_store oid;gen1 jsonb;check_only boolean;$from$,$to$source_store oid;gen1 jsonb;$to$)))
 ) rewrites(signature,before_hash,after_hash,edits) LOOP
  fn:=to_regprocedure('kaname.'||patch.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT previous,definition
   FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(previous,'UTF8')),'hex') IS DISTINCT FROM patch.before_hash
   OR octet_length(definition)-octet_length(replace(definition,previous,''))<>octet_length(previous) THEN
   RAISE EXCEPTION 'binding create lock and authorization predecessor differs for %',fn USING ERRCODE='55000';
  END IF;
  current_body:=previous;
  FOR edit IN SELECT value FROM jsonb_array_elements(patch.edits) LOOP
   needle:=edit->>0;
   IF octet_length(needle)=0 OR octet_length(current_body)-octet_length(replace(current_body,needle,''))<>octet_length(needle) THEN
    RAISE EXCEPTION 'binding create edit differs for %',fn USING ERRCODE='55000';
   END IF;
   current_body:=replace(current_body,needle,edit->>1);
  END LOOP;
  IF encode(sha256(convert_to(current_body,'UTF8')),'hex') IS DISTINCT FROM patch.after_hash THEN
   RAISE EXCEPTION 'binding create resulting body differs for %',fn USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,previous,current_body);
 END LOOP;
 IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'binding create lock and authorization storage differs' USING ERRCODE='55000';
 END IF;
END;
$binding_create_contract$;
-- +goose StatementEnd
