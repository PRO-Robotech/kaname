-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
-- +goose StatementBegin
DO $binding_metadata$
DECLARE
    item record;
    edit jsonb;
    fn regprocedure;
    original text;
    updated text;
    definition text;
    needle text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_drain();
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding metadata storage is incompatible before migration' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_binding_sequence_prepare_v3(text,jsonb)',
         '3ab5bed30a3f8e9fdc27503a03d621dcb37e1437e7663d09ca7c07f322499e47',
         '5968d1c7ce66f4a753aa0fa25fb05de0e3b96bdc4c864695d9ef19e2f2c799a3',
         jsonb_build_array(
          jsonb_build_array($body$scope_value integer;$body$,$body$scope_value integer;epoch_key text;epoch_scope text;$body$),
          jsonb_build_array($body$p_mode NOT IN ('authorize','create','metadata')$body$,$body$p_mode IS NULL OR p_mode NOT IN ('authorize','create','metadata','metadata_labels')$body$),
          jsonb_build_array($body$ ELSIF p_mode='metadata' THEN$body$,$body$ ELSIF p_mode IN ('metadata','metadata_labels') THEN$body$),
          jsonb_build_array($body$  SELECT to_jsonb(b) INTO STRICT parent FROM kaname.access_bindings b WHERE b.id=p_input->>'id' FOR UPDATE;$body$,$body$  SELECT to_jsonb(b) INTO STRICT parent FROM kaname.access_bindings b WHERE b.id=p_input->>'id' FOR UPDATE;
  IF proof->>'mode' IS DISTINCT FROM 'global'
    OR (p_mode='metadata_labels' AND NOT p_input ? 'labels')
    OR (p_mode='metadata' AND p_input ? 'labels' AND p_input->'labels' IS DISTINCT FROM parent->'labels') THEN
   RAISE EXCEPTION 'binding metadata mode does not match its prepared image' USING ERRCODE='42501';END IF;
  -- Metadata uses the GLOBAL binding writer. Hold the same rows the statement
  -- triggers invalidate, while the OLD image is locked and before final time.
  IF (p_input ? 'deletion_protection' AND p_input->'deletion_protection' IS DISTINCT FROM parent->'deletion_protection')
    OR (p_input ? 'labels' AND p_input->'labels' IS DISTINCT FROM parent->'labels') THEN
   PERFORM e.key FROM ONLY kaname.authority_policy_epoch e WHERE e.key='*' FOR UPDATE OF e;
   IF NOT FOUND THEN RAISE EXCEPTION 'binding metadata policy root is missing' USING ERRCODE='40001';END IF;
   FOR epoch_key IN
    SELECT DISTINCT k COLLATE "C" FROM unnest(kaname.authority_policy_keys('access_bindings',parent)) k
    WHERE k IS NOT NULL AND k<>'*' ORDER BY k COLLATE "C"
   LOOP
    IF epoch_key LIKE 'carrier_latch:role:%' THEN
     PERFORM e.key FROM ONLY kaname.authority_policy_epoch e WHERE e.key=epoch_key FOR SHARE OF e;
     IF NOT FOUND THEN RAISE EXCEPTION 'binding metadata carrier latch is missing' USING ERRCODE='40001';END IF;
    ELSE
     -- A missing typed row is protected by the held GLOBAL policy root.
     PERFORM e.key FROM ONLY kaname.authority_policy_epoch e WHERE e.key=epoch_key FOR UPDATE OF e;
    END IF;
   END LOOP;
   epoch_scope:=kaname.authority_binding_epoch_scope('access_bindings',parent);
   IF epoch_scope='' THEN
    PERFORM e.scope FROM ONLY kaname.authority_binding_epoch e WHERE e.scope='' FOR UPDATE OF e;
   ELSE
    PERFORM e.scope FROM ONLY kaname.authority_binding_epoch e WHERE e.scope='' FOR SHARE OF e;
   END IF;
   IF NOT FOUND OR epoch_scope IS NULL THEN
    RAISE EXCEPTION 'binding metadata epoch root is missing' USING ERRCODE='40001';END IF;
   IF epoch_scope<>'' THEN
    PERFORM e.scope FROM ONLY kaname.authority_binding_epoch e WHERE e.scope=epoch_scope FOR UPDATE OF e;
    IF NOT FOUND THEN RAISE EXCEPTION 'binding metadata account epoch is missing' USING ERRCODE='40001';END IF;
   END IF;
  END IF;$body$))),
        ('_authority_crud_storage_v3()',
         'ad6b9770424dc55ef151fb32b3dcbeed074d1bcb646d81171e5baba84c325e3c',
         'e5f2f30db395a6d9cfd996aa43e0f6011236239a650963ca58ae112e0c16bda9',
         jsonb_build_array(
          jsonb_build_array($body$3ab5bed30a3f8e9fdc27503a03d621dcb37e1437e7663d09ca7c07f322499e47$body$,$body$5968d1c7ce66f4a753aa0fa25fb05de0e3b96bdc4c864695d9ef19e2f2c799a3$body$))),
        ('_authority_full_contract_storage_v3()',
         'f376e60b08ea133fa2df0b86acc871212798189f087af609cdd0306069a153bd',
         '22b2a2a736e8e9ab7af5eaeffcfd67cffef7a3c7193af27079dbe602bbd894f1',
         jsonb_build_array(
          jsonb_build_array($body$ad6b9770424dc55ef151fb32b3dcbeed074d1bcb646d81171e5baba84c325e3c$body$,$body$e5f2f30db395a6d9cfd996aa43e0f6011236239a650963ca58ae112e0c16bda9$body$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '205479837e42225dad874683670661f1c2af644463c87ea29dfce97d54a76b04',
         'f8058cfe8b88aa3ca9d729359211bae3c7c0df41d4d301f353617b99323162e4',
         jsonb_build_array(
          jsonb_build_array($body$ad6b9770424dc55ef151fb32b3dcbeed074d1bcb646d81171e5baba84c325e3c$body$,$body$e5f2f30db395a6d9cfd996aa43e0f6011236239a650963ca58ae112e0c16bda9$body$),
          jsonb_build_array($body$f376e60b08ea133fa2df0b86acc871212798189f087af609cdd0306069a153bd$body$,$body$22b2a2a736e8e9ab7af5eaeffcfd67cffef7a3c7193af27079dbe602bbd894f1$body$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '326ff8bde546d4d0e42ab6866598a985e4cdd92bbdcffc7c2fd8bfadba7f4b26',
         'b99d1dad0ccf95a6b985b5c1fb4cff53e348b9b5aa181868dd044930c78cec92',
         jsonb_build_array(
          jsonb_build_array($body$f376e60b08ea133fa2df0b86acc871212798189f087af609cdd0306069a153bd$body$,$body$22b2a2a736e8e9ab7af5eaeffcfd67cffef7a3c7193af27079dbe602bbd894f1$body$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '1544ebbe18d4d908b3d9ffea6b8e7d85a09b89abe8c016be71ae4919b32dee13',
         '2b15dd9927a9402fbfd594b08b6d572bf8767c3165782210ad78367a1e85ea90',
         jsonb_build_array(
          jsonb_build_array($body$326ff8bde546d4d0e42ab6866598a985e4cdd92bbdcffc7c2fd8bfadba7f4b26$body$,$body$b99d1dad0ccf95a6b985b5c1fb4cff53e348b9b5aa181868dd044930c78cec92$body$)))
    ) AS patches(signature,old_hash,new_hash,edits) LOOP
        fn:=pg_catalog.to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.old_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding metadata source % changed', item.signature USING ERRCODE='55000';
        END IF;
        updated:=original;
        FOR edit IN SELECT value FROM pg_catalog.jsonb_array_elements(item.edits) LOOP
            needle:=edit->>0;
            IF octet_length(updated)-octet_length(replace(updated,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'binding metadata source edit is ambiguous for %', item.signature USING ERRCODE='55000';
            END IF;
            updated:=replace(updated,needle,edit->>1);
        END LOOP;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'binding metadata body does not match its hash for %', item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,updated);
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn) IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'installed binding metadata body differs for %', item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding metadata storage is incompatible after migration' USING ERRCODE='55000';
    END IF;
END;
$binding_metadata$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $binding_metadata$
DECLARE
    item record;
    edit jsonb;
    fn regprocedure;
    original text;
    updated text;
    definition text;
    needle text;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    PERFORM kaname.authority_protocol_drain();
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding metadata storage is incompatible before migration' USING ERRCODE='55000';
    END IF;
    FOR item IN SELECT * FROM (VALUES
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '2b15dd9927a9402fbfd594b08b6d572bf8767c3165782210ad78367a1e85ea90',
         '1544ebbe18d4d908b3d9ffea6b8e7d85a09b89abe8c016be71ae4919b32dee13',
         jsonb_build_array(
          jsonb_build_array($body$b99d1dad0ccf95a6b985b5c1fb4cff53e348b9b5aa181868dd044930c78cec92$body$,$body$326ff8bde546d4d0e42ab6866598a985e4cdd92bbdcffc7c2fd8bfadba7f4b26$body$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         'b99d1dad0ccf95a6b985b5c1fb4cff53e348b9b5aa181868dd044930c78cec92',
         '326ff8bde546d4d0e42ab6866598a985e4cdd92bbdcffc7c2fd8bfadba7f4b26',
         jsonb_build_array(
          jsonb_build_array($body$22b2a2a736e8e9ab7af5eaeffcfd67cffef7a3c7193af27079dbe602bbd894f1$body$,$body$f376e60b08ea133fa2df0b86acc871212798189f087af609cdd0306069a153bd$body$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         'f8058cfe8b88aa3ca9d729359211bae3c7c0df41d4d301f353617b99323162e4',
         '205479837e42225dad874683670661f1c2af644463c87ea29dfce97d54a76b04',
         jsonb_build_array(
          jsonb_build_array($body$22b2a2a736e8e9ab7af5eaeffcfd67cffef7a3c7193af27079dbe602bbd894f1$body$,$body$f376e60b08ea133fa2df0b86acc871212798189f087af609cdd0306069a153bd$body$),
          jsonb_build_array($body$e5f2f30db395a6d9cfd996aa43e0f6011236239a650963ca58ae112e0c16bda9$body$,$body$ad6b9770424dc55ef151fb32b3dcbeed074d1bcb646d81171e5baba84c325e3c$body$))),
        ('_authority_full_contract_storage_v3()',
         '22b2a2a736e8e9ab7af5eaeffcfd67cffef7a3c7193af27079dbe602bbd894f1',
         'f376e60b08ea133fa2df0b86acc871212798189f087af609cdd0306069a153bd',
         jsonb_build_array(
          jsonb_build_array($body$e5f2f30db395a6d9cfd996aa43e0f6011236239a650963ca58ae112e0c16bda9$body$,$body$ad6b9770424dc55ef151fb32b3dcbeed074d1bcb646d81171e5baba84c325e3c$body$))),
        ('_authority_crud_storage_v3()',
         'e5f2f30db395a6d9cfd996aa43e0f6011236239a650963ca58ae112e0c16bda9',
         'ad6b9770424dc55ef151fb32b3dcbeed074d1bcb646d81171e5baba84c325e3c',
         jsonb_build_array(
          jsonb_build_array($body$5968d1c7ce66f4a753aa0fa25fb05de0e3b96bdc4c864695d9ef19e2f2c799a3$body$,$body$3ab5bed30a3f8e9fdc27503a03d621dcb37e1437e7663d09ca7c07f322499e47$body$))),
        ('authority_binding_sequence_prepare_v3(text,jsonb)',
         '5968d1c7ce66f4a753aa0fa25fb05de0e3b96bdc4c864695d9ef19e2f2c799a3',
         '3ab5bed30a3f8e9fdc27503a03d621dcb37e1437e7663d09ca7c07f322499e47',
         jsonb_build_array(
          jsonb_build_array($body$  SELECT to_jsonb(b) INTO STRICT parent FROM kaname.access_bindings b WHERE b.id=p_input->>'id' FOR UPDATE;
  IF proof->>'mode' IS DISTINCT FROM 'global'
    OR (p_mode='metadata_labels' AND NOT p_input ? 'labels')
    OR (p_mode='metadata' AND p_input ? 'labels' AND p_input->'labels' IS DISTINCT FROM parent->'labels') THEN
   RAISE EXCEPTION 'binding metadata mode does not match its prepared image' USING ERRCODE='42501';END IF;
  -- Metadata uses the GLOBAL binding writer. Hold the same rows the statement
  -- triggers invalidate, while the OLD image is locked and before final time.
  IF (p_input ? 'deletion_protection' AND p_input->'deletion_protection' IS DISTINCT FROM parent->'deletion_protection')
    OR (p_input ? 'labels' AND p_input->'labels' IS DISTINCT FROM parent->'labels') THEN
   PERFORM e.key FROM ONLY kaname.authority_policy_epoch e WHERE e.key='*' FOR UPDATE OF e;
   IF NOT FOUND THEN RAISE EXCEPTION 'binding metadata policy root is missing' USING ERRCODE='40001';END IF;
   FOR epoch_key IN
    SELECT DISTINCT k COLLATE "C" FROM unnest(kaname.authority_policy_keys('access_bindings',parent)) k
    WHERE k IS NOT NULL AND k<>'*' ORDER BY k COLLATE "C"
   LOOP
    IF epoch_key LIKE 'carrier_latch:role:%' THEN
     PERFORM e.key FROM ONLY kaname.authority_policy_epoch e WHERE e.key=epoch_key FOR SHARE OF e;
     IF NOT FOUND THEN RAISE EXCEPTION 'binding metadata carrier latch is missing' USING ERRCODE='40001';END IF;
    ELSE
     -- A missing typed row is protected by the held GLOBAL policy root.
     PERFORM e.key FROM ONLY kaname.authority_policy_epoch e WHERE e.key=epoch_key FOR UPDATE OF e;
    END IF;
   END LOOP;
   epoch_scope:=kaname.authority_binding_epoch_scope('access_bindings',parent);
   IF epoch_scope='' THEN
    PERFORM e.scope FROM ONLY kaname.authority_binding_epoch e WHERE e.scope='' FOR UPDATE OF e;
   ELSE
    PERFORM e.scope FROM ONLY kaname.authority_binding_epoch e WHERE e.scope='' FOR SHARE OF e;
   END IF;
   IF NOT FOUND OR epoch_scope IS NULL THEN
    RAISE EXCEPTION 'binding metadata epoch root is missing' USING ERRCODE='40001';END IF;
   IF epoch_scope<>'' THEN
    PERFORM e.scope FROM ONLY kaname.authority_binding_epoch e WHERE e.scope=epoch_scope FOR UPDATE OF e;
    IF NOT FOUND THEN RAISE EXCEPTION 'binding metadata account epoch is missing' USING ERRCODE='40001';END IF;
   END IF;
  END IF;$body$,$body$  SELECT to_jsonb(b) INTO STRICT parent FROM kaname.access_bindings b WHERE b.id=p_input->>'id' FOR UPDATE;$body$),
          jsonb_build_array($body$ ELSIF p_mode IN ('metadata','metadata_labels') THEN$body$,$body$ ELSIF p_mode='metadata' THEN$body$),
          jsonb_build_array($body$p_mode IS NULL OR p_mode NOT IN ('authorize','create','metadata','metadata_labels')$body$,$body$p_mode NOT IN ('authorize','create','metadata')$body$),
          jsonb_build_array($body$scope_value integer;epoch_key text;epoch_scope text;$body$,$body$scope_value integer;$body$)))
    ) AS patches(signature,old_hash,new_hash,edits) LOOP
        fn:=pg_catalog.to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.old_hash
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'binding metadata source % changed', item.signature USING ERRCODE='55000';
        END IF;
        updated:=original;
        FOR edit IN SELECT value FROM pg_catalog.jsonb_array_elements(item.edits) LOOP
            needle:=edit->>0;
            IF octet_length(updated)-octet_length(replace(updated,needle,''))<>octet_length(needle) THEN
                RAISE EXCEPTION 'binding metadata source edit is ambiguous for %', item.signature USING ERRCODE='55000';
            END IF;
            updated:=replace(updated,needle,edit->>1);
        END LOOP;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(updated,'UTF8')),'hex') IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'binding metadata body does not match its hash for %', item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,updated);
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn) IS DISTINCT FROM item.new_hash THEN
            RAISE EXCEPTION 'installed binding metadata body differs for %', item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'binding metadata storage is incompatible after migration' USING ERRCODE='55000';
    END IF;
END;
$binding_metadata$;
-- +goose StatementEnd
