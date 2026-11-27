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
         'b0eeed6612493b684813844552f7c409d8eebc8511415fcda79e5385f5a742e8',
         '0fcea532a0484c979ddd92f4f8ff604527ad7f2481998384d21746555b622345',
         jsonb_build_array(
          jsonb_build_array($body$3ab5bed30a3f8e9fdc27503a03d621dcb37e1437e7663d09ca7c07f322499e47$body$,$body$5968d1c7ce66f4a753aa0fa25fb05de0e3b96bdc4c864695d9ef19e2f2c799a3$body$))),
        ('_authority_full_contract_storage_v3()',
         'f5c37c70b7a58ec196362e527718883dd7a4c0450fbdfdeb844938f0ea94a798',
         'db7636fed0e7b14ec31c9bf64e5ce4402e212ab581a67d8ed0f78dec6068fdf4',
         jsonb_build_array(
          jsonb_build_array($body$b0eeed6612493b684813844552f7c409d8eebc8511415fcda79e5385f5a742e8$body$,$body$0fcea532a0484c979ddd92f4f8ff604527ad7f2481998384d21746555b622345$body$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '3612dfa8fad9a9e936d79a1d08683b4bfe9007b6dca754677a3de169100b0a52',
         '8240c8e72106a497384903023a6be6096c1a991b7ddba0c242fd62872a452a7d',
         jsonb_build_array(
          jsonb_build_array($body$b0eeed6612493b684813844552f7c409d8eebc8511415fcda79e5385f5a742e8$body$,$body$0fcea532a0484c979ddd92f4f8ff604527ad7f2481998384d21746555b622345$body$),
          jsonb_build_array($body$f5c37c70b7a58ec196362e527718883dd7a4c0450fbdfdeb844938f0ea94a798$body$,$body$db7636fed0e7b14ec31c9bf64e5ce4402e212ab581a67d8ed0f78dec6068fdf4$body$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '4a8cd423e5d961865d1538cecaa020daee25c881498179a951a493059ae103b2',
         '579154a56e2860c43c891b917bc587a8f8ba1c47774672a736b78bfd93ab4f4e',
         jsonb_build_array(
          jsonb_build_array($body$f5c37c70b7a58ec196362e527718883dd7a4c0450fbdfdeb844938f0ea94a798$body$,$body$db7636fed0e7b14ec31c9bf64e5ce4402e212ab581a67d8ed0f78dec6068fdf4$body$))),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '7b6068a2827af4cf3e8b7740519dd04c6dfd668a0bb8922a089bdd72431df531',
         'fb4d7e6148970b244303f0d7a5166f4bf3e0e8913a265c5abbeab546d95bf457',
         jsonb_build_array(
          jsonb_build_array($body$4a8cd423e5d961865d1538cecaa020daee25c881498179a951a493059ae103b2$body$,$body$579154a56e2860c43c891b917bc587a8f8ba1c47774672a736b78bfd93ab4f4e$body$)))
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
         'fb4d7e6148970b244303f0d7a5166f4bf3e0e8913a265c5abbeab546d95bf457',
         '7b6068a2827af4cf3e8b7740519dd04c6dfd668a0bb8922a089bdd72431df531',
         jsonb_build_array(
          jsonb_build_array($body$579154a56e2860c43c891b917bc587a8f8ba1c47774672a736b78bfd93ab4f4e$body$,$body$4a8cd423e5d961865d1538cecaa020daee25c881498179a951a493059ae103b2$body$))),
        ('_authority_metadata_user_exports_v1(oid,boolean)',
         '579154a56e2860c43c891b917bc587a8f8ba1c47774672a736b78bfd93ab4f4e',
         '4a8cd423e5d961865d1538cecaa020daee25c881498179a951a493059ae103b2',
         jsonb_build_array(
          jsonb_build_array($body$db7636fed0e7b14ec31c9bf64e5ce4402e212ab581a67d8ed0f78dec6068fdf4$body$,$body$f5c37c70b7a58ec196362e527718883dd7a4c0450fbdfdeb844938f0ea94a798$body$))),
        ('authority_metadata_service_account_access_label_ready_v1()',
         '8240c8e72106a497384903023a6be6096c1a991b7ddba0c242fd62872a452a7d',
         '3612dfa8fad9a9e936d79a1d08683b4bfe9007b6dca754677a3de169100b0a52',
         jsonb_build_array(
          jsonb_build_array($body$db7636fed0e7b14ec31c9bf64e5ce4402e212ab581a67d8ed0f78dec6068fdf4$body$,$body$f5c37c70b7a58ec196362e527718883dd7a4c0450fbdfdeb844938f0ea94a798$body$),
          jsonb_build_array($body$0fcea532a0484c979ddd92f4f8ff604527ad7f2481998384d21746555b622345$body$,$body$b0eeed6612493b684813844552f7c409d8eebc8511415fcda79e5385f5a742e8$body$))),
        ('_authority_full_contract_storage_v3()',
         'db7636fed0e7b14ec31c9bf64e5ce4402e212ab581a67d8ed0f78dec6068fdf4',
         'f5c37c70b7a58ec196362e527718883dd7a4c0450fbdfdeb844938f0ea94a798',
         jsonb_build_array(
          jsonb_build_array($body$0fcea532a0484c979ddd92f4f8ff604527ad7f2481998384d21746555b622345$body$,$body$b0eeed6612493b684813844552f7c409d8eebc8511415fcda79e5385f5a742e8$body$))),
        ('_authority_crud_storage_v3()',
         '0fcea532a0484c979ddd92f4f8ff604527ad7f2481998384d21746555b622345',
         'b0eeed6612493b684813844552f7c409d8eebc8511415fcda79e5385f5a742e8',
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
