-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-user-unblock.md
--
-- Patch the two closed bodies as one unit. Preserve the original OIDs,
-- attributes, grants and the exact read of the recovery marker. Hold and
-- Prepare keep protecting user, membership and authorization evidence.
-- The mirror needs at most one home row. The combined census below reads
-- n rows instead of twice n, and at n=0 no home probe is needed.
-- +goose Up
SET LOCAL lock_timeout = '10s';
-- Both unblock writers hold the global authority key through the effect.
-- Drain those transactions before checking or replacing the catalog pair.
SELECT pg_catalog.pg_advisory_xact_lock(1262569283, 0);
-- +goose StatementBegin
DO $reservation$
DECLARE
    before_reserve constant text := '7f55e485baffb6d69307dee09f4c1aa54cbeddccd3980d5e78b9ad423f221e84';
    after_reserve constant text := 'd214a5b9e8047fd6e6b4487b6354c77ff793f293f22022dd406fa5a01cbca7b6';
    before_enrollment constant text := '33675067f6b8fecb096fb55af225885df42a47c0d1d5b79e24bfa757712a711a';
    after_enrollment constant text := '13c8b1d1e91a763f39d1123f9c141693e0da5c4e5237ce0c74b05885716de2bb';
    target record;
    original text;
    definition text;
    attributes jsonb;
    replacement text;
    fragment text[];
    quote_tag text;
BEGIN
    FOR target IN SELECT * FROM (VALUES
        (1, 'kaname._authority_user_unblock_effect_reserve_v1(uuid,text,text)'::regprocedure,
            before_reserve, after_reserve, 'plpgsql', 'v', 'void'::regtype,
            ARRAY['p_nonce','p_request','p_audit']::text[], ARRAY[
            ARRAY[$old$DECLARE
 held jsonb;u kaname.users%ROWTYPE;o kaname.operations%ROWTYPE;next_user jsonb;next_memberships jsonb;entry jsonb;journal jsonb:='[]'::jsonb;mirror_sync boolean;has_open_recovery_path boolean;
BEGIN$old$,
                  $new$DECLARE
 held jsonb;u kaname.users%ROWTYPE;o kaname.operations%ROWTYPE;next_user jsonb;next_memberships jsonb;entry jsonb;journal jsonb:='[]'::jsonb;mirror_sync boolean;has_open_recovery_path boolean;membership_count bigint;
BEGIN$new$],
            ARRAY[$old$ END IF;
 -- All additional effect waits precede the final clock. Exclusive mode is
 -- also enough to protect the absence of the exact audit identifier.
 LOCK TABLE ONLY kaname.users,ONLY kaname.memberships,ONLY kaname.operations,ONLY kaname.audit_outbox IN EXCLUSIVE MODE NOWAIT;
 LOCK TABLE ONLY kaname.user_login_methods IN SHARE MODE NOWAIT;
 -- Match authority_audit_id_guard_v2's namespace before the final clock.
 PERFORM pg_advisory_xact_lock(1262569298,hashtext(p_audit));
 SELECT row_data.* INTO u FROM ONLY kaname.users row_data WHERE row_data.id=held->>'target'$old$,
                  $new$ END IF;
 BEGIN
 -- Prehold the relation modes needed by effect writes and the deferred
 -- password FK. They allow other transactions to lock or write disjoint rows.
 LOCK TABLE ONLY kaname.users,ONLY kaname.memberships,ONLY kaname.operations,ONLY kaname.audit_outbox IN ROW EXCLUSIVE MODE NOWAIT;
 LOCK TABLE ONLY kaname.user_login_methods IN ROW SHARE MODE NOWAIT;
 SELECT row_data.* INTO u FROM ONLY kaname.users row_data WHERE row_data.id=held->>'target'$new$],
            ARRAY[$old$   AND encode(sha256(record_send(row_data)),'hex')=held#>>'{target_image,sha256}';
 IF NOT FOUND OR u.invite_status IS DISTINCT FROM held->>'status' OR EXISTS(SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=p_audit) THEN
  RAISE EXCEPTION 'user unblock target changed before effect reservation' USING ERRCODE='40001';$old$,
                  $new$   AND encode(sha256(record_send(row_data)),'hex')=held#>>'{target_image,sha256}';
 IF NOT FOUND OR u.invite_status IS DISTINCT FROM held->>'status' THEN
  RAISE EXCEPTION 'user unblock target changed before effect reservation' USING ERRCODE='40001';$new$],
            ARRAY[$old$   AND row_data.xmin::text=held#>>'{request_image,xmin}'
   AND encode(sha256(record_send(row_data)),'hex')=held#>>'{request_image,sha256}' FOR UPDATE;
 IF NOT FOUND THEN$old$,
                  $new$   AND row_data.xmin::text=held#>>'{request_image,xmin}'
   AND encode(sha256(record_send(row_data)),'hex')=held#>>'{request_image,sha256}' FOR UPDATE NOWAIT;
 IF NOT FOUND THEN$new$],
            ARRAY[$old$ IF NOT has_open_recovery_path THEN
  PERFORM FROM ONLY kaname.user_login_methods m WHERE m.user_id=u.id AND m.kind='password' FOR KEY SHARE;
  IF NOT FOUND THEN$old$,
                  $new$ IF NOT has_open_recovery_path THEN
  PERFORM FROM ONLY kaname.user_login_methods m WHERE m.user_id=u.id AND m.kind='password' FOR KEY SHARE NOWAIT;
  IF NOT FOUND THEN$new$],
            ARRAY[$old$      CASE WHEN NOT has_open_recovery_path THEN 'password' ELSE NULL END);
 SELECT coalesce(jsonb_agg(CASE WHEN snap.value->>'home_sync'='true'
          THEN to_jsonb(m)||jsonb_build_object('state','ACTIVE','invited_by',u.invited_by,'updated_at',transaction_timestamp())
          ELSE to_jsonb(m) END ORDER BY m.account_id COLLATE "C"),'[]'::jsonb)
 INTO next_memberships FROM ONLY kaname.memberships m
 JOIN LATERAL(SELECT e.value FROM jsonb_array_elements(held->'membership_rows') e(value)
     WHERE e.value->>'id'=m.id AND e.value->>'account'=m.account_id
       AND e.value->>'xmin'=m.xmin::text AND e.value->>'sha256'=encode(sha256(record_send(m)),'hex')) snap ON true
 WHERE m.user_id=u.id;
 IF jsonb_array_length(next_memberships)<>jsonb_array_length(held->'membership_rows')
  OR (SELECT count(*) FROM ONLY kaname.memberships m WHERE m.user_id=u.id)<>jsonb_array_length(next_memberships) THEN
  RAISE EXCEPTION 'user unblock membership frame changed' USING ERRCODE='40001';$old$,
                  $new$      CASE WHEN NOT has_open_recovery_path THEN 'password' ELSE NULL END);
 mirror_sync:=EXISTS(SELECT FROM jsonb_array_elements(held->'membership_rows') e(value)
     WHERE e.value->>'home_sync'='true' AND e.value->>'account'=held->>'home');
 IF mirror_sync THEN
  -- The pinned mirror updates exactly this existing home row.
  PERFORM FROM ONLY kaname.memberships m WHERE m.user_id=u.id AND m.account_id=held->>'home'
     FOR NO KEY UPDATE NOWAIT;
  IF NOT FOUND THEN
   RAISE EXCEPTION 'user unblock membership frame changed' USING ERRCODE='40001';
  END IF;
 END IF;
 EXCEPTION WHEN lock_not_available THEN
  RAISE EXCEPTION 'user unblock reservation is busy'
    USING ERRCODE='55P03',CONSTRAINT='kaname_user_unblock_effect_busy_v1';
 END;
 SELECT coalesce(jsonb_agg(CASE WHEN snap.value->>'home_sync'='true'
          THEN to_jsonb(m)||jsonb_build_object('state','ACTIVE','invited_by',u.invited_by,'updated_at',transaction_timestamp())
          ELSE to_jsonb(m) END ORDER BY m.account_id COLLATE "C")
          FILTER (WHERE snap.value IS NOT NULL),'[]'::jsonb), count(*)
 INTO next_memberships,membership_count FROM ONLY kaname.memberships m
 LEFT JOIN LATERAL(SELECT e.value FROM jsonb_array_elements(held->'membership_rows') e(value)
     WHERE e.value->>'id'=m.id AND e.value->>'account'=m.account_id
       AND e.value->>'xmin'=m.xmin::text AND e.value->>'sha256'=encode(sha256(record_send(m)),'hex')
     LIMIT 1) snap ON true
 WHERE m.user_id=u.id;
 IF jsonb_array_length(next_memberships)<>jsonb_array_length(held->'membership_rows')
  OR membership_count<>jsonb_array_length(next_memberships) THEN
  RAISE EXCEPTION 'user unblock membership frame changed' USING ERRCODE='40001';$new$],
            ARRAY[$old$
 mirror_sync:=EXISTS(SELECT FROM jsonb_array_elements(held->'membership_rows') e(value)
     WHERE e.value->>'home_sync'='true' AND e.value->>'account'=held->>'home');
 IF u.invite_status='BLOCKED' THEN$old$,
                  $new$
 -- Like a plain audit INSERT, acquire the relation mode before the keyed
 -- protection of the exact identifier. Read absence after taking the key.
 IF NOT pg_try_advisory_xact_lock(1262569298,hashtext(p_audit)) THEN
  RAISE EXCEPTION 'user unblock reservation is busy'
    USING ERRCODE='55P03',CONSTRAINT='kaname_user_unblock_effect_busy_v1';
 END IF;
 IF EXISTS(SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=p_audit) THEN
  RAISE EXCEPTION 'user unblock audit identifier already exists' USING ERRCODE='40001';
 END IF;
 IF u.invite_status='BLOCKED' THEN$new$]
        ]),
        (2, 'kaname._authority_user_unblock_enrollment_storage_v1()'::regprocedure,
            before_enrollment, after_enrollment, 'sql', 's', 'boolean'::regtype, NULL::text[],
            ARRAY[ARRAY[before_reserve, after_reserve]])
    ) AS edits(step, routine, expected, installed, language, volatility, returns_type, arg_names, fragments) ORDER BY step
    LOOP
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid), to_jsonb(p)-'prosrc'
          INTO original, definition, attributes
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
          JOIN pg_catalog.pg_language l ON l.oid=p.prolang
         WHERE p.oid=target.routine AND p.proowner=current_user::regrole
           AND n.nspname='kaname' AND n.nspowner=p.proowner
           AND p.prokind='f' AND NOT (p.prosecdef OR p.proisstrict OR p.proretset OR p.proleakproof)
           AND l.lanname::text=target.language AND p.provolatile::text=target.volatility
           AND p.prorettype=target.returns_type AND p.proargnames IS NOT DISTINCT FROM target.arg_names
           AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.pronargdefaults=0 AND p.provariadic=0
           AND p.proparallel='u' AND p.prosupport=0 AND p.procost=100 AND p.prorows=0
           AND p.probin IS NULL AND p.prosqlbody IS NULL
           AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
           AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc sibling WHERE sibling.pronamespace=p.pronamespace
                           AND sibling.proname=p.proname AND sibling.oid<>p.oid)
           AND EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee=p.proowner AND a.grantor=p.proowner
                       AND a.privilege_type='EXECUTE')
           AND NOT EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee<>p.proowner);
        IF NOT FOUND OR encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM target.expected THEN
            RAISE EXCEPTION 'unexpected user unblock predecessor %', target.routine USING ERRCODE='55000';
        END IF;
        replacement := original;
        FOREACH fragment SLICE 1 IN ARRAY target.fragments LOOP
            replacement := replace(replacement, fragment[1], fragment[2]);
        END LOOP;
        IF encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM target.installed THEN
            RAISE EXCEPTION 'invalid user unblock patch %', target.routine USING ERRCODE='55000';
        END IF;
        quote_tag := substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF quote_tag IS NULL OR strpos(definition,quote_tag||original||quote_tag)=0 THEN
            RAISE EXCEPTION 'unexpected user unblock definition %', target.routine USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,quote_tag||original||quote_tag,quote_literal(replacement));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=target.routine AND to_jsonb(p)-'prosrc'=attributes)
           IS DISTINCT FROM target.installed THEN
            RAISE EXCEPTION 'invalid user unblock installation %', target.routine USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_user_unblock_enrollment_storage_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user unblock enrollment no longer attests its storage' USING ERRCODE='55000';
    END IF;
END
$reservation$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $reservation$
DECLARE
    before_reserve constant text := 'd214a5b9e8047fd6e6b4487b6354c77ff793f293f22022dd406fa5a01cbca7b6';
    after_reserve constant text := '7f55e485baffb6d69307dee09f4c1aa54cbeddccd3980d5e78b9ad423f221e84';
    before_enrollment constant text := '13c8b1d1e91a763f39d1123f9c141693e0da5c4e5237ce0c74b05885716de2bb';
    after_enrollment constant text := '33675067f6b8fecb096fb55af225885df42a47c0d1d5b79e24bfa757712a711a';
    target record;
    original text;
    definition text;
    attributes jsonb;
    replacement text;
    fragment text[];
    quote_tag text;
BEGIN
    IF NOT pg_catalog.pg_try_advisory_xact_lock(1262569283, 0) THEN
        RAISE EXCEPTION 'user unblock authority protocol is busy' USING ERRCODE='55P03';
    END IF;
    FOR target IN SELECT * FROM (VALUES
        (1, 'kaname._authority_user_unblock_effect_reserve_v1(uuid,text,text)'::regprocedure,
            before_reserve, after_reserve, 'plpgsql', 'v', 'void'::regtype,
            ARRAY['p_nonce','p_request','p_audit']::text[], ARRAY[
            ARRAY[$old$DECLARE
 held jsonb;u kaname.users%ROWTYPE;o kaname.operations%ROWTYPE;next_user jsonb;next_memberships jsonb;entry jsonb;journal jsonb:='[]'::jsonb;mirror_sync boolean;has_open_recovery_path boolean;membership_count bigint;
BEGIN$old$,
                  $new$DECLARE
 held jsonb;u kaname.users%ROWTYPE;o kaname.operations%ROWTYPE;next_user jsonb;next_memberships jsonb;entry jsonb;journal jsonb:='[]'::jsonb;mirror_sync boolean;has_open_recovery_path boolean;
BEGIN$new$],
            ARRAY[$old$ END IF;
 BEGIN
 -- Prehold the relation modes needed by effect writes and the deferred
 -- password FK. They allow other transactions to lock or write disjoint rows.
 LOCK TABLE ONLY kaname.users,ONLY kaname.memberships,ONLY kaname.operations,ONLY kaname.audit_outbox IN ROW EXCLUSIVE MODE NOWAIT;
 LOCK TABLE ONLY kaname.user_login_methods IN ROW SHARE MODE NOWAIT;
 SELECT row_data.* INTO u FROM ONLY kaname.users row_data WHERE row_data.id=held->>'target'$old$,
                  $new$ END IF;
 -- All additional effect waits precede the final clock. Exclusive mode is
 -- also enough to protect the absence of the exact audit identifier.
 LOCK TABLE ONLY kaname.users,ONLY kaname.memberships,ONLY kaname.operations,ONLY kaname.audit_outbox IN EXCLUSIVE MODE NOWAIT;
 LOCK TABLE ONLY kaname.user_login_methods IN SHARE MODE NOWAIT;
 -- Match authority_audit_id_guard_v2's namespace before the final clock.
 PERFORM pg_advisory_xact_lock(1262569298,hashtext(p_audit));
 SELECT row_data.* INTO u FROM ONLY kaname.users row_data WHERE row_data.id=held->>'target'$new$],
            ARRAY[$old$   AND encode(sha256(record_send(row_data)),'hex')=held#>>'{target_image,sha256}';
 IF NOT FOUND OR u.invite_status IS DISTINCT FROM held->>'status' THEN
  RAISE EXCEPTION 'user unblock target changed before effect reservation' USING ERRCODE='40001';$old$,
                  $new$   AND encode(sha256(record_send(row_data)),'hex')=held#>>'{target_image,sha256}';
 IF NOT FOUND OR u.invite_status IS DISTINCT FROM held->>'status' OR EXISTS(SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=p_audit) THEN
  RAISE EXCEPTION 'user unblock target changed before effect reservation' USING ERRCODE='40001';$new$],
            ARRAY[$old$   AND row_data.xmin::text=held#>>'{request_image,xmin}'
   AND encode(sha256(record_send(row_data)),'hex')=held#>>'{request_image,sha256}' FOR UPDATE NOWAIT;
 IF NOT FOUND THEN$old$,
                  $new$   AND row_data.xmin::text=held#>>'{request_image,xmin}'
   AND encode(sha256(record_send(row_data)),'hex')=held#>>'{request_image,sha256}' FOR UPDATE;
 IF NOT FOUND THEN$new$],
            ARRAY[$old$ IF NOT has_open_recovery_path THEN
  PERFORM FROM ONLY kaname.user_login_methods m WHERE m.user_id=u.id AND m.kind='password' FOR KEY SHARE NOWAIT;
  IF NOT FOUND THEN$old$,
                  $new$ IF NOT has_open_recovery_path THEN
  PERFORM FROM ONLY kaname.user_login_methods m WHERE m.user_id=u.id AND m.kind='password' FOR KEY SHARE;
  IF NOT FOUND THEN$new$],
            ARRAY[$old$      CASE WHEN NOT has_open_recovery_path THEN 'password' ELSE NULL END);
 mirror_sync:=EXISTS(SELECT FROM jsonb_array_elements(held->'membership_rows') e(value)
     WHERE e.value->>'home_sync'='true' AND e.value->>'account'=held->>'home');
 IF mirror_sync THEN
  -- The pinned mirror updates exactly this existing home row.
  PERFORM FROM ONLY kaname.memberships m WHERE m.user_id=u.id AND m.account_id=held->>'home'
     FOR NO KEY UPDATE NOWAIT;
  IF NOT FOUND THEN
   RAISE EXCEPTION 'user unblock membership frame changed' USING ERRCODE='40001';
  END IF;
 END IF;
 EXCEPTION WHEN lock_not_available THEN
  RAISE EXCEPTION 'user unblock reservation is busy'
    USING ERRCODE='55P03',CONSTRAINT='kaname_user_unblock_effect_busy_v1';
 END;
 SELECT coalesce(jsonb_agg(CASE WHEN snap.value->>'home_sync'='true'
          THEN to_jsonb(m)||jsonb_build_object('state','ACTIVE','invited_by',u.invited_by,'updated_at',transaction_timestamp())
          ELSE to_jsonb(m) END ORDER BY m.account_id COLLATE "C")
          FILTER (WHERE snap.value IS NOT NULL),'[]'::jsonb), count(*)
 INTO next_memberships,membership_count FROM ONLY kaname.memberships m
 LEFT JOIN LATERAL(SELECT e.value FROM jsonb_array_elements(held->'membership_rows') e(value)
     WHERE e.value->>'id'=m.id AND e.value->>'account'=m.account_id
       AND e.value->>'xmin'=m.xmin::text AND e.value->>'sha256'=encode(sha256(record_send(m)),'hex')
     LIMIT 1) snap ON true
 WHERE m.user_id=u.id;
 IF jsonb_array_length(next_memberships)<>jsonb_array_length(held->'membership_rows')
  OR membership_count<>jsonb_array_length(next_memberships) THEN
  RAISE EXCEPTION 'user unblock membership frame changed' USING ERRCODE='40001';$old$,
                  $new$      CASE WHEN NOT has_open_recovery_path THEN 'password' ELSE NULL END);
 SELECT coalesce(jsonb_agg(CASE WHEN snap.value->>'home_sync'='true'
          THEN to_jsonb(m)||jsonb_build_object('state','ACTIVE','invited_by',u.invited_by,'updated_at',transaction_timestamp())
          ELSE to_jsonb(m) END ORDER BY m.account_id COLLATE "C"),'[]'::jsonb)
 INTO next_memberships FROM ONLY kaname.memberships m
 JOIN LATERAL(SELECT e.value FROM jsonb_array_elements(held->'membership_rows') e(value)
     WHERE e.value->>'id'=m.id AND e.value->>'account'=m.account_id
       AND e.value->>'xmin'=m.xmin::text AND e.value->>'sha256'=encode(sha256(record_send(m)),'hex')) snap ON true
 WHERE m.user_id=u.id;
 IF jsonb_array_length(next_memberships)<>jsonb_array_length(held->'membership_rows')
  OR (SELECT count(*) FROM ONLY kaname.memberships m WHERE m.user_id=u.id)<>jsonb_array_length(next_memberships) THEN
  RAISE EXCEPTION 'user unblock membership frame changed' USING ERRCODE='40001';$new$],
            ARRAY[$old$
 -- Like a plain audit INSERT, acquire the relation mode before the keyed
 -- protection of the exact identifier. Read absence after taking the key.
 IF NOT pg_try_advisory_xact_lock(1262569298,hashtext(p_audit)) THEN
  RAISE EXCEPTION 'user unblock reservation is busy'
    USING ERRCODE='55P03',CONSTRAINT='kaname_user_unblock_effect_busy_v1';
 END IF;
 IF EXISTS(SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=p_audit) THEN
  RAISE EXCEPTION 'user unblock audit identifier already exists' USING ERRCODE='40001';
 END IF;
 IF u.invite_status='BLOCKED' THEN$old$,
                  $new$
 mirror_sync:=EXISTS(SELECT FROM jsonb_array_elements(held->'membership_rows') e(value)
     WHERE e.value->>'home_sync'='true' AND e.value->>'account'=held->>'home');
 IF u.invite_status='BLOCKED' THEN$new$]
        ]),
        (2, 'kaname._authority_user_unblock_enrollment_storage_v1()'::regprocedure,
            before_enrollment, after_enrollment, 'sql', 's', 'boolean'::regtype, NULL::text[],
            ARRAY[ARRAY[before_reserve, after_reserve]])
    ) AS edits(step, routine, expected, installed, language, volatility, returns_type, arg_names, fragments) ORDER BY step
    LOOP
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid), to_jsonb(p)-'prosrc'
          INTO original, definition, attributes
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
          JOIN pg_catalog.pg_language l ON l.oid=p.prolang
         WHERE p.oid=target.routine AND p.proowner=current_user::regrole
           AND n.nspname='kaname' AND n.nspowner=p.proowner
           AND p.prokind='f' AND NOT (p.prosecdef OR p.proisstrict OR p.proretset OR p.proleakproof)
           AND l.lanname::text=target.language AND p.provolatile::text=target.volatility
           AND p.prorettype=target.returns_type AND p.proargnames IS NOT DISTINCT FROM target.arg_names
           AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.pronargdefaults=0 AND p.provariadic=0
           AND p.proparallel='u' AND p.prosupport=0 AND p.procost=100 AND p.prorows=0
           AND p.probin IS NULL AND p.prosqlbody IS NULL
           AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
           AND NOT EXISTS (SELECT FROM pg_catalog.pg_proc sibling WHERE sibling.pronamespace=p.pronamespace
                           AND sibling.proname=p.proname AND sibling.oid<>p.oid)
           AND EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee=p.proowner AND a.grantor=p.proowner
                       AND a.privilege_type='EXECUTE')
           AND NOT EXISTS (SELECT FROM aclexplode(p.proacl) a WHERE a.grantee<>p.proowner);
        IF NOT FOUND OR encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM target.expected THEN
            RAISE EXCEPTION 'unexpected user unblock predecessor %', target.routine USING ERRCODE='55000';
        END IF;
        replacement := original;
        FOREACH fragment SLICE 1 IN ARRAY target.fragments LOOP
            replacement := replace(replacement, fragment[1], fragment[2]);
        END LOOP;
        IF encode(sha256(convert_to(replacement,'UTF8')),'hex') IS DISTINCT FROM target.installed THEN
            RAISE EXCEPTION 'invalid user unblock patch %', target.routine USING ERRCODE='55000';
        END IF;
        quote_tag := substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        IF quote_tag IS NULL OR strpos(definition,quote_tag||original||quote_tag)=0 THEN
            RAISE EXCEPTION 'unexpected user unblock definition %', target.routine USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,quote_tag||original||quote_tag,quote_literal(replacement));
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=target.routine AND to_jsonb(p)-'prosrc'=attributes)
           IS DISTINCT FROM target.installed THEN
            RAISE EXCEPTION 'invalid user unblock installation %', target.routine USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_user_unblock_enrollment_storage_v1() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'user unblock enrollment no longer attests its storage' USING ERRCODE='55000';
    END IF;
END
$reservation$;
-- +goose StatementEnd
