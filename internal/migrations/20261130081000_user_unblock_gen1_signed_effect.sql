-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
SET LOCAL check_function_bodies = on;

-- The enrolled LOGIN owns the signed invocation. The migration owner owns
-- both private frames and all durable effects.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_unblock_gen1_request_frame_v1(p_final boolean) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $request$
DECLARE
 proof jsonb; held record; seat oid;
 storage oid:=to_regclass('pg_temp.kaname_user_unblock_gen1_request');
 owner_oid oid:=current_user::regrole;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 seat:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
 IF seat IS NULL OR seat=owner_oid OR p_final IS NULL OR pg_trigger_depth()<>0
   OR current_setting('transaction_isolation')<>'read committed'
   OR current_setting('session_replication_role')<>'origin'
   OR NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=storage AND c.relowner=owner_oid
     AND c.relnamespace=pg_my_temp_schema() AND c.relkind='r' AND c.relpersistence='t'
     AND NOT(c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition)
     AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN(i.inhrelid,i.inhparent))
     AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>owner_oid)
     AND NOT EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attacl IS NOT NULL)) THEN
  RAISE EXCEPTION 'user unblock requires its private enrolled request' USING ERRCODE='42501';
 END IF;

 proof:=kaname.authority_protocol_attestation();
 SELECT e.* INTO STRICT held FROM ONLY pg_temp.kaname_user_unblock_gen1_request e WHERE e.singleton;
 IF (proof->>'kind',proof->>'mode',proof->>'writer_contract',proof->>'purpose') IS DISTINCT FROM ('identity','global','1','participant')
   OR (proof->>'protocol',proof->>'consumer_abi',proof->>'consumer_profile') IS DISTINCT FROM ('1','2','full')
   OR (proof->>'consumer_finalized')::boolean IS DISTINCT FROM p_final
   OR (proof->>'backend')::integer IS DISTINCT FROM pg_backend_pid()
   OR (proof->>'transaction_id')::xid8 IS DISTINCT FROM pg_current_xact_id_if_assigned()
   OR (proof->>'invoker_oid')::oid IS DISTINCT FROM seat
   OR proof->>'nonce' IS NULL OR (proof->>'decision_at') IS NULL
   OR held.identity->>'consumer_finalized' IS DISTINCT FROM 'false'
   OR (NOT p_final AND held.identity IS DISTINCT FROM proof)
   OR (p_final AND (held.identity-ARRAY['decision_at','consumer_finalized']
        IS DISTINCT FROM proof-ARRAY['decision_at','consumer_finalized']
       OR ((held.identity->>'decision_at')::timestamptz<(proof->>'decision_at')::timestamptz) IS DISTINCT FROM true))
   OR kaname.authority_role_actor_pair_ready_v1(held.runtime,held.runtime_name) IS DISTINCT FROM true
   OR NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
     CROSS JOIN ONLY kaname.authority_semantic_identity a
     WHERE c.singleton AND a.singleton AND (c.required_contract,c.staged_contract)=(1,1) AND a.phase=held.phase)
   OR kaname._authority_user_unblock_enrollment_profile_v1(proof->>'model_id',proof->>'catalog_id',proof->>'projector_version',0,'') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'user unblock enrolled request proof differs' USING ERRCODE='42501';
 END IF;
 RETURN jsonb_build_object('proof',proof,'identity',held.identity,'request',held.request,
     'actor_type',held.actor_type,'actor',held.actor,'target',held.target,'status',held.status,'home',held.home,
     'pending_xmin',held.pending_version::text,'pending_digest',encode(held.pending_image,'hex'));
END;
$request$;

CREATE FUNCTION kaname._authority_user_unblock_gen1_effect_frame_v1(p_nonce uuid,p_final boolean) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $effect$
DECLARE
 entry jsonb; proof jsonb; held jsonb; owner_oid oid:=current_user::regrole;
 storage oid:=to_regclass('pg_temp.kaname_user_unblock_pending');
BEGIN
 entry:=kaname._authority_user_unblock_gen1_request_frame_v1(p_final);
 proof:=entry->'proof';
 IF p_nonce IS DISTINCT FROM (proof->>'nonce')::uuid
   OR NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=storage AND c.relowner=owner_oid
     AND c.relnamespace=pg_my_temp_schema() AND c.relkind='r' AND c.relpersistence='t'
     AND NOT(c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition)
     AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN(i.inhrelid,i.inhparent))
     AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>owner_oid)
     AND NOT EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attacl IS NOT NULL)) THEN
  RAISE EXCEPTION 'user unblock requires its private held effect frame' USING ERRCODE='42501';
 END IF;
 SELECT p.evidence INTO held FROM ONLY pg_temp.kaname_user_unblock_pending p
 WHERE (p.nonce,p.backend,p.transaction_id,p.invoker)=(p_nonce,pg_backend_pid(),pg_current_xact_id_if_assigned(),owner_oid)
   AND p.revision=0 AND p.digest='' AND p.identity=entry->'identity'
   AND (p.evidence->>'request',p.evidence->>'actor_type',p.evidence->>'actor',p.evidence->>'target',p.evidence->>'home',p.evidence->>'status',
        p.evidence#>>'{request_image,xmin}',p.evidence#>>'{request_image,sha256}')=
       (entry->>'request',entry->>'actor_type',entry->>'actor',entry->>'target',entry->>'home',entry->>'status',
        entry->>'pending_xmin',entry->>'pending_digest')
   AND p.evidence->>'status' IN ('BLOCKED','ACTIVE');
 IF NOT FOUND THEN
  RAISE EXCEPTION 'user unblock effect differs from the enrolled held request' USING ERRCODE='42501';
 END IF;
 RETURN held||jsonb_build_object('decision_at',proof->>'decision_at');
END;
$effect$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.authority_user_unblock_gen1_hold_v1()
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $hold$
DECLARE entry jsonb; scope jsonb; cutoff timestamptz; nonce uuid; home text; pending_home boolean;
BEGIN
 entry:=kaname._authority_user_unblock_gen1_held_frame_v1();
 nonce:=(entry#>>'{proof,nonce}')::uuid;
 scope:=kaname._authority_user_unblock_prepare_v1(entry->>'request',entry->>'actor_type',entry->>'actor',entry->>'target',nonce,0,'');
 IF (scope->>'status',scope->>'home',scope#>>'{request_image,xmin}',scope#>>'{request_image,sha256}')
    IS DISTINCT FROM (entry->>'status',entry->>'home',entry->>'pending_xmin',entry->>'pending_digest') THEN
  RAISE EXCEPTION 'user unblock source scope does not match its pending image' USING ERRCODE='42501';
 END IF;

 IF scope->>'status'='BLOCKED' THEN
  SELECT s.scope_evidence,s.cutoff INTO STRICT scope,cutoff
   FROM kaname._authority_user_unblock_hold_sources_v1(nonce,entry->>'target',
       entry#>>'{proof,model_id}',entry#>>'{proof,catalog_id}',entry#>>'{proof,projector_version}') s;
 ELSIF scope->>'status'='ACTIVE' THEN
  cutoff:=transaction_timestamp();
  LOCK TABLE ONLY kaname.clusters,ONLY kaname.cluster_admin_grants,ONLY kaname.service_accounts IN SHARE MODE;
  home:=scope->>'home';
  IF EXISTS(SELECT FROM jsonb_array_elements(scope->'membership_rows') m
     WHERE m->>'home_sync'='true' AND (nullif(home,'') IS NULL OR m->>'account' IS DISTINCT FROM home
       OR m->>'state' NOT IN ('ACTIVE','PENDING'))) THEN
   RAISE EXCEPTION 'user unblock active membership frontier is unconfirmed' USING ERRCODE='42501';
  END IF;
  SELECT EXISTS(SELECT FROM jsonb_array_elements(scope->'membership_rows') m
       WHERE m->>'account'=home AND m->>'home_sync'='true' AND m->>'state'='PENDING')
     AND NOT EXISTS(SELECT FROM jsonb_array_elements(scope->'account_rows') a WHERE a->>'id'=home AND a->>'owns'='true')
  INTO pending_home;
  IF pending_home THEN
   LOCK TABLE ONLY kaname.access_bindings,ONLY kaname.access_binding_subjects IN SHARE MODE;
  END IF;
 ELSE
  RAISE EXCEPTION 'user unblock source status is unconfirmed' USING ERRCODE='42501';
 END IF;

 LOCK TABLE kaname.resource_scope_edge IN ACCESS SHARE MODE;
 IF kaname._authority_metadata_access_label_frontier_storage_v1() IS DISTINCT FROM true
   OR NOT EXISTS(SELECT FROM pg_class v WHERE v.oid='kaname.resource_scope_edge'::regclass
       AND v.relowner=current_user::regrole AND v.relpersistence='p' AND v.reloptions IS NULL) THEN
  RAISE EXCEPTION 'user unblock native scope frontier differs' USING ERRCODE='55000';
 END IF;
 RETURN jsonb_build_object('scope',scope,'cutoff',cutoff);
END;
$hold$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_unblock_gen1_reserve_v1(p_audit text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $reserve$
DECLARE entry jsonb;
BEGIN
 entry:=kaname._authority_user_unblock_gen1_request_frame_v1(false);
 PERFORM kaname._authority_user_unblock_effect_reserve_v1((entry#>>'{proof,nonce}')::uuid,entry->>'request',p_audit);
END;
$reserve$;

CREATE FUNCTION kaname.authority_user_unblock_gen1_apply_source_v1(
 p_target text,p_actor_type text,p_actor_id text,p_scope_kind text,p_scope_id text,p_definition uuid,
 p_at timestamptz,p_binding text,p_recipient_type text,p_recipient_id text,p_rule_fp text,p_role text,
 p_binding_xmin text,p_binding_ctid text,p_role_xmin text,p_role_ctid text,p_rows integer,p_reads integer,
 p_wanted_binding text,p_wanted_role text,p_wanted_origin text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $source$
BEGIN
 -- The private source core binds the coordinates to the final signed request.
 RETURN kaname._authority_user_unblock_apply_source_v1(
    p_target,p_actor_type,p_actor_id,p_scope_kind,p_scope_id,p_definition,p_at,p_binding,p_recipient_type,p_recipient_id,
    p_rule_fp,p_role,p_binding_xmin,p_binding_ctid,p_role_xmin,p_role_ctid,p_rows,p_reads,p_wanted_binding,p_wanted_role,p_wanted_origin);
END;
$source$;

CREATE FUNCTION kaname.authority_user_unblock_gen1_execute_v1(p_response bytea) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $execute$
DECLARE entry jsonb; applied_at timestamptz; response bytea;
BEGIN
 entry:=kaname._authority_user_unblock_gen1_request_frame_v1(true);
 applied_at:=(entry#>>'{proof,decision_at}')::timestamptz;
 response:=kaname._authority_user_unblock_effect_v1((entry#>>'{proof,nonce}')::uuid,entry->>'request',applied_at,p_response);
 IF response IS DISTINCT FROM p_response THEN
  RAISE EXCEPTION 'user unblock response differs from its terminal operation' USING ERRCODE='40001';
 END IF;
 RETURN applied_at;
END;
$execute$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_unblock_gen1_effect_ports_v1() RETURNS regprocedure[]
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $ports$
 SELECT ARRAY[
   'kaname.authority_user_unblock_gen1_reserve_v1(text)'::regprocedure,
   'kaname.authority_user_unblock_gen1_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)'::regprocedure,
   'kaname.authority_user_unblock_gen1_execute_v1(bytea)'::regprocedure,
   to_regprocedure('kaname.authority_user_unblock_gen1_effects_ready_v1(oid,text,text,text,text)')]
$ports$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_unblock_gen1_effects_ready_v1(p_runtime oid,p_runtime_name text,p_model text,
    p_catalog text,p_projector text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE seat oid:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
BEGIN
 RETURN seat IS NOT NULL AND NOT pg_is_in_recovery()
   AND NOT has_function_privilege(seat,
        'kaname.authority_protocol_enter_full_v2(text,text[],jsonb,text,text,text,text,text,jsonb)'::regprocedure,'EXECUTE')
   AND kaname.authority_user_unblock_closed_ready_v1(p_runtime,p_runtime_name,p_model,p_catalog,p_projector,0,'') IS TRUE
   AND EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c WHERE c.singleton AND (c.required_contract,c.staged_contract)=(1,1))
   AND NOT EXISTS(SELECT FROM unnest(kaname._authority_user_unblock_gen1_effect_ports_v1()||ARRAY[
       'kaname.authority_user_unblock_gen1_prepare_v1(text,text,text,text,text,text,text,jsonb,oid,text)'::regprocedure,
       'kaname.authority_user_unblock_gen1_hold_v1()'::regprocedure,
       'kaname.authority_user_unblock_gen1_readback_v1(text,text,text,text)'::regprocedure
     ]) a(fn)
     LEFT JOIN pg_proc f ON f.oid=a.fn
     WHERE f.oid IS NULL OR f.proowner<>current_user::regrole OR NOT f.prosecdef
       OR NOT has_function_privilege(seat,f.oid,'EXECUTE') OR has_function_privilege(p_runtime,f.oid,'EXECUTE')
       OR EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) acl WHERE acl.grantee<>f.proowner
         AND (acl.grantee<>seat OR acl.grantor<>f.proowner OR acl.privilege_type<>'EXECUTE' OR acl.is_grantable)))
   AND NOT EXISTS(SELECT FROM pg_proc f
     WHERE f.pronamespace='kaname'::regnamespace AND (starts_with(f.proname::text,'_authority_user_unblock_')
        OR f.proname IN ('authority_user_unblock_closed_enroll_v1','authority_user_unblock_gen1_install_v1',
            'authority_user_unblock_gen1_sources_install_v1','authority_user_unblock_gen1_effects_install_v1'))
       AND (f.proowner<>current_user::regrole OR has_function_privilege(seat,f.oid,'EXECUTE')
         OR has_function_privilege(p_runtime,f.oid,'EXECUTE')
         OR EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) acl WHERE acl.grantee<>f.proowner)));
END;
$ready$;

CREATE FUNCTION kaname.authority_user_unblock_gen1_effects_install_v1(p_runtime regrole,p_seat regrole,
    p_model text,p_catalog text,p_projector text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE fn regprocedure; item record; seat_name name;
BEGIN
 -- Reuse the enrolled pair. Reconfiguring that pair also revokes its other
 -- adjunct grants, which this command has no reason to touch.
 PERFORM kaname.authority_user_unblock_gen1_sources_install_v1(p_runtime,p_seat,p_model,p_catalog,p_projector);
 SELECT e.role_name INTO STRICT seat_name FROM ONLY kaname.authority_role_actor_login e
   WHERE e.singleton AND (e.runtime_oid,e.role_oid)=(p_runtime::oid,p_seat::oid);
 FOREACH fn IN ARRAY kaname._authority_user_unblock_gen1_effect_ports_v1() LOOP
  FOR item IN SELECT a.grantee,r.rolname FROM pg_proc f
    CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
    LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE f.oid=fn AND a.grantee<>f.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
      CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
  END LOOP;
  EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,seat_name);
 END LOOP;
END;
$install$;
-- +goose StatementEnd

-- The new functions inherit no PUBLIC or named default privileges.
-- +goose StatementBegin
DO $custody$
DECLARE item record;
BEGIN
 FOR item IN SELECT f.oid::regprocedure AS fn,a.grantee,r.rolname FROM pg_proc f
   CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
   LEFT JOIN pg_roles r ON r.oid=a.grantee
   WHERE f.oid=ANY(kaname._authority_user_unblock_gen1_effect_ports_v1()||ARRAY[
     'kaname._authority_user_unblock_gen1_request_frame_v1(boolean)'::regprocedure,
     'kaname._authority_user_unblock_gen1_effect_frame_v1(uuid,boolean)'::regprocedure,
     'kaname._authority_user_unblock_gen1_effect_ports_v1()'::regprocedure,
     'kaname.authority_user_unblock_gen1_effects_install_v1(regrole,regrole,text,text,text)'::regprocedure])
     AND a.grantee<>f.proowner LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',item.fn,
      CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
 END LOOP;
END;
$custody$;
-- +goose StatementEnd

-- The two private entry guards select the signed Gen1 frame for a definer
-- invocation. All source calculations and effect writes keep their existing bodies.
-- +goose StatementBegin
DO $extend_owner_effect$
DECLARE item record; edit text[]; fn regprocedure; original text; changed text; definition text; marker text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('_authority_user_unblock_effect_frame_v1(uuid,boolean)',
  'ae33c442e8aa3ce7af111f3f900fac86cb7452354840af9cc9c22a05880c4c88','1bb56f1004128d21875071879856f4b0ab32b2d7257c68ef4452557fbf29b67e', ARRAY[
  ARRAY[$from$ pending_oid:=to_regclass('pg_temp.kaname_user_unblock_pending');$from$,$to$ IF current_user IS DISTINCT FROM session_user THEN
  RETURN kaname._authority_user_unblock_gen1_effect_frame_v1(p_nonce,p_final);
 END IF;
 pending_oid:=to_regclass('pg_temp.kaname_user_unblock_pending');$to$]
 ]),
 ('_authority_user_unblock_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)',
  '5e29842fe53ca5a57fc93ff1465d58a16a2749091f685868a4a2480f1ac4fe18','2c4b6d4ded98ff51f21030f55ca427cab648a9e172461bc4f84332f397b0aa8d', ARRAY[
  ARRAY[$from$verdict jsonb;used_rows integer;$from$,$to$verdict jsonb;held jsonb;used_rows integer;$to$],
  ARRAY[$from$ IF current_user IS DISTINCT FROM session_user OR pg_trigger_depth()<>0$from$,$to$ IF pg_trigger_depth()<>0$to$],
  ARRAY[$from$OR proof->>'invoker_oid' IS DISTINCT FROM owner_oid::text$from$,$to$OR proof->>'invoker_oid' IS DISTINCT FROM session_user::regrole::oid::text$to$],
  ARRAY[$from$ -- The separate owner hold must already have stabilized all mutable inputs of$from$,$to$ IF current_user IS DISTINCT FROM session_user THEN
  held:=kaname._authority_user_unblock_gen1_effect_frame_v1((proof->>'nonce')::uuid,true);
  IF NOT (held ? 'effect') OR (p_target,p_actor_type,p_actor_id,p_at) IS DISTINCT FROM
     (held->>'target',held->>'actor_type',held->>'actor',(held->>'decision_at')::timestamptz) THEN
   RAISE EXCEPTION 'user unblock apply source differs from its signed effect reservation' USING ERRCODE='42501';
  END IF;
 END IF;

 -- The separate owner hold must already have stabilized all mutable inputs of$to$]
 ]),
 ('_authority_user_unblock_enrollment_storage_v1()',
  '266aa9b88ffacbf47b6f7c923adb5ddc1e75045420fca5953f5ea7472c426b52','abdd2cce8b7b7f3194e09d2f004999f4dbd49da84a686264709cb9b47b8d4b95', ARRAY[
  ARRAY[$from$ae33c442e8aa3ce7af111f3f900fac86cb7452354840af9cc9c22a05880c4c88$from$,$to$1bb56f1004128d21875071879856f4b0ab32b2d7257c68ef4452557fbf29b67e$to$],
  ARRAY[$from$5e29842fe53ca5a57fc93ff1465d58a16a2749091f685868a4a2480f1ac4fe18$from$,$to$2c4b6d4ded98ff51f21030f55ca427cab648a9e172461bc4f84332f397b0aa8d$to$]
 ])
 ) x(signature,before_digest,after_digest,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
    FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_digest
    OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'user unblock owner effect predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  changed:=original;
  FOREACH edit SLICE 1 IN ARRAY item.edits LOOP
   IF octet_length(changed)-octet_length(replace(changed,edit[1],''))<>octet_length(edit[1]) THEN
    RAISE EXCEPTION 'user unblock owner effect replacement differs: %',item.signature USING ERRCODE='55000';
   END IF;
   changed:=replace(changed,edit[1],edit[2]);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
    OR encode(sha256(convert_to(changed,'UTF8')),'hex') IS DISTINCT FROM item.after_digest THEN
   RAISE EXCEPTION 'user unblock owner effect replacement body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(changed));
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p WHERE p.oid=fn)
     IS DISTINCT FROM item.after_digest THEN
   RAISE EXCEPTION 'user unblock owner effect installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_user_unblock_enrollment_storage_v1() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'user unblock owner effect storage differs' USING ERRCODE='55000';
 END IF;
END;
$extend_owner_effect$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $restore_owner_effect$
DECLARE item record; edit text[]; fn regprocedure; original text; changed text; definition text; marker text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('_authority_user_unblock_effect_frame_v1(uuid,boolean)',
  '1bb56f1004128d21875071879856f4b0ab32b2d7257c68ef4452557fbf29b67e','ae33c442e8aa3ce7af111f3f900fac86cb7452354840af9cc9c22a05880c4c88', ARRAY[
  ARRAY[$from$ IF current_user IS DISTINCT FROM session_user THEN
  RETURN kaname._authority_user_unblock_gen1_effect_frame_v1(p_nonce,p_final);
 END IF;
 pending_oid:=to_regclass('pg_temp.kaname_user_unblock_pending');$from$,$to$ pending_oid:=to_regclass('pg_temp.kaname_user_unblock_pending');$to$]
 ]),
 ('_authority_user_unblock_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)',
  '2c4b6d4ded98ff51f21030f55ca427cab648a9e172461bc4f84332f397b0aa8d','5e29842fe53ca5a57fc93ff1465d58a16a2749091f685868a4a2480f1ac4fe18', ARRAY[
  ARRAY[$from$verdict jsonb;held jsonb;used_rows integer;$from$,$to$verdict jsonb;used_rows integer;$to$],
  ARRAY[$from$ IF pg_trigger_depth()<>0$from$,$to$ IF current_user IS DISTINCT FROM session_user OR pg_trigger_depth()<>0$to$],
  ARRAY[$from$OR proof->>'invoker_oid' IS DISTINCT FROM session_user::regrole::oid::text$from$,$to$OR proof->>'invoker_oid' IS DISTINCT FROM owner_oid::text$to$],
  ARRAY[$from$ IF current_user IS DISTINCT FROM session_user THEN
  held:=kaname._authority_user_unblock_gen1_effect_frame_v1((proof->>'nonce')::uuid,true);
  IF NOT (held ? 'effect') OR (p_target,p_actor_type,p_actor_id,p_at) IS DISTINCT FROM
     (held->>'target',held->>'actor_type',held->>'actor',(held->>'decision_at')::timestamptz) THEN
   RAISE EXCEPTION 'user unblock apply source differs from its signed effect reservation' USING ERRCODE='42501';
  END IF;
 END IF;

 -- The separate owner hold must already have stabilized all mutable inputs of$from$,$to$ -- The separate owner hold must already have stabilized all mutable inputs of$to$]
 ]),
 ('_authority_user_unblock_enrollment_storage_v1()',
  'abdd2cce8b7b7f3194e09d2f004999f4dbd49da84a686264709cb9b47b8d4b95','266aa9b88ffacbf47b6f7c923adb5ddc1e75045420fca5953f5ea7472c426b52', ARRAY[
  ARRAY[$from$1bb56f1004128d21875071879856f4b0ab32b2d7257c68ef4452557fbf29b67e$from$,$to$ae33c442e8aa3ce7af111f3f900fac86cb7452354840af9cc9c22a05880c4c88$to$],
  ARRAY[$from$2c4b6d4ded98ff51f21030f55ca427cab648a9e172461bc4f84332f397b0aa8d$from$,$to$5e29842fe53ca5a57fc93ff1465d58a16a2749091f685868a4a2480f1ac4fe18$to$]
 ])
 ) x(signature,before_digest,after_digest,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
    FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_digest
    OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'user unblock owner effect predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  changed:=original;
  FOREACH edit SLICE 1 IN ARRAY item.edits LOOP
   IF octet_length(changed)-octet_length(replace(changed,edit[1],''))<>octet_length(edit[1]) THEN
    RAISE EXCEPTION 'user unblock owner effect replacement differs: %',item.signature USING ERRCODE='55000';
   END IF;
   changed:=replace(changed,edit[1],edit[2]);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
    OR encode(sha256(convert_to(changed,'UTF8')),'hex') IS DISTINCT FROM item.after_digest THEN
   RAISE EXCEPTION 'user unblock owner effect replacement body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(changed));
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p WHERE p.oid=fn)
     IS DISTINCT FROM item.after_digest THEN
   RAISE EXCEPTION 'user unblock owner effect installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_user_unblock_enrollment_storage_v1() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'user unblock owner effect storage differs' USING ERRCODE='55000';
 END IF;
END;
$restore_owner_effect$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.authority_user_unblock_gen1_hold_v1()
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $hold$
DECLARE entry jsonb; scope jsonb; cutoff timestamptz; nonce uuid;
BEGIN
 entry:=kaname._authority_user_unblock_gen1_held_frame_v1();
 nonce:=(entry#>>'{proof,nonce}')::uuid;
 scope:=kaname._authority_user_unblock_prepare_v1(entry->>'request',entry->>'actor_type',entry->>'actor',entry->>'target',nonce,0,'');
 IF (scope->>'status',scope->>'home',scope#>>'{request_image,xmin}',scope#>>'{request_image,sha256}')
    IS DISTINCT FROM (entry->>'status',entry->>'home',entry->>'pending_xmin',entry->>'pending_digest') THEN
  RAISE EXCEPTION 'user unblock source scope does not match its pending image' USING ERRCODE='42501';
 END IF;
 IF scope->>'status'='BLOCKED' THEN
  SELECT s.scope_evidence,s.cutoff INTO STRICT scope,cutoff
   FROM kaname._authority_user_unblock_hold_sources_v1(nonce,entry->>'target',
       entry#>>'{proof,model_id}',entry#>>'{proof,catalog_id}',entry#>>'{proof,projector_version}') s;
 ELSE
  cutoff:=transaction_timestamp();
 END IF;
 RETURN jsonb_build_object('scope',scope,'cutoff',cutoff);
END;
$hold$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_user_unblock_gen1_effects_install_v1(regrole,regrole,text,text,text);
DROP FUNCTION kaname.authority_user_unblock_gen1_effects_ready_v1(oid,text,text,text,text);
DROP FUNCTION kaname._authority_user_unblock_gen1_effect_ports_v1();
DROP FUNCTION kaname.authority_user_unblock_gen1_execute_v1(bytea);
DROP FUNCTION kaname.authority_user_unblock_gen1_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text);
DROP FUNCTION kaname.authority_user_unblock_gen1_reserve_v1(text);
DROP FUNCTION kaname._authority_user_unblock_gen1_effect_frame_v1(uuid,boolean);
DROP FUNCTION kaname._authority_user_unblock_gen1_request_frame_v1(boolean);
