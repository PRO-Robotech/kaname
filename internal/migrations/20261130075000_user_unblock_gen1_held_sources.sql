-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- Reuse the private owner census for the one enrolled route. The role LOGIN
-- can request the census only for the identities and pending row it already
-- holds in its signed Gen1 transaction. None of the core functions is granted.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_unblock_gen1_held_frame_v1()
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $frame$
DECLARE proof jsonb; storage oid; held record; seat oid;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 storage:=to_regclass('pg_temp.kaname_user_unblock_gen1_request');
 seat:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
 IF seat IS NULL OR current_user=session_user OR pg_trigger_depth()<>0
   OR current_setting('transaction_isolation')<>'read committed'
   OR current_setting('session_replication_role')<>'origin'
   OR NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=storage AND c.relowner=current_user::regrole
     AND c.relnamespace=pg_my_temp_schema() AND c.relkind='r' AND c.relpersistence='t'
     AND NOT(c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition)
     AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN(i.inhrelid,i.inhparent))
     AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
     AND NOT EXISTS(SELECT FROM pg_attribute x WHERE x.attrelid=c.oid AND x.attacl IS NOT NULL)) THEN
  RAISE EXCEPTION 'user unblock requires its private enrolled source frame' USING ERRCODE='42501';
 END IF;
 proof:=kaname.authority_protocol_attestation();
 SELECT e.* INTO STRICT held FROM ONLY pg_temp.kaname_user_unblock_gen1_request e WHERE e.singleton;
 IF held.identity IS DISTINCT FROM proof
   OR (proof->>'kind',proof->>'mode',proof->>'writer_contract',proof->>'purpose') IS DISTINCT FROM ('identity','global','1','participant')
   OR (proof->>'protocol',proof->>'consumer_abi',proof->>'consumer_profile',proof->>'consumer_finalized') IS DISTINCT FROM ('1','2','full','false')
   OR (proof->>'backend')::integer IS DISTINCT FROM pg_backend_pid()
   OR (proof->>'transaction_id')::xid8 IS DISTINCT FROM pg_current_xact_id_if_assigned()
   OR (proof->>'invoker_oid')::oid IS DISTINCT FROM seat OR nullif(proof->>'nonce','') IS NULL
   OR kaname.authority_role_actor_pair_ready_v1(held.runtime,held.runtime_name) IS DISTINCT FROM true
   OR kaname._authority_user_unblock_enrollment_profile_v1(proof->>'model_id',proof->>'catalog_id',proof->>'projector_version',0,'') IS DISTINCT FROM true
   OR NOT EXISTS(SELECT FROM ONLY kaname.authority_semantic_identity a WHERE a.singleton AND a.phase=held.phase) THEN
  RAISE EXCEPTION 'user unblock enrolled source proof differs' USING ERRCODE='42501';
 END IF;
 RETURN jsonb_build_object('request',held.request,'actor_type',held.actor_type,'actor',held.actor,
     'target',held.target,'home',held.home,'status',held.status,'proof',proof,
     'pending_xmin',held.pending_version::text,'pending_digest',encode(held.pending_image,'hex'));
END;
$frame$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_unblock_gen1_hold_v1()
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

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_unblock_gen1_sources_install_v1(p_runtime regrole,p_seat regrole,
    p_model text,p_catalog text,p_projector text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE grantee record; seat_name name;
 fn regprocedure:='kaname.authority_user_unblock_gen1_hold_v1()'::regprocedure;
BEGIN
 PERFORM kaname.authority_user_unblock_gen1_install_v1(p_runtime,p_seat,p_model,p_catalog,p_projector);
 SELECT e.role_name INTO STRICT seat_name FROM ONLY kaname.authority_role_actor_login e
   WHERE e.singleton AND (e.runtime_oid,e.role_oid)=(p_runtime::oid,p_seat::oid);
 FOR grantee IN SELECT a.grantee,r.rolname FROM pg_proc f
   CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
   LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE f.oid=fn AND a.grantee<>f.proowner LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
    CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
 END LOOP;
 EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,seat_name);
END;
$install$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $custody$
DECLARE item record;
BEGIN
 FOR item IN SELECT f.oid::regprocedure AS fn,a.grantee,r.rolname FROM pg_proc f
   CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
   LEFT JOIN pg_roles r ON r.oid=a.grantee
   WHERE f.pronamespace='kaname'::regnamespace AND f.proname IN('_authority_user_unblock_gen1_held_frame_v1',
      'authority_user_unblock_gen1_hold_v1','authority_user_unblock_gen1_sources_install_v1') AND a.grantee<>f.proowner LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',item.fn,
      CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
 END LOOP;
END;
$custody$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $extend_owner_sources$
DECLARE item record; edit text[]; fn regprocedure; original text; body text; definition text; marker text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('_authority_user_unblock_prepare_v1(text,text,text,text,uuid,bigint,text)',
  '97ad353bcee16ba0f981aaf32e6b658955b91c95729b98d159cfe81fb70f9e09','92242bddb775cd164e4475f19776d067312b9a1c6786c38d691a2b90eb104a9d', ARRAY[
  ARRAY[$from$IF current_user IS DISTINCT FROM session_user OR pg_trigger_depth()<>0$from$,$to$IF pg_trigger_depth()<>0$to$],
  ARRAY[$from$proof->>'invoker_oid' IS DISTINCT FROM owner_oid::text$from$,$to$proof->>'invoker_oid' IS DISTINCT FROM session_user::regrole::oid::text$to$],
  ARRAY[$from$    SELECT jsonb_build_object('xmin',o.xmin::text,$from$,$to$    IF current_user IS DISTINCT FROM session_user THEN
        IF jsonb_build_array(p_request,p_actor_type,p_actor,p_target) IS DISTINCT FROM
           (SELECT jsonb_build_array(f.entry->>'request',f.entry->>'actor_type',f.entry->>'actor',f.entry->>'target')
               FROM kaname._authority_user_unblock_gen1_held_frame_v1() AS f(entry)) THEN
            RAISE EXCEPTION 'user unblock preparation differs from its enrolled request' USING ERRCODE='42501';
        END IF;
    END IF;

    SELECT jsonb_build_object('xmin',o.xmin::text,$to$]
 ]),
 ('_authority_user_unblock_hold_sources_v1(uuid,text,text,text,text)',
  'a26e1e0e455ea99a70dc9e12280168bf197c47feb170f91007862f5223fcabb7','fa68291ed80bc7580d91f38541b3b9393d743769f6ad7724fbfc9bd2291eafbf', ARRAY[
  ARRAY[$from$IF current_user IS DISTINCT FROM session_user OR pg_trigger_depth()<>0$from$,$to$IF pg_trigger_depth()<>0$to$],
  ARRAY[$from$    SELECT p.evidence INTO scope_evidence FROM ONLY$from$,$to$    IF current_user IS DISTINCT FROM session_user THEN
        IF (kaname._authority_user_unblock_gen1_held_frame_v1()->>'target') IS DISTINCT FROM p_target THEN
            RAISE EXCEPTION 'user unblock source hold differs from its enrolled target' USING ERRCODE='42501';
        END IF;
    END IF;
    SELECT p.evidence INTO scope_evidence FROM ONLY$to$]
 ]),
 ('_authority_user_unblock_enrollment_storage_v1()',
  '3dc24252ed58e887d93d2eb045d887dd19edf132d57ab6f7d08d5060fc6f465d','266aa9b88ffacbf47b6f7c923adb5ddc1e75045420fca5953f5ea7472c426b52', ARRAY[
  ARRAY[$from$97ad353bcee16ba0f981aaf32e6b658955b91c95729b98d159cfe81fb70f9e09$from$,$to$92242bddb775cd164e4475f19776d067312b9a1c6786c38d691a2b90eb104a9d$to$],
  ARRAY[$from$a26e1e0e455ea99a70dc9e12280168bf197c47feb170f91007862f5223fcabb7$from$,$to$fa68291ed80bc7580d91f38541b3b9393d743769f6ad7724fbfc9bd2291eafbf$to$]
 ])
 ) x(signature,before_digest,after_digest,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
    FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_digest
    OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'user unblock owner predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOREACH edit SLICE 1 IN ARRAY item.edits LOOP
   IF octet_length(body)-octet_length(replace(body,edit[1],''))<>octet_length(edit[1]) THEN
    RAISE EXCEPTION 'user unblock owner replacement differs: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,edit[1],edit[2]);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
    OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_digest THEN
   RAISE EXCEPTION 'user unblock owner replacement body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(body));
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p WHERE p.oid=fn)
     IS DISTINCT FROM item.after_digest THEN
   RAISE EXCEPTION 'user unblock owner installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_user_unblock_enrollment_storage_v1() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'user unblock owner source closure differs' USING ERRCODE='55000';
 END IF;
END;
$extend_owner_sources$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $restore_owner_sources$
DECLARE item record; edit text[]; fn regprocedure; original text; body text; definition text; marker text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
 ('_authority_user_unblock_prepare_v1(text,text,text,text,uuid,bigint,text)',
  '92242bddb775cd164e4475f19776d067312b9a1c6786c38d691a2b90eb104a9d','97ad353bcee16ba0f981aaf32e6b658955b91c95729b98d159cfe81fb70f9e09', ARRAY[
  ARRAY[$from$    IF current_user IS DISTINCT FROM session_user THEN
        IF jsonb_build_array(p_request,p_actor_type,p_actor,p_target) IS DISTINCT FROM
           (SELECT jsonb_build_array(f.entry->>'request',f.entry->>'actor_type',f.entry->>'actor',f.entry->>'target')
               FROM kaname._authority_user_unblock_gen1_held_frame_v1() AS f(entry)) THEN
            RAISE EXCEPTION 'user unblock preparation differs from its enrolled request' USING ERRCODE='42501';
        END IF;
    END IF;

    SELECT jsonb_build_object('xmin',o.xmin::text,$from$,$to$    SELECT jsonb_build_object('xmin',o.xmin::text,$to$],
  ARRAY[$from$proof->>'invoker_oid' IS DISTINCT FROM session_user::regrole::oid::text$from$,$to$proof->>'invoker_oid' IS DISTINCT FROM owner_oid::text$to$],
  ARRAY[$from$IF pg_trigger_depth()<>0$from$,$to$IF current_user IS DISTINCT FROM session_user OR pg_trigger_depth()<>0$to$]
 ]),
 ('_authority_user_unblock_hold_sources_v1(uuid,text,text,text,text)',
  'fa68291ed80bc7580d91f38541b3b9393d743769f6ad7724fbfc9bd2291eafbf','a26e1e0e455ea99a70dc9e12280168bf197c47feb170f91007862f5223fcabb7', ARRAY[
  ARRAY[$from$    IF current_user IS DISTINCT FROM session_user THEN
        IF (kaname._authority_user_unblock_gen1_held_frame_v1()->>'target') IS DISTINCT FROM p_target THEN
            RAISE EXCEPTION 'user unblock source hold differs from its enrolled target' USING ERRCODE='42501';
        END IF;
    END IF;
    SELECT p.evidence INTO scope_evidence FROM ONLY$from$,$to$    SELECT p.evidence INTO scope_evidence FROM ONLY$to$],
  ARRAY[$from$IF pg_trigger_depth()<>0$from$,$to$IF current_user IS DISTINCT FROM session_user OR pg_trigger_depth()<>0$to$]
 ]),
 ('_authority_user_unblock_enrollment_storage_v1()',
  '266aa9b88ffacbf47b6f7c923adb5ddc1e75045420fca5953f5ea7472c426b52','3dc24252ed58e887d93d2eb045d887dd19edf132d57ab6f7d08d5060fc6f465d', ARRAY[
  ARRAY[$from$fa68291ed80bc7580d91f38541b3b9393d743769f6ad7724fbfc9bd2291eafbf$from$,$to$a26e1e0e455ea99a70dc9e12280168bf197c47feb170f91007862f5223fcabb7$to$],
  ARRAY[$from$92242bddb775cd164e4475f19776d067312b9a1c6786c38d691a2b90eb104a9d$from$,$to$97ad353bcee16ba0f981aaf32e6b658955b91c95729b98d159cfe81fb70f9e09$to$]
 ])
 ) x(signature,before_digest,after_digest,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
    FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_digest
    OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'user unblock owner predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  body:=original;
  FOREACH edit SLICE 1 IN ARRAY item.edits LOOP
   IF octet_length(body)-octet_length(replace(body,edit[1],''))<>octet_length(edit[1]) THEN
    RAISE EXCEPTION 'user unblock owner replacement differs: %',item.signature USING ERRCODE='55000';
   END IF;
   body:=replace(body,edit[1],edit[2]);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
    OR encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM item.after_digest THEN
   RAISE EXCEPTION 'user unblock owner replacement body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(body));
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p WHERE p.oid=fn)
     IS DISTINCT FROM item.after_digest THEN
   RAISE EXCEPTION 'user unblock owner installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_user_unblock_enrollment_storage_v1() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'user unblock owner source closure differs' USING ERRCODE='55000';
 END IF;
END;
$restore_owner_sources$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_user_unblock_gen1_sources_install_v1(regrole,regrole,text,text,text);
DROP FUNCTION kaname.authority_user_unblock_gen1_hold_v1();
DROP FUNCTION kaname._authority_user_unblock_gen1_held_frame_v1();
