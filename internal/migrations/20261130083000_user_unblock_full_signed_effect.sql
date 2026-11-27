-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
SET LOCAL check_function_bodies = on;

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_unblock_full_profile_v1(p_model text,p_catalog text,p_projector text,
 p_revision bigint,p_digest text) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $profile$
 SELECT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
    WHERE c.singleton AND (c.required_contract,c.staged_contract)=(2,2))
   AND kaname._authority_user_unblock_enrollment_profile_v1(p_model,p_catalog,p_projector,p_revision,p_digest) IS TRUE
$profile$;

CREATE FUNCTION kaname._authority_user_unblock_full_ports_v1() RETURNS regprocedure[]
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $ports$
 SELECT ARRAY[
   to_regprocedure('kaname.authority_user_unblock_full_ready_v1(oid,text,text,text,text,bigint,text)'),
   to_regprocedure('kaname.authority_user_unblock_full_prepare_v1(text,text,text,text,text,text,text,jsonb,oid,text,bigint,text)'),
   to_regprocedure('kaname.authority_user_unblock_full_hold_v1()'),
   to_regprocedure('kaname.authority_user_unblock_full_readback_v1(text,text,text,text)'),
   to_regprocedure('kaname.authority_user_unblock_full_reserve_v1(text)'),
   to_regprocedure('kaname.authority_user_unblock_full_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)'),
   to_regprocedure('kaname.authority_user_unblock_full_execute_v1(bytea)')]
$ports$;

CREATE FUNCTION kaname.authority_user_unblock_full_ready_v1(p_runtime oid,p_runtime_name text,p_model text,
 p_catalog text,p_projector text,p_revision bigint,p_digest text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ready$
DECLARE seat oid:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
BEGIN
 RETURN seat IS NOT NULL AND NOT pg_is_in_recovery() AND pg_trigger_depth()=0
   AND current_setting('session_replication_role')='origin'
   AND kaname.authority_role_actor_pair_ready_v1(p_runtime,p_runtime_name) IS TRUE
   AND NOT has_table_privilege(seat,'kaname.operations','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
   AND NOT has_any_column_privilege(seat,'kaname.operations','SELECT,INSERT,UPDATE,REFERENCES')
   AND kaname._authority_user_unblock_full_profile_v1(p_model,p_catalog,p_projector,p_revision,p_digest) IS TRUE
   AND kaname._authority_user_unblock_enrollment_storage_v1() IS TRUE
   AND NOT EXISTS(SELECT FROM unnest(kaname._authority_user_unblock_full_ports_v1()) e(fn)
     LEFT JOIN pg_proc f ON f.oid=e.fn
     WHERE f.oid IS NULL OR f.proowner<>current_user::regrole OR NOT f.prosecdef
       OR f.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, pg_temp']
       OR NOT has_function_privilege(seat,f.oid,'EXECUTE') OR has_function_privilege(p_runtime,f.oid,'EXECUTE')
       OR EXISTS(SELECT FROM pg_proc s WHERE s.pronamespace=f.pronamespace AND s.proname=f.proname AND s.oid<>f.oid)
       OR EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a WHERE a.grantee<>f.proowner
         AND (a.grantee<>seat OR a.grantor<>f.proowner OR a.privilege_type<>'EXECUTE' OR a.is_grantable)))
   AND NOT EXISTS(SELECT FROM pg_proc f
     WHERE f.pronamespace='kaname'::regnamespace AND (starts_with(f.proname::text,'_authority_user_unblock_')
       OR f.proname='authority_user_unblock_full_install_v1')
       AND (f.proowner<>current_user::regrole OR has_function_privilege(seat,f.oid,'EXECUTE')
         OR has_function_privilege(p_runtime,f.oid,'EXECUTE')
         OR EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a WHERE a.grantee<>f.proowner)));
END;
$ready$;
-- +goose StatementEnd

-- The operation liveness claim is persisted by the existing worker as an
-- advance of modified_at. Bind its exact held image to the signed FULL entry.
-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_unblock_full_prepare_v1(
 p_request text,p_actor_type text,p_actor text,p_target text,p_model text,p_catalog text,p_projector text,
 p_population jsonb,p_runtime oid,p_runtime_name text,p_revision bigint,p_digest text
) RETURNS timestamptz LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE started timestamptz; proof jsonb; status text; home text; pending record;
 seat oid:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
BEGIN
 IF seat IS NULL OR current_setting('transaction_isolation')<>'read committed'
   OR to_regclass('pg_temp.kaname_user_unblock_full_request') IS NOT NULL
   OR NOT coalesce(p_request COLLATE "C" ~ '^iop[0-9abcdefghjkmnpqrstvwxyz]{17}$',false)
   OR NOT coalesce(p_target COLLATE "C" ~ '^usr[0-9abcdefghjkmnpqrstvwxyz]{17}$',false)
   OR NOT coalesce((p_actor_type='user' AND p_actor COLLATE "C" ~ '^usr[0-9abcdefghjkmnpqrstvwxyz]{17}$')
       OR (p_actor_type='service_account' AND p_actor COLLATE "C" ~ '^sva[0-9abcdefghjkmnpqrstvwxyz]{17}$'),false)
   OR kaname.authority_user_unblock_full_ready_v1(p_runtime,p_runtime_name,p_model,p_catalog,p_projector,p_revision,p_digest)
      IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'user unblock requires its enrolled FULL request' USING ERRCODE='42501';
 END IF;
 started:=kaname.authority_protocol_enter_full_v3('global',ARRAY[]::text[],'[]'::jsonb,'identity',
     p_model,p_catalog,p_projector,'decision',p_population);
 LOCK TABLE ONLY kaname.publication_model_revision,ONLY kaname.authority_publication_activation IN SHARE MODE;
 proof:=kaname.authority_protocol_attestation();
 IF (proof->>'kind',proof->>'mode',proof->>'writer_contract',proof->>'purpose') IS DISTINCT FROM ('identity','global','2','decision')
   OR (proof->>'protocol',proof->>'consumer_abi',proof->>'consumer_profile',proof->>'consumer_finalized') IS DISTINCT FROM ('1','2','full','false')
   OR (proof->>'model_id',proof->>'catalog_id',proof->>'projector_version') IS DISTINCT FROM (p_model,p_catalog,p_projector)
   OR (proof->>'invoker_oid')::oid IS DISTINCT FROM seat
   OR (proof->>'backend')::integer IS DISTINCT FROM pg_backend_pid()
   OR (proof->>'transaction_id')::xid8 IS DISTINCT FROM pg_current_xact_id_if_assigned()
   OR proof->>'nonce' IS NULL OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM started
   OR kaname._authority_user_unblock_full_profile_v1(p_model,p_catalog,p_projector,p_revision,p_digest) IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'user unblock FULL decision proof differs' USING ERRCODE='42501';
 END IF;

 SELECT u.invite_status,coalesce(u.account_id,'') INTO status,home FROM ONLY kaname.users u
   WHERE u.id=p_target AND u.external_id<>'' AND u.invite_status IN ('BLOCKED','ACTIVE') FOR UPDATE;
 IF NOT FOUND OR (home<>'' AND home COLLATE "C" !~ '^acc[0-9abcdefghjkmnpqrstvwxyz]{17}$') THEN
  RAISE EXCEPTION 'user unblock human identity unavailable' USING ERRCODE='42501';
 END IF;
 IF p_actor_type='user' THEN
  PERFORM FROM ONLY kaname.users u WHERE u.id=p_actor AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL FOR SHARE;
 ELSE
  PERFORM FROM ONLY kaname.service_accounts s WHERE s.id=p_actor AND s.enabled FOR SHARE;
 END IF;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'user unblock actor unavailable' USING ERRCODE='42501';
 END IF;
 -- UnblockUserMetadata has exactly two length-delimited fields. Reproduce
 -- the canonical bytes from the held target and home IDs.
 SELECT o.xmin AS version,sha256(record_send(o)) AS image INTO pending FROM ONLY kaname.operations o
   WHERE o.id=p_request AND NOT o.done AND NOT o.user_access_labels AND o.modified_at>o.created_at
     AND num_nonnulls(o.error_code,o.error_message,o.error_details,o.response_type,o.response_data)=0
     AND (o.principal_type,o.principal_id,o.created_by,o.resource_id,coalesce(o.account_id,''))=
       (p_actor_type,p_actor,p_actor,p_target,home)
     AND o.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.UnblockUserMetadata'
     AND o.metadata_data=decode('0a14','hex')||convert_to(p_target,'UTF8')||
       CASE WHEN home='' THEN ''::bytea ELSE decode('1214','hex')||convert_to(home,'UTF8') END FOR SHARE;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'user unblock requires its exact claimed operation' USING ERRCODE='42501';
 END IF;

 CREATE TEMP TABLE pg_temp.kaname_user_unblock_full_request (
   singleton boolean PRIMARY KEY CHECK(singleton),
   request text NOT NULL, actor_type text NOT NULL, actor text NOT NULL, target text NOT NULL, home text NOT NULL,
   status text NOT NULL, runtime oid NOT NULL, runtime_name text NOT NULL, identity jsonb NOT NULL,
   revision bigint NOT NULL, digest text NOT NULL, pending_version xid NOT NULL, pending_image bytea NOT NULL,
   final_at timestamptz
 ) ON COMMIT DROP;
 IF EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
    WHERE c.oid='pg_temp.kaname_user_unblock_full_request'::regclass AND a.grantee<>current_user::regrole) THEN
  RAISE EXCEPTION 'user unblock FULL request storage is not private' USING ERRCODE='42501';
 END IF;
 INSERT INTO pg_temp.kaname_user_unblock_full_request VALUES(true,p_request,p_actor_type,p_actor,p_target,home,
   status,p_runtime,p_runtime_name,proof,p_revision,p_digest,pending.version,pending.image,NULL);

 RETURN started;
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_unblock_full_request_frame_v1(p_final boolean) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $request$
DECLARE
 proof jsonb; held record; seat oid; at_time timestamptz; owner_oid oid:=current_user::regrole;
 storage oid:=to_regclass('pg_temp.kaname_user_unblock_full_request');
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 seat:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
 IF seat IS NULL OR seat=owner_oid OR p_final IS NULL OR pg_trigger_depth()<>0
   OR current_setting('transaction_isolation')<>'read committed' OR current_setting('session_replication_role')<>'origin'
   OR NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=storage AND c.relowner=owner_oid
     AND c.relnamespace=pg_my_temp_schema() AND c.relkind='r' AND c.relpersistence='t'
     AND NOT(c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition)
     AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN(i.inhrelid,i.inhparent))
     AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>owner_oid)
     AND NOT EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attacl IS NOT NULL)) THEN
  RAISE EXCEPTION 'user unblock requires its private FULL request' USING ERRCODE='42501';
 END IF;
 proof:=kaname.authority_protocol_attestation();
 SELECT e.* INTO STRICT held FROM ONLY pg_temp.kaname_user_unblock_full_request e WHERE e.singleton;
 at_time:=(proof->>'decision_at')::timestamptz;
 IF (proof->>'kind',proof->>'mode',proof->>'writer_contract',proof->>'purpose') IS DISTINCT FROM ('identity','global','2','decision')
   OR (proof->>'protocol',proof->>'consumer_abi',proof->>'consumer_profile') IS DISTINCT FROM ('1','2','full')
   OR (proof->>'consumer_finalized')::boolean IS DISTINCT FROM p_final
   OR (proof->>'backend')::integer IS DISTINCT FROM pg_backend_pid()
   OR (proof->>'transaction_id')::xid8 IS DISTINCT FROM pg_current_xact_id_if_assigned()
   OR (proof->>'invoker_oid')::oid IS DISTINCT FROM seat
   OR proof->>'nonce' IS NULL OR isfinite(at_time) IS DISTINCT FROM true
   OR held.identity->>'consumer_finalized' IS DISTINCT FROM 'false'
   OR (NOT p_final AND (held.identity IS DISTINCT FROM proof OR held.final_at IS NOT NULL))
   OR (p_final AND (held.identity-ARRAY['decision_at','consumer_finalized']
       IS DISTINCT FROM proof-ARRAY['decision_at','consumer_finalized']
       OR ((held.identity->>'decision_at')::timestamptz<at_time) IS DISTINCT FROM true
       OR (held.final_at IS NOT NULL AND held.final_at IS DISTINCT FROM at_time)))
   OR kaname.authority_role_actor_pair_ready_v1(held.runtime,held.runtime_name) IS DISTINCT FROM true
   OR kaname._authority_user_unblock_full_profile_v1(proof->>'model_id',proof->>'catalog_id',
       proof->>'projector_version',held.revision,held.digest) IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'user unblock FULL request proof differs' USING ERRCODE='42501';
 END IF;
 -- Once any post-clock port consumes this attestation, keep that clock
 -- for all subsequent source and effect checks in the request.
 IF p_final AND held.final_at IS NULL THEN
  UPDATE ONLY pg_temp.kaname_user_unblock_full_request SET final_at=at_time WHERE singleton;
 END IF;
 RETURN jsonb_build_object('proof',proof,'identity',held.identity,'request',held.request,'actor_type',held.actor_type,
   'actor',held.actor,'target',held.target,'status',held.status,'home',held.home,'revision',held.revision,'digest',held.digest,
   'pending_xmin',held.pending_version::text,'pending_digest',encode(held.pending_image,'hex'));
END;
$request$;

CREATE FUNCTION kaname._authority_user_unblock_full_effect_frame_v1(p_nonce uuid,p_final boolean) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $effect$
DECLARE
 entry jsonb:=kaname._authority_user_unblock_full_request_frame_v1(p_final);
 held jsonb; owner_oid oid:=current_user::regrole;
 storage oid:=to_regclass('pg_temp.kaname_user_unblock_pending');
BEGIN
 IF p_nonce IS DISTINCT FROM (entry#>>'{proof,nonce}')::uuid
   OR NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=storage AND c.relowner=owner_oid
     AND c.relnamespace=pg_my_temp_schema() AND c.relkind='r' AND c.relpersistence='t'
     AND NOT(c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition)
     AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN(i.inhrelid,i.inhparent))
     AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>owner_oid)
     AND NOT EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attacl IS NOT NULL)) THEN
  RAISE EXCEPTION 'user unblock requires its private FULL held effect' USING ERRCODE='42501';
 END IF;
 SELECT p.evidence INTO held FROM ONLY pg_temp.kaname_user_unblock_pending p
 WHERE (p.nonce,p.backend,p.transaction_id,p.invoker)=(p_nonce,pg_backend_pid(),pg_current_xact_id_if_assigned(),owner_oid)
   AND (p.revision,p.digest,p.identity)=((entry->>'revision')::bigint,entry->>'digest',entry->'identity')
   AND (p.evidence->>'request',p.evidence->>'actor_type',p.evidence->>'actor',p.evidence->>'target',p.evidence->>'home',p.evidence->>'status',
        p.evidence#>>'{request_image,xmin}',p.evidence#>>'{request_image,sha256}')=
       (entry->>'request',entry->>'actor_type',entry->>'actor',entry->>'target',entry->>'home',entry->>'status',
        entry->>'pending_xmin',entry->>'pending_digest');
 IF NOT FOUND THEN
  RAISE EXCEPTION 'user unblock FULL effect differs from its held request' USING ERRCODE='42501';
 END IF;
 RETURN held||jsonb_build_object('decision_at',entry#>>'{proof,decision_at}');
END;
$effect$;

-- Dispatch inside the owner graph using only the current server attestation.
CREATE FUNCTION kaname._authority_user_unblock_signed_request_frame_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $request$
BEGIN
 CASE kaname.authority_protocol_attestation()->>'writer_contract'
 WHEN '1' THEN RETURN kaname._authority_user_unblock_gen1_held_frame_v1();
 WHEN '2' THEN RETURN kaname._authority_user_unblock_full_request_frame_v1(false);
 ELSE RAISE EXCEPTION 'unknown user unblock writer contract' USING ERRCODE='42501';
 END CASE;
END;
$request$;

CREATE FUNCTION kaname._authority_user_unblock_signed_effect_frame_v1(p_nonce uuid,p_final boolean) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $effect$
BEGIN
 CASE kaname.authority_protocol_attestation()->>'writer_contract'
 WHEN '1' THEN RETURN kaname._authority_user_unblock_gen1_effect_frame_v1(p_nonce,p_final);
 WHEN '2' THEN RETURN kaname._authority_user_unblock_full_effect_frame_v1(p_nonce,p_final);
 ELSE RAISE EXCEPTION 'unknown user unblock writer contract' USING ERRCODE='42501';
 END CASE;
END;
$effect$;
-- +goose StatementEnd

-- Reuse the finite Gen1 hold program with the FULL frame and generation.
-- +goose StatementBegin
DO $hold$
DECLARE body text; edit text[];
BEGIN
 SELECT p.prosrc INTO STRICT body FROM pg_proc p
   WHERE p.oid='kaname.authority_user_unblock_gen1_hold_v1()'::regprocedure AND p.proowner=current_user::regrole;
 IF encode(sha256(convert_to(body,'UTF8')),'hex') IS DISTINCT FROM
    '30c9b95425349630e1072d136b5f4051301e6d9fd557cd928e5a3368de896284' THEN
  RAISE EXCEPTION 'user unblock hold predecessor differs' USING ERRCODE='55000';
 END IF;
 FOREACH edit SLICE 1 IN ARRAY ARRAY[
   ARRAY['kaname._authority_user_unblock_gen1_held_frame_v1()','kaname._authority_user_unblock_full_request_frame_v1(false)'],
   ARRAY[$before$entry->>'target',nonce,0,'');$before$,$after$entry->>'target',nonce,(entry->>'revision')::bigint,entry->>'digest');$after$]
 ] LOOP
  IF length(body)-length(replace(body,edit[1],''))<>length(edit[1]) THEN
   RAISE EXCEPTION 'user unblock FULL hold replacement differs' USING ERRCODE='55000';
  END IF;
  body:=replace(body,edit[1],edit[2]);
 END LOOP;
 EXECUTE format('CREATE FUNCTION kaname.authority_user_unblock_full_hold_v1() RETURNS jsonb '
     'LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L',body);
END;
$hold$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_unblock_full_readback_v1(p_request text,p_actor_type text,p_actor text,p_target text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $readback$
DECLARE entry jsonb:=kaname._authority_user_unblock_full_request_frame_v1(true); metadata bytea;
BEGIN
 IF (entry->>'request',entry->>'actor_type',entry->>'actor',entry->>'target') IS DISTINCT FROM (p_request,p_actor_type,p_actor,p_target)
   OR NOT EXISTS(SELECT FROM ONLY kaname.users u WHERE u.id=p_target AND u.invite_status=entry->>'status'
      AND coalesce(u.account_id,'')=entry->>'home') THEN
  RAISE EXCEPTION 'user unblock FULL readback differs from its request' USING ERRCODE='42501';
 END IF;
 SELECT o.metadata_data INTO metadata FROM ONLY kaname.operations o WHERE o.id=p_request
   AND o.xmin::text=entry->>'pending_xmin' AND encode(sha256(record_send(o)),'hex')=entry->>'pending_digest';
 IF NOT FOUND THEN
  RAISE EXCEPTION 'user unblock FULL stored operation differs' USING ERRCODE='42501';
 END IF;
 RETURN jsonb_build_object('status',entry->>'status','home',entry->>'home','metadata',encode(metadata,'base64'));
END;
$readback$;

CREATE FUNCTION kaname.authority_user_unblock_full_reserve_v1(p_audit text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $reserve$
DECLARE entry jsonb:=kaname._authority_user_unblock_full_request_frame_v1(false);
BEGIN
 PERFORM kaname._authority_user_unblock_effect_reserve_v1((entry#>>'{proof,nonce}')::uuid,entry->>'request',p_audit);
END;
$reserve$;

CREATE FUNCTION kaname.authority_user_unblock_full_apply_source_v1(
 p_target text,p_actor_type text,p_actor_id text,p_scope_kind text,p_scope_id text,p_definition uuid,
 p_at timestamptz,p_binding text,p_recipient_type text,p_recipient_id text,p_rule_fp text,p_role text,
 p_binding_xmin text,p_binding_ctid text,p_role_xmin text,p_role_ctid text,p_rows integer,p_reads integer,
 p_wanted_binding text,p_wanted_role text,p_wanted_origin text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $source$
BEGIN
 PERFORM kaname._authority_user_unblock_full_request_frame_v1(true);
 RETURN kaname._authority_user_unblock_apply_source_v1(
   p_target,p_actor_type,p_actor_id,p_scope_kind,p_scope_id,p_definition,p_at,p_binding,p_recipient_type,p_recipient_id,
   p_rule_fp,p_role,p_binding_xmin,p_binding_ctid,p_role_xmin,p_role_ctid,p_rows,p_reads,p_wanted_binding,p_wanted_role,p_wanted_origin);
END;
$source$;

CREATE FUNCTION kaname.authority_user_unblock_full_execute_v1(p_response bytea) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $execute$
DECLARE entry jsonb:=kaname._authority_user_unblock_full_request_frame_v1(true);
 applied_at timestamptz:=(entry#>>'{proof,decision_at}')::timestamptz; response bytea;
BEGIN
 response:=kaname._authority_user_unblock_effect_v1((entry#>>'{proof,nonce}')::uuid,entry->>'request',applied_at,p_response);
 IF response IS DISTINCT FROM p_response THEN
  RAISE EXCEPTION 'user unblock FULL response differs from its terminal operation' USING ERRCODE='40001';
 END IF;
 RETURN applied_at;
END;
$execute$;

CREATE FUNCTION kaname.authority_user_unblock_full_install_v1(p_runtime regrole,p_seat regrole,p_model text,
 p_catalog text,p_projector text,p_revision bigint,p_digest text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE fn regprocedure; seat_name name; item record;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 PERFORM kaname.authority_protocol_drain();
 LOCK TABLE ONLY kaname.publication_model_revision,ONLY kaname.authority_publication_activation IN SHARE MODE;
 IF current_user IS DISTINCT FROM session_user OR current_setting('session_replication_role')<>'origin'
    OR kaname._authority_user_unblock_full_profile_v1(p_model,p_catalog,p_projector,p_revision,p_digest) IS DISTINCT FROM true
    OR kaname._authority_user_unblock_enrollment_storage_v1() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'user unblock installation requires its signed FULL generation' USING ERRCODE='42501';
 END IF;
 SELECT e.role_name INTO seat_name FROM ONLY kaname.authority_role_actor_login e
   JOIN pg_roles r ON (r.oid,r.rolname)=(e.runtime_oid,e.runtime_name)
   JOIN pg_roles s ON (s.oid,s.rolname)=(e.role_oid,e.role_name)
   WHERE e.singleton AND (e.runtime_oid,e.role_oid)=(p_runtime::oid,p_seat::oid)
     AND e.runtime_oid<>e.role_oid
     AND kaname._authority_role_actor_ordinary_login_v1(e.runtime_oid)
     AND kaname._authority_role_actor_ordinary_login_v1(e.role_oid)
     AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.roleid=e.role_oid)
     AND has_schema_privilege(e.role_oid,'kaname','USAGE')
     AND has_function_privilege(e.role_oid,'kaname.authority_role_actor_pair_ready_v1(oid,text)','EXECUTE')
     AND NOT has_table_privilege(e.role_oid,'kaname.operations','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
     AND NOT has_any_column_privilege(e.role_oid,'kaname.operations','SELECT,INSERT,UPDATE,REFERENCES');
 IF NOT FOUND THEN
  RAISE EXCEPTION 'user unblock installation requires its independent finite LOGIN' USING ERRCODE='42501';
 END IF;
 FOREACH fn IN ARRAY kaname._authority_user_unblock_full_ports_v1() LOOP
  IF fn IS NULL THEN
   RAISE EXCEPTION 'user unblock FULL port missing' USING ERRCODE='55000';
  END IF;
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

DO $custody$
DECLARE item record;
BEGIN
 FOR item IN SELECT f.oid::regprocedure AS fn,a.grantee,r.rolname FROM pg_proc f
   CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
   LEFT JOIN pg_roles r ON r.oid=a.grantee
   WHERE f.pronamespace='kaname'::regnamespace
     AND (starts_with(f.proname::text,'_authority_user_unblock_full_')
       OR starts_with(f.proname::text,'_authority_user_unblock_signed_')
       OR starts_with(f.proname::text,'authority_user_unblock_full_'))
     AND a.grantee<>f.proowner LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',item.fn,
    CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
 END LOOP;
END;
$custody$;
-- +goose StatementEnd

-- The owner preparation and effect programs keep their existing physical
-- census, reservation and CAS. Only their signed frame selection changes.
-- +goose StatementBegin
DO $owner_graph$
DECLARE item record; edit text[]; fn regprocedure; original text; changed text; definition text; marker text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
  ('_authority_user_unblock_prepare_v1(text,text,text,text,uuid,bigint,text)',
   '92242bddb775cd164e4475f19776d067312b9a1c6786c38d691a2b90eb104a9d','e0234ba3f2bcbb93475e736caa6897cff78ee73e692fa70c4273653ef0b6a871',ARRAY[
   ARRAY[$before$ bound constant integer:=1024;$before$,$after$ signed_request jsonb; bound constant integer:=1024;$after$],
   ARRAY[$before$    IF current_user IS DISTINCT FROM session_user THEN
        IF jsonb_build_array(p_request,p_actor_type,p_actor,p_target) IS DISTINCT FROM
           (SELECT jsonb_build_array(f.entry->>'request',f.entry->>'actor_type',f.entry->>'actor',f.entry->>'target')
               FROM kaname._authority_user_unblock_gen1_held_frame_v1() AS f(entry)) THEN
            RAISE EXCEPTION 'user unblock preparation differs from its enrolled request' USING ERRCODE='42501';
        END IF;
    END IF;$before$,$after$    IF current_user IS DISTINCT FROM session_user THEN
        signed_request:=kaname._authority_user_unblock_signed_request_frame_v1();
        IF (p_request,p_actor_type,p_actor,p_target,p_revision,p_digest) IS DISTINCT FROM
           (signed_request->>'request',signed_request->>'actor_type',signed_request->>'actor',signed_request->>'target',
            coalesce((signed_request->>'revision')::bigint,0),coalesce(signed_request->>'digest','')) THEN
            RAISE EXCEPTION 'user unblock preparation differs from its enrolled request' USING ERRCODE='42501';
        END IF;
    END IF;$after$]
  ]),
  ('_authority_user_unblock_hold_sources_v1(uuid,text,text,text,text)',
   'fa68291ed80bc7580d91f38541b3b9393d743769f6ad7724fbfc9bd2291eafbf','7a2136ebfa87cca45be5b1e98ee266ef7ba528aac839e870197bdd7ce44df2b5',ARRAY[
   ARRAY[$before$kaname._authority_user_unblock_gen1_held_frame_v1()$before$,$after$kaname._authority_user_unblock_signed_request_frame_v1()$after$]
  ]),
  ('_authority_user_unblock_effect_frame_v1(uuid,boolean)',
   '1bb56f1004128d21875071879856f4b0ab32b2d7257c68ef4452557fbf29b67e','3fbd28f92aec69a4c61d4dfac3c51a04786ae1988c0feefb2df7612807e5f3f5',ARRAY[
   ARRAY[$before$kaname._authority_user_unblock_gen1_effect_frame_v1(p_nonce,p_final)$before$,$after$kaname._authority_user_unblock_signed_effect_frame_v1(p_nonce,p_final)$after$]
  ]),
  ('_authority_user_unblock_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)',
   '2c4b6d4ded98ff51f21030f55ca427cab648a9e172461bc4f84332f397b0aa8d','804c7a4d1a958b49cf9020c9395785d775002f9de4c69bea50f8efe00ac00923',ARRAY[
   ARRAY[$before$held:=kaname._authority_user_unblock_gen1_effect_frame_v1((proof->>'nonce')::uuid,true);$before$,$after$held:=kaname._authority_user_unblock_signed_effect_frame_v1((proof->>'nonce')::uuid,true);$after$]
  ]),
  ('authority_user_unblock_gen1_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)',
   'd96e9455f05461c8f64d24bb2d3dcaab2b5447ccef3a4168d4c96a66e93fd110','9f55186a147fd95aa663fab4eebf9cc890e755b2e02a20328ca94d8183e3edb5',ARRAY[
   ARRAY[$before$ -- The private source core binds the coordinates to the final signed request.$before$,$after$ -- The private source core also serves FULL. This port stays Gen1.
 PERFORM kaname._authority_user_unblock_gen1_request_frame_v1(true);$after$]
  ]),
  ('_authority_user_unblock_enrollment_storage_v1()',
   'abdd2cce8b7b7f3194e09d2f004999f4dbd49da84a686264709cb9b47b8d4b95','fe3348728096ccdc584e6120b17af9663d1643620c7910ca0a0ae4dcb7247357',ARRAY[
   ARRAY[$before$92242bddb775cd164e4475f19776d067312b9a1c6786c38d691a2b90eb104a9d$before$,$after$e0234ba3f2bcbb93475e736caa6897cff78ee73e692fa70c4273653ef0b6a871$after$],
   ARRAY[$before$fa68291ed80bc7580d91f38541b3b9393d743769f6ad7724fbfc9bd2291eafbf$before$,$after$7a2136ebfa87cca45be5b1e98ee266ef7ba528aac839e870197bdd7ce44df2b5$after$],
   ARRAY[$before$1bb56f1004128d21875071879856f4b0ab32b2d7257c68ef4452557fbf29b67e$before$,$after$3fbd28f92aec69a4c61d4dfac3c51a04786ae1988c0feefb2df7612807e5f3f5$after$],
   ARRAY[$before$2c4b6d4ded98ff51f21030f55ca427cab648a9e172461bc4f84332f397b0aa8d$before$,$after$804c7a4d1a958b49cf9020c9395785d775002f9de4c69bea50f8efe00ac00923$after$]
  ])
 ) x(signature,before_digest,after_digest,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
    FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_digest
    OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'user unblock owner predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  changed:=original;
  FOREACH edit SLICE 1 IN ARRAY item.edits LOOP
   IF octet_length(changed)-octet_length(replace(changed,edit[1],''))<>octet_length(edit[1]) THEN
    RAISE EXCEPTION 'user unblock owner replacement differs: %',item.signature USING ERRCODE='55000';
   END IF;
   changed:=replace(changed,edit[1],edit[2]);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
    OR encode(sha256(convert_to(changed,'UTF8')),'hex') IS DISTINCT FROM item.after_digest THEN
   RAISE EXCEPTION 'user unblock owner replacement body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(changed));
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p WHERE p.oid=fn)
     IS DISTINCT FROM item.after_digest THEN
   RAISE EXCEPTION 'user unblock owner installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_user_unblock_enrollment_storage_v1() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'user unblock owner graph differs' USING ERRCODE='55000';
 END IF;
END;
$owner_graph$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $owner_graph$
DECLARE item record; edit text[]; fn regprocedure; original text; changed text; definition text; marker text;
BEGIN
 FOR item IN SELECT * FROM (VALUES
  ('_authority_user_unblock_enrollment_storage_v1()',
   'fe3348728096ccdc584e6120b17af9663d1643620c7910ca0a0ae4dcb7247357','abdd2cce8b7b7f3194e09d2f004999f4dbd49da84a686264709cb9b47b8d4b95',ARRAY[
   ARRAY[$before$804c7a4d1a958b49cf9020c9395785d775002f9de4c69bea50f8efe00ac00923$before$,$after$2c4b6d4ded98ff51f21030f55ca427cab648a9e172461bc4f84332f397b0aa8d$after$],
   ARRAY[$before$3fbd28f92aec69a4c61d4dfac3c51a04786ae1988c0feefb2df7612807e5f3f5$before$,$after$1bb56f1004128d21875071879856f4b0ab32b2d7257c68ef4452557fbf29b67e$after$],
   ARRAY[$before$7a2136ebfa87cca45be5b1e98ee266ef7ba528aac839e870197bdd7ce44df2b5$before$,$after$fa68291ed80bc7580d91f38541b3b9393d743769f6ad7724fbfc9bd2291eafbf$after$],
   ARRAY[$before$e0234ba3f2bcbb93475e736caa6897cff78ee73e692fa70c4273653ef0b6a871$before$,$after$92242bddb775cd164e4475f19776d067312b9a1c6786c38d691a2b90eb104a9d$after$]
  ]),
  ('authority_user_unblock_gen1_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)',
   '9f55186a147fd95aa663fab4eebf9cc890e755b2e02a20328ca94d8183e3edb5','d96e9455f05461c8f64d24bb2d3dcaab2b5447ccef3a4168d4c96a66e93fd110',ARRAY[
   ARRAY[$before$ -- The private source core also serves FULL. This port stays Gen1.
 PERFORM kaname._authority_user_unblock_gen1_request_frame_v1(true);$before$,$after$ -- The private source core binds the coordinates to the final signed request.$after$]
  ]),
  ('_authority_user_unblock_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)',
   '804c7a4d1a958b49cf9020c9395785d775002f9de4c69bea50f8efe00ac00923','2c4b6d4ded98ff51f21030f55ca427cab648a9e172461bc4f84332f397b0aa8d',ARRAY[
   ARRAY[$before$held:=kaname._authority_user_unblock_signed_effect_frame_v1((proof->>'nonce')::uuid,true);$before$,$after$held:=kaname._authority_user_unblock_gen1_effect_frame_v1((proof->>'nonce')::uuid,true);$after$]
  ]),
  ('_authority_user_unblock_effect_frame_v1(uuid,boolean)',
   '3fbd28f92aec69a4c61d4dfac3c51a04786ae1988c0feefb2df7612807e5f3f5','1bb56f1004128d21875071879856f4b0ab32b2d7257c68ef4452557fbf29b67e',ARRAY[
   ARRAY[$before$kaname._authority_user_unblock_signed_effect_frame_v1(p_nonce,p_final)$before$,$after$kaname._authority_user_unblock_gen1_effect_frame_v1(p_nonce,p_final)$after$]
  ]),
  ('_authority_user_unblock_hold_sources_v1(uuid,text,text,text,text)',
   '7a2136ebfa87cca45be5b1e98ee266ef7ba528aac839e870197bdd7ce44df2b5','fa68291ed80bc7580d91f38541b3b9393d743769f6ad7724fbfc9bd2291eafbf',ARRAY[
   ARRAY[$before$kaname._authority_user_unblock_signed_request_frame_v1()$before$,$after$kaname._authority_user_unblock_gen1_held_frame_v1()$after$]
  ]),
  ('_authority_user_unblock_prepare_v1(text,text,text,text,uuid,bigint,text)',
   'e0234ba3f2bcbb93475e736caa6897cff78ee73e692fa70c4273653ef0b6a871','92242bddb775cd164e4475f19776d067312b9a1c6786c38d691a2b90eb104a9d',ARRAY[
   ARRAY[$before$    IF current_user IS DISTINCT FROM session_user THEN
        signed_request:=kaname._authority_user_unblock_signed_request_frame_v1();
        IF (p_request,p_actor_type,p_actor,p_target,p_revision,p_digest) IS DISTINCT FROM
           (signed_request->>'request',signed_request->>'actor_type',signed_request->>'actor',signed_request->>'target',
            coalesce((signed_request->>'revision')::bigint,0),coalesce(signed_request->>'digest','')) THEN
            RAISE EXCEPTION 'user unblock preparation differs from its enrolled request' USING ERRCODE='42501';
        END IF;
    END IF;$before$,$after$    IF current_user IS DISTINCT FROM session_user THEN
        IF jsonb_build_array(p_request,p_actor_type,p_actor,p_target) IS DISTINCT FROM
           (SELECT jsonb_build_array(f.entry->>'request',f.entry->>'actor_type',f.entry->>'actor',f.entry->>'target')
               FROM kaname._authority_user_unblock_gen1_held_frame_v1() AS f(entry)) THEN
            RAISE EXCEPTION 'user unblock preparation differs from its enrolled request' USING ERRCODE='42501';
        END IF;
    END IF;$after$],
   ARRAY[$before$ signed_request jsonb; bound constant integer:=1024;$before$,$after$ bound constant integer:=1024;$after$]
  ])
 ) x(signature,before_digest,after_digest,edits) LOOP
  fn:=to_regprocedure('kaname.'||item.signature);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
    FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
  IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.before_digest
    OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
   RAISE EXCEPTION 'user unblock owner predecessor differs: %',item.signature USING ERRCODE='55000';
  END IF;
  changed:=original;
  FOREACH edit SLICE 1 IN ARRAY item.edits LOOP
   IF octet_length(changed)-octet_length(replace(changed,edit[1],''))<>octet_length(edit[1]) THEN
    RAISE EXCEPTION 'user unblock owner replacement differs: %',item.signature USING ERRCODE='55000';
   END IF;
   changed:=replace(changed,edit[1],edit[2]);
  END LOOP;
  marker:=substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
  IF marker IS NULL OR strpos(definition,marker||original||marker)=0
    OR encode(sha256(convert_to(changed,'UTF8')),'hex') IS DISTINCT FROM item.after_digest THEN
   RAISE EXCEPTION 'user unblock owner replacement body differs: %',item.signature USING ERRCODE='55000';
  END IF;
  EXECUTE replace(definition,marker||original||marker,quote_literal(changed));
  IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p WHERE p.oid=fn)
     IS DISTINCT FROM item.after_digest THEN
   RAISE EXCEPTION 'user unblock owner installed body differs: %',item.signature USING ERRCODE='55000';
  END IF;
 END LOOP;
 IF kaname._authority_user_unblock_enrollment_storage_v1() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'user unblock owner graph differs' USING ERRCODE='55000';
 END IF;
END;
$owner_graph$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_user_unblock_full_install_v1(regrole,regrole,text,text,text,bigint,text);
DROP FUNCTION kaname.authority_user_unblock_full_execute_v1(bytea);
DROP FUNCTION kaname.authority_user_unblock_full_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text);
DROP FUNCTION kaname.authority_user_unblock_full_reserve_v1(text);
DROP FUNCTION kaname.authority_user_unblock_full_readback_v1(text,text,text,text);
DROP FUNCTION kaname.authority_user_unblock_full_hold_v1();
DROP FUNCTION kaname.authority_user_unblock_full_prepare_v1(text,text,text,text,text,text,text,jsonb,oid,text,bigint,text);
DROP FUNCTION kaname.authority_user_unblock_full_ready_v1(oid,text,text,text,text,bigint,text);
DROP FUNCTION kaname._authority_user_unblock_signed_effect_frame_v1(uuid,boolean);
DROP FUNCTION kaname._authority_user_unblock_signed_request_frame_v1();
DROP FUNCTION kaname._authority_user_unblock_full_effect_frame_v1(uuid,boolean);
DROP FUNCTION kaname._authority_user_unblock_full_request_frame_v1(boolean);
DROP FUNCTION kaname._authority_user_unblock_full_ports_v1();
DROP FUNCTION kaname._authority_user_unblock_full_profile_v1(text,text,text,bigint,text);
