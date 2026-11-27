-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
SET LOCAL check_function_bodies = on;

-- This finite Gen1 port prepares and reads back the signed request. Its
-- reservation is not a method or Grant verdict, and cannot write any effect.
-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_unblock_gen1_prepare_v1(
    p_request text,p_actor_type text,p_actor text,p_target text,p_model text,p_catalog text,p_projector text,
    p_population jsonb,p_runtime oid,p_runtime_name text) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE started timestamptz; proof jsonb; phase text; status text; home text; pending record; seat oid;
BEGIN
 IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
   OR current_setting('session_replication_role')<>'origin'
   OR to_regclass('pg_temp.kaname_user_unblock_gen1_request') IS NOT NULL
   OR NOT coalesce(p_request COLLATE "C" ~ '^iop[0-9abcdefghjkmnpqrstvwxyz]{17}$',false)
   OR NOT coalesce(p_target COLLATE "C" ~ '^usr[0-9abcdefghjkmnpqrstvwxyz]{17}$',false)
   OR NOT coalesce((p_actor_type='user' AND p_actor COLLATE "C" ~ '^usr[0-9abcdefghjkmnpqrstvwxyz]{17}$')
       OR (p_actor_type='service_account' AND p_actor COLLATE "C" ~ '^sva[0-9abcdefghjkmnpqrstvwxyz]{17}$'),false)
   OR kaname.authority_user_unblock_closed_ready_v1(p_runtime,p_runtime_name,p_model,p_catalog,p_projector,0,'') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'user unblock requires its enrolled Gen1 request' USING ERRCODE='42501';
 END IF;
 seat:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
 IF seat IS NULL OR has_function_privilege(seat,
     'kaname.authority_protocol_enter_full_v2(text,text[],jsonb,text,text,text,text,text,jsonb)'::regprocedure,'EXECUTE') THEN
  RAISE EXCEPTION 'user unblock requires its finite participant' USING ERRCODE='42501';
 END IF;
 started:=kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],'[]'::jsonb,'identity',
     p_model,p_catalog,p_projector,'participant',p_population);
 proof:=kaname.authority_protocol_attestation();
 SELECT a.phase INTO phase FROM ONLY kaname.authority_semantic_identity a
   CROSS JOIN ONLY kaname.authority_writer_contract c
   WHERE a.singleton AND c.singleton AND (c.required_contract,c.staged_contract)=(1,1);
 IF phase IS NULL OR phase NOT IN ('prepared','active')
   OR (proof->>'kind',proof->>'mode',proof->>'writer_contract',proof->>'purpose') IS DISTINCT FROM ('identity','global','1','participant')
   OR (proof->>'protocol',proof->>'consumer_abi',proof->>'consumer_profile',proof->>'consumer_finalized') IS DISTINCT FROM ('1','2','full','false')
   OR (proof->>'model_id',proof->>'catalog_id',proof->>'projector_version') IS DISTINCT FROM (p_model,p_catalog,p_projector)
   OR (proof->>'invoker_oid')::oid IS DISTINCT FROM seat OR nullif(proof->>'nonce','') IS NULL
   OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM started
   OR kaname._authority_user_unblock_enrollment_profile_v1(p_model,p_catalog,p_projector,0,'') IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'user unblock Gen1 participant proof differs' USING ERRCODE='42501';
 END IF;
 SELECT u.invite_status,coalesce(u.account_id,'') INTO status,home FROM ONLY kaname.users u
   WHERE u.id=p_target AND u.external_id<>'' AND u.invite_status IN ('BLOCKED','ACTIVE') FOR SHARE;
 IF NOT FOUND THEN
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
 SELECT o.xmin AS version,sha256(record_send(o)) AS image INTO pending FROM ONLY kaname.operations o
   WHERE o.id=p_request AND NOT o.done AND NOT o.user_access_labels
     AND num_nonnulls(o.error_code,o.error_message,o.error_details,o.response_type,o.response_data)=0
     AND (o.principal_type,o.principal_id,o.created_by,o.resource_id,coalesce(o.account_id,''))=
       (p_actor_type,p_actor,p_actor,p_target,home)
     AND o.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.UnblockUserMetadata'
     AND octet_length(o.metadata_data) BETWEEN 1 AND 256 FOR SHARE;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'user unblock pending request differs' USING ERRCODE='42501';
 END IF;
 CREATE TEMP TABLE pg_temp.kaname_user_unblock_gen1_request (
    singleton boolean PRIMARY KEY CHECK(singleton),
    request text NOT NULL, actor_type text NOT NULL, actor text NOT NULL, target text NOT NULL, home text NOT NULL,
    status text NOT NULL, phase text NOT NULL, runtime oid NOT NULL, runtime_name text NOT NULL,
    identity jsonb NOT NULL, pending_version xid NOT NULL, pending_image bytea NOT NULL
 ) ON COMMIT DROP;
 IF EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
    WHERE c.oid='pg_temp.kaname_user_unblock_gen1_request'::regclass AND a.grantee<>current_user::regrole) THEN
  RAISE EXCEPTION 'user unblock Gen1 request storage is not private' USING ERRCODE='42501';
 END IF;
 INSERT INTO pg_temp.kaname_user_unblock_gen1_request VALUES(true,p_request,p_actor_type,p_actor,p_target,home,
    status,phase,p_runtime,p_runtime_name,proof,pending.version,pending.image);
 RETURN started;
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_unblock_gen1_readback_v1(p_request text,p_actor_type text,p_actor text,p_target text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $readback$
DECLARE proof jsonb; storage oid; held record; seat oid; metadata bytea;
BEGIN
 storage:=to_regclass('pg_temp.kaname_user_unblock_gen1_request');
 seat:=(kaname._authority_role_actor_login_current_v1()->>'invoker_oid')::oid;
 IF seat IS NULL OR pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
   OR current_setting('session_replication_role')<>'origin'
   OR NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=storage AND c.relowner=current_user::regrole
     AND c.relnamespace=pg_my_temp_schema() AND c.relkind='r' AND c.relpersistence='t'
     AND NOT(c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition)
     AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN(i.inhrelid,i.inhparent))
     AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
     AND NOT EXISTS(SELECT FROM pg_attribute x WHERE x.attrelid=c.oid AND x.attacl IS NOT NULL)) THEN
  RAISE EXCEPTION 'user unblock Gen1 preparation is unavailable' USING ERRCODE='42501';
 END IF;
 proof:=kaname.authority_protocol_attestation();
 SELECT e.* INTO STRICT held FROM ONLY pg_temp.kaname_user_unblock_gen1_request e WHERE e.singleton;
 IF (held.request,held.actor_type,held.actor,held.target) IS DISTINCT FROM (p_request,p_actor_type,p_actor,p_target)
   OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR (proof->>'invoker_oid')::oid IS DISTINCT FROM seat
   OR (proof->>'decision_at')::timestamptz<=(held.identity->>'decision_at')::timestamptz
   OR proof-ARRAY['decision_at','consumer_finalized'] IS DISTINCT FROM held.identity-ARRAY['decision_at','consumer_finalized']
   OR kaname.authority_role_actor_pair_ready_v1(held.runtime,held.runtime_name) IS DISTINCT FROM true
   OR kaname._authority_user_unblock_enrollment_profile_v1(proof->>'model_id',proof->>'catalog_id',proof->>'projector_version',0,'') IS DISTINCT FROM true
   OR NOT EXISTS(SELECT FROM ONLY kaname.authority_semantic_identity a WHERE a.singleton AND a.phase=held.phase)
     OR NOT EXISTS(SELECT FROM ONLY kaname.users u WHERE u.id=held.target AND u.invite_status=held.status
      AND coalesce(u.account_id,'')=held.home) THEN
  RAISE EXCEPTION 'user unblock Gen1 readback differs from its signed request' USING ERRCODE='42501';
 END IF;
 SELECT o.metadata_data INTO metadata FROM ONLY kaname.operations o WHERE o.id=held.request
   AND o.xmin=held.pending_version AND sha256(record_send(o))=held.pending_image;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'user unblock Gen1 pending image differs' USING ERRCODE='42501';
 END IF;
 RETURN jsonb_build_object('status',held.status,'home',held.home,'metadata',encode(metadata,'base64'));
END;
$readback$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_user_unblock_gen1_install_v1(p_runtime regrole,p_seat regrole,
    p_model text,p_catalog text,p_projector text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $install$
DECLARE seat_name name; item record; fn regprocedure;
BEGIN
 -- This owner call also drains, validates the existing closure and enrolls
 -- the isolated boolean readiness probe. An erroneous Gen1 install rolls back.
 PERFORM kaname.authority_user_unblock_closed_enroll_v1(p_runtime,p_seat,p_model,p_catalog,p_projector,0,'');
 IF NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
        WHERE c.singleton AND (c.required_contract,c.staged_contract)=(1,1))
   OR has_function_privilege(p_seat::oid,
       'kaname.authority_protocol_enter_full_v2(text,text[],jsonb,text,text,text,text,text,jsonb)'::regprocedure,'EXECUTE')
 THEN RAISE EXCEPTION 'user unblock installation requires the finite Gen1 profile' USING ERRCODE='42501'; END IF;
 SELECT e.role_name INTO STRICT seat_name FROM ONLY kaname.authority_role_actor_login e WHERE e.singleton;
 FOREACH fn IN ARRAY ARRAY[
   'kaname.authority_user_unblock_gen1_prepare_v1(text,text,text,text,text,text,text,jsonb,oid,text)'::regprocedure,
   'kaname.authority_user_unblock_gen1_readback_v1(text,text,text,text)'::regprocedure
 ] LOOP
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

-- +goose StatementBegin
DO $custody$
DECLARE item record;
BEGIN
 FOR item IN SELECT f.oid::regprocedure AS fn,a.grantee,r.rolname FROM pg_proc f
   CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
   LEFT JOIN pg_roles r ON r.oid=a.grantee
   WHERE f.pronamespace='kaname'::regnamespace AND f.proname IN('authority_user_unblock_gen1_prepare_v1',
       'authority_user_unblock_gen1_readback_v1','authority_user_unblock_gen1_install_v1') AND a.grantee<>f.proowner LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',item.fn,
      CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
 END LOOP;
END;
$custody$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname.authority_user_unblock_gen1_install_v1(regrole,regrole,text,text,text);
DROP FUNCTION kaname.authority_user_unblock_gen1_readback_v1(text,text,text,text);
DROP FUNCTION kaname.authority_user_unblock_gen1_prepare_v1(text,text,text,text,text,text,text,jsonb,oid,text);
