-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_unblock_effect_frame_v1(p_nonce uuid,p_final boolean)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $frame$
DECLARE proof jsonb;pending_oid oid;owner_oid oid:=current_user::regrole;held jsonb;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 pending_oid:=to_regclass('pg_temp.kaname_user_unblock_pending');
 IF current_user IS DISTINCT FROM session_user OR pg_trigger_depth()<>0 OR p_nonce IS NULL
  OR current_setting('transaction_isolation')<>'read committed' OR current_setting('session_replication_role')<>'origin'
  OR NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=pending_oid AND c.relowner=owner_oid
    AND c.relnamespace=pg_my_temp_schema() AND c.relkind='r' AND c.relpersistence='t'
    AND NOT(c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules))
  OR EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
    WHERE c.oid=pending_oid AND a.grantee<>owner_oid)
  OR EXISTS(SELECT FROM pg_attribute c CROSS JOIN LATERAL aclexplode(c.attacl) a
    WHERE c.attrelid=pending_oid AND a.grantee<>owner_oid) THEN
  RAISE EXCEPTION 'user unblock effect needs its private owner frame' USING ERRCODE='42501';
 END IF;
 proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'mode' IS DISTINCT FROM 'global'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
  OR (proof->>'consumer_finalized')::boolean IS DISTINCT FROM p_final
  OR proof->>'nonce' IS DISTINCT FROM p_nonce::text OR proof->>'invoker_oid' IS DISTINCT FROM owner_oid::text THEN
  RAISE EXCEPTION 'user unblock effect needs its signed identity entry' USING ERRCODE='42501';
 END IF;
 SELECT p.evidence INTO held FROM ONLY pg_temp.kaname_user_unblock_pending p
 WHERE (p.nonce,p.backend,p.transaction_id,p.invoker)=(p_nonce,pg_backend_pid(),pg_current_xact_id_if_assigned(),owner_oid)
   AND p.identity-ARRAY['decision_at','consumer_finalized']=proof-ARRAY['decision_at','consumer_finalized']
   AND p.identity->>'consumer_finalized'='false' AND p.evidence->>'status' IN ('BLOCKED','ACTIVE')
   AND ((NOT p_final AND p.identity=proof)
        OR (p_final AND (p.identity->>'decision_at')::timestamptz<(proof->>'decision_at')::timestamptz));
 IF NOT FOUND THEN
  RAISE EXCEPTION 'user unblock effect differs from reserved identity' USING ERRCODE='42501';
 END IF;
 RETURN held||jsonb_build_object('decision_at',proof->>'decision_at');
END;
$frame$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_unblock_effect_reserve_v1(p_nonce uuid,p_request text,p_audit text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $reserve$
DECLARE
 held jsonb;u kaname.users%ROWTYPE;o kaname.operations%ROWTYPE;next_user jsonb;next_memberships jsonb;entry jsonb;journal jsonb:='[]'::jsonb;mirror_sync boolean;
BEGIN
 held:=kaname._authority_user_unblock_effect_frame_v1(p_nonce,false);
 IF held ? 'effect' OR held->>'request' IS DISTINCT FROM p_request
    OR NOT coalesce(p_audit COLLATE "C" ~ '^evt_[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{20,30}$',false) THEN
  RAISE EXCEPTION 'invalid user unblock effect reservation' USING ERRCODE='42501';
 END IF;
 -- All additional effect waits precede the final clock. Exclusive mode is
 -- also enough to protect the absence of the exact audit identifier.
 LOCK TABLE ONLY kaname.users,ONLY kaname.memberships,ONLY kaname.operations,ONLY kaname.audit_outbox IN EXCLUSIVE MODE NOWAIT;
 LOCK TABLE ONLY kaname.user_login_methods IN SHARE MODE NOWAIT;
 -- Match authority_audit_id_guard_v2's namespace before the final clock.
 PERFORM pg_advisory_xact_lock(1262569298,hashtext(p_audit));
 SELECT row_data.* INTO u FROM ONLY kaname.users row_data WHERE row_data.id=held->>'target'
   AND row_data.xmin::text=held#>>'{target_image,xmin}'
   AND encode(sha256(record_send(row_data)),'hex')=held#>>'{target_image,sha256}';
 IF NOT FOUND OR u.invite_status IS DISTINCT FROM held->>'status' OR EXISTS(SELECT FROM ONLY kaname.audit_outbox a WHERE a.id=p_audit) THEN
  RAISE EXCEPTION 'user unblock target changed before effect reservation' USING ERRCODE='40001';
 END IF;
 SELECT row_data.* INTO o FROM ONLY kaname.operations row_data WHERE row_data.id=p_request AND NOT row_data.done
   AND NOT row_data.user_access_labels
   AND num_nonnulls(row_data.error_code,row_data.error_message,row_data.error_details,row_data.response_type,row_data.response_data)=0
   AND row_data.xmin::text=held#>>'{request_image,xmin}'
   AND encode(sha256(record_send(row_data)),'hex')=held#>>'{request_image,sha256}' FOR UPDATE;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'user unblock operation changed before effect reservation' USING ERRCODE='40001';
 END IF;
 IF u.recovery_path_opened_at IS NULL THEN
  PERFORM FROM ONLY kaname.user_login_methods m WHERE m.user_id=u.id AND m.kind='password' FOR KEY SHARE;
  IF NOT FOUND THEN
   RAISE EXCEPTION 'active human has no password or recovery path'
     USING ERRCODE='23503',CONSTRAINT='users_active_has_a_way_in_fk';
  END IF;
 END IF;

 next_user:=to_jsonb(u)||jsonb_build_object('invite_status','ACTIVE','expected_login_kind',
      CASE WHEN u.recovery_path_opened_at IS NULL THEN 'password' ELSE NULL END);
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
  RAISE EXCEPTION 'user unblock membership frame changed' USING ERRCODE='40001';
 END IF;

 mirror_sync:=EXISTS(SELECT FROM jsonb_array_elements(held->'membership_rows') e(value)
     WHERE e.value->>'home_sync'='true' AND e.value->>'account'=held->>'home');
 IF u.invite_status='BLOCKED' THEN
 entry:=jsonb_build_object('table','resource_journal','ordinal',1,'stamp','transaction',
  'origin',jsonb_build_object('table','users','operation','UPDATE','when','AFTER','old',to_jsonb(u),'new',next_user),
  'row',jsonb_build_object('resource_kind','iam_user','resource_id',u.id,
   'project_id',kaname.resource_journal_project('iam_user',next_user),
   'scope',kaname.resource_journal_scope('iam_user',next_user),'event_type','UPDATED','payload',jsonb_build_object('id',u.id)));
  journal:=jsonb_build_array(entry);
 ELSIF to_jsonb(u) IS DISTINCT FROM next_user THEN
  RAISE EXCEPTION 'active user unblock must keep the identity image' USING ERRCODE='40001';
 END IF;
 PERFORM kaname._authority_sequence_reserve_v3('resource',journal,16);
 PERFORM kaname._authority_sequence_freeze_v3(jsonb_build_object('mode','user_unblock','request',p_request));
 UPDATE ONLY pg_temp.kaname_user_unblock_pending p SET evidence=p.evidence||jsonb_build_object('effect',jsonb_build_object(
     'audit',p_audit,'old_user',to_jsonb(u),'new_user',next_user,'pending',to_jsonb(o),'new_memberships',next_memberships,'mirror_sync',mirror_sync))
 WHERE p.nonce=p_nonce;
END;
$reserve$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_unblock_effect_v1(p_nonce uuid,p_request text,p_at timestamptz,p_response bytea)
RETURNS bytea LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $write$
DECLARE
 held jsonb;effect jsonb;program jsonb;uid text;account text;audit_id text;actual jsonb;
 saved_first jsonb;saved_minted jsonb;journal_size integer;outcome kaname.operations%ROWTYPE;audit kaname.audit_outbox%ROWTYPE;
BEGIN
 held:=kaname._authority_user_unblock_effect_frame_v1(p_nonce,true);
 effect:=held->'effect'; uid:=held->>'target'; account:=held->>'home'; audit_id:=effect->>'audit';
 program:=kaname._authority_sequence_store_v3();
 journal_size:=CASE held->>'status' WHEN 'BLOCKED' THEN 1 ELSE 0 END;
 IF p_at IS NULL OR p_at IS DISTINCT FROM (held->>'decision_at')::timestamptz OR p_request IS DISTINCT FROM held->>'request'
  OR jsonb_typeof(effect) IS DISTINCT FROM 'object' OR coalesce(octet_length(p_response),0) NOT BETWEEN 1 AND 8388608
  OR p_at<(effect#>>'{pending,modified_at}')::timestamptz
  OR program->>'family' IS DISTINCT FROM 'resource' OR program->>'frozen_mode' IS DISTINCT FROM 'user_unblock'
  OR program#>>'{frozen,request}' IS DISTINCT FROM p_request OR program->>'nonce' IS DISTINCT FROM p_nonce::text
  OR program->>'maximum_count' IS DISTINCT FROM journal_size::text OR program->>'selected_count' IS NOT NULL
  OR (journal_size=1 AND (
    program#>'{maximum,0,origin,old}' IS DISTINCT FROM effect->'old_user'
    OR program#>'{maximum,0,origin,new}' IS DISTINCT FROM effect->'new_user'))
  OR (journal_size=0 AND (effect->'old_user' IS DISTINCT FROM effect->'new_user' OR program->'maximum' IS DISTINCT FROM '[]'::jsonb)) THEN
  RAISE EXCEPTION 'user unblock effect has no exact final decision' USING ERRCODE='42501';
 END IF;
 PERFORM kaname._authority_sequence_select_v3(CASE WHEN journal_size=1 THEN ARRAY[1] ELSE ARRAY[]::integer[] END,p_at);

 IF journal_size=1 OR (effect->>'mirror_sync')::boolean IS TRUE THEN
  -- Setting the same ACTIVE state only invokes the pinned home mirror.
  -- The journal trigger is conditional on a changed physical user image.
  UPDATE ONLY kaname.users u SET invite_status='ACTIVE' WHERE u.id=uid AND to_jsonb(u)=effect->'old_user'
  RETURNING to_jsonb(u) INTO actual;
 ELSE
  SELECT to_jsonb(u) INTO actual FROM ONLY kaname.users u WHERE u.id=uid;
 END IF;
 IF actual IS DISTINCT FROM effect->'new_user' THEN
  RAISE EXCEPTION 'user unblock output identity differs' USING ERRCODE='40001';
 END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY m.account_id COLLATE "C"),'[]'::jsonb)
 INTO actual FROM ONLY kaname.memberships m WHERE m.user_id=uid;
 IF actual IS DISTINCT FROM effect->'new_memberships' THEN
  RAISE EXCEPTION 'user unblock output membership differs' USING ERRCODE='40001';
 END IF;
 SELECT jsonb_build_object('xmin',c.xmin::text,'sha256',encode(sha256(record_send(c)),'hex'),'before',c.revoke_before)
 INTO saved_first FROM ONLY kaname.user_token_revocations c WHERE c.user_id=uid;
 SELECT jsonb_build_object('xmin',c.xmin::text,'sha256',encode(sha256(record_send(c)),'hex'),'before',c.revoke_before)
 INTO saved_minted FROM ONLY kaname.minted_token_revocations c WHERE c.subject=uid;
 IF coalesce(saved_first,'null'::jsonb) IS DISTINCT FROM held->'user_cutoff'
  OR coalesce(saved_minted,'null'::jsonb) IS DISTINCT FROM held->'minted_cutoff' THEN
  RAISE EXCEPTION 'user unblock must preserve both cutoffs' USING ERRCODE='40001';
 END IF;

 INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload,status,attempts,created_at,next_attempt_at)
 VALUES(audit_id,'iam.user.unblocked',nullif(account,''),jsonb_build_object('actor',held->>'actor',
   'resource_type','user','resource_id',uid,'account_id',account,'invite_status','ACTIVE'),'pending',0,p_at,p_at)
 RETURNING * INTO audit;
 IF (audit.id,audit.event_type,audit.tenant_account_id,audit.status,audit.attempts,audit.created_at,audit.next_attempt_at)
   IS DISTINCT FROM (audit_id,'iam.user.unblocked',nullif(account,''),'pending',0,p_at,p_at)
  OR audit.event_payload IS DISTINCT FROM jsonb_build_object('actor',held->>'actor','resource_type','user',
          'resource_id',uid,'account_id',account,'invite_status','ACTIVE')
  OR num_nonnulls(audit.sent_at,audit.last_error)<>0 THEN
  RAISE EXCEPTION 'user unblock audit row differs' USING ERRCODE='40001';
 END IF;
 UPDATE ONLY kaname.operations o SET done=true,modified_at=p_at,
     response_type='type.googleapis.com/kaname.cloud.iam.v1.User',response_data=p_response
 WHERE o.id=p_request AND NOT o.done AND to_jsonb(o)=effect->'pending'
 RETURNING o.* INTO outcome;
 IF NOT FOUND OR to_jsonb(outcome) IS DISTINCT FROM (effect->'pending')||jsonb_build_object(
    'done',true,'modified_at',p_at,'response_type','type.googleapis.com/kaname.cloud.iam.v1.User','response_data',p_response) THEN
  RAISE EXCEPTION 'user unblock terminal operation differs' USING ERRCODE='40001';
 END IF;
 DELETE FROM ONLY pg_temp.kaname_user_unblock_pending p WHERE p.nonce=p_nonce;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'user unblock effect already consumed' USING ERRCODE='42501';
 END IF;
 RETURN outcome.response_data;
END;
$write$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $custody$
DECLARE fn regprocedure;item record;
BEGIN
 FOREACH fn IN ARRAY ARRAY[
  'kaname._authority_user_unblock_effect_frame_v1(uuid,boolean)'::regprocedure,
  'kaname._authority_user_unblock_effect_reserve_v1(uuid,text,text)'::regprocedure,
  'kaname._authority_user_unblock_effect_v1(uuid,text,timestamptz,bytea)'::regprocedure] LOOP
  FOR item IN SELECT a.grantee,r.rolname FROM pg_proc f
   CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
   LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE f.oid=fn AND a.grantee<>f.proowner LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
    CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
  END LOOP;
 END LOOP;
END;
$custody$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname._authority_user_unblock_effect_v1(uuid,text,timestamptz,bytea);
DROP FUNCTION kaname._authority_user_unblock_effect_reserve_v1(uuid,text,text);
DROP FUNCTION kaname._authority_user_unblock_effect_frame_v1(uuid,boolean);
