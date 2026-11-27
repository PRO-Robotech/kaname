-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_unblock_apply_source_v1(
 p_target text,p_actor_type text,p_actor_id text,p_scope_kind text,p_scope_id text,p_definition uuid,
 p_at timestamptz,p_binding text,p_recipient_type text,p_recipient_id text,p_rule_fp text,p_role text,
 p_binding_xmin text,p_binding_ctid text,p_role_xmin text,p_role_ctid text,p_rows integer,p_reads integer,
 p_wanted_binding text,p_wanted_role text,p_wanted_origin text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $source$
DECLARE
 proof jsonb;pending_oid oid;owner_oid oid:=current_user::regrole;verdict jsonb;used_rows integer;
 fixed_rows constant integer:=17;fixed_reads constant integer:=8;
BEGIN
 PERFORM kaname.authority_protocol_require_owner();
 IF current_user IS DISTINCT FROM session_user OR pg_trigger_depth()<>0
  OR current_setting('transaction_isolation')<>'read committed'
  OR current_setting('session_replication_role')<>'origin'
  OR p_at IS NULL OR NOT isfinite(p_at) OR coalesce(p_target,'')=''
  OR p_actor_type NOT IN ('user','service_account') OR coalesce(p_actor_id,'')=''
  OR (p_actor_type='user' AND p_actor_id=p_target)
  OR num_nonnulls(p_role,p_binding_xmin,p_binding_ctid,p_role_xmin,p_role_ctid,
                   p_wanted_binding,p_wanted_role,p_wanted_origin)<>8 THEN
  RAISE EXCEPTION 'user unblock apply requires an exact blocked human and source' USING ERRCODE='42501';
 END IF;
 IF p_rows IS NULL OR p_rows NOT BETWEEN 25 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 10 AND 4096 THEN
  RAISE EXCEPTION 'user unblock apply source budget exhausted' USING ERRCODE='54000';
 END IF;

 pending_oid:=to_regclass('pg_temp.kaname_user_unblock_pending');
 IF NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=pending_oid AND c.relowner=owner_oid
     AND c.relnamespace=pg_my_temp_schema() AND c.relkind='r' AND c.relpersistence='t'
     AND NOT(c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules))
  OR EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
             WHERE c.oid=pending_oid AND a.grantee<>owner_oid)
  OR EXISTS(SELECT FROM pg_attribute c CROSS JOIN LATERAL aclexplode(c.attacl) a
             WHERE c.attrelid=pending_oid AND a.grantee<>owner_oid) THEN
  RAISE EXCEPTION 'user unblock apply requires private preparation' USING ERRCODE='42501';
 END IF;

 proof:=kaname.authority_protocol_attestation();
 IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'mode' IS DISTINCT FROM 'global'
  OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'full'
  OR proof->>'consumer_finalized' IS DISTINCT FROM 'true' OR proof->>'invoker_oid' IS DISTINCT FROM owner_oid::text
  OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM p_at
  OR NOT EXISTS(SELECT FROM ONLY pg_temp.kaname_user_unblock_pending p
     JOIN ONLY kaname.users u ON u.id=p_target AND u.invite_status='BLOCKED'
     WHERE (p.nonce,p.backend,p.transaction_id,p.invoker)=((proof->>'nonce')::uuid,pg_backend_pid(),
              pg_current_xact_id_if_assigned(),owner_oid)
       AND p.identity-ARRAY['decision_at','consumer_finalized']=proof-ARRAY['decision_at','consumer_finalized']
       AND p.identity->>'consumer_finalized'='false' AND (p.identity->>'decision_at')::timestamptz<p_at
       AND (p.evidence->>'target',p.evidence->>'actor_type',p.evidence->>'actor',p.evidence->>'status')=
            (p_target,p_actor_type,p_actor_id,'BLOCKED')
       AND u.xmin::text=p.evidence#>>'{target_image,xmin}'
       AND encode(sha256(record_send(u)),'hex')=p.evidence#>>'{target_image,sha256}') THEN
  RAISE EXCEPTION 'user unblock apply differs from its finalized identity' USING ERRCODE='42501';
 END IF;

 -- The separate owner hold must already have stabilized all mutable inputs of
 -- the exact source. The decision clock cannot be used to initiate those waits.
 IF EXISTS(SELECT FROM unnest(ARRAY['kaname.access_bindings'::regclass,'kaname.access_binding_subjects'::regclass,
       'kaname.roles'::regclass,'kaname.authority_role_access_label_rule'::regclass,'kaname.authority_access_label_definition'::regclass,
       'kaname.groups'::regclass,'kaname.group_members'::regclass,'kaname.users'::regclass,'kaname.service_accounts'::regclass]) s(oid)
    WHERE NOT EXISTS(SELECT FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='relation' AND l.relation=s.oid
                      AND l.mode='ShareLock' AND l.granted)) THEN
  RAISE EXCEPTION 'user unblock apply sources are not held' USING ERRCODE='42501';
 END IF;

 -- Prove that the same coordinate is still carried by this blocked user
 -- (or their actual held group) on the target side of the command.
 IF NOT EXISTS(SELECT FROM ONLY kaname.access_bindings b
    JOIN ONLY kaname.roles r ON r.id=b.role_id AND r.id=p_wanted_role AND r.live
    JOIN ONLY kaname.authority_role_access_label_rule m ON m.role_id=r.id AND m.rule_fp=p_wanted_origin AND m.definition_id=p_definition
    JOIN ONLY kaname.authority_access_label_definition d ON d.id=m.definition_id
         AND (d.scope_kind,d.scope_id)=(p_scope_kind,p_scope_id)
    JOIN ONLY kaname.access_binding_subjects s ON s.binding_id=b.id
         AND (s.resource_type,s.resource_id)=(p_scope_kind,p_scope_id)
    WHERE b.id=p_wanted_binding AND (b.resource_type,b.resource_id)=(p_scope_kind,p_scope_id)
      AND b.grant_capability_version=1 AND b.status IN ('ACTIVE','PENDING') AND b.revoked_at IS NULL
      AND (b.expires_at IS NULL OR b.expires_at>p_at)
      AND ((jsonb_typeof(b.target)='object' AND NOT (b.target ? 'resources'))
           OR b.target->'resources'='[]'::jsonb)
      AND ((s.subject_type='user' AND s.subject_id=p_target)
           OR (s.subject_type='group' AND EXISTS(SELECT FROM ONLY kaname.group_members gm
               JOIN ONLY kaname.groups g ON g.id=gm.group_id WHERE gm.group_id=s.subject_id
                 AND gm.member_type='user' AND gm.member_id=p_target)))) THEN
  RAISE EXCEPTION 'user unblock apply definition is not carried by the target' USING ERRCODE='42501';
 END IF;

 verdict:=kaname._authority_access_label_source_check_v2(
  p_actor_type,p_actor_id,p_scope_kind,p_scope_id,p_definition,p_binding,p_recipient_type,p_recipient_id,p_rule_fp,
  p_at,p_rows-fixed_rows,p_role,p_binding_xmin,p_binding_ctid,p_role_xmin,p_role_ctid);
 used_rows:=fixed_rows+(verdict->>'rows')::integer;
 IF jsonb_typeof(verdict->'allowed') IS DISTINCT FROM 'boolean' OR used_rows IS NULL
  OR used_rows NOT BETWEEN 25 AND p_rows OR (verdict->>'reads')::integer IS DISTINCT FROM 2 THEN
  RAISE EXCEPTION 'user unblock apply source budget differs' USING ERRCODE='54000';
 END IF;
 RETURN jsonb_build_object('allowed',verdict->'allowed','rows',used_rows,'reads',fixed_reads+2);
END;
$source$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $custody$
DECLARE
 fn constant regprocedure:='kaname._authority_user_unblock_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text)'::regprocedure;
 item record;
BEGIN
 FOR item IN SELECT a.grantee,r.rolname FROM pg_proc f
  CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
  LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE f.oid=fn AND a.grantee<>f.proowner LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
   CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
 END LOOP;
END;
$custody$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname._authority_user_unblock_apply_source_v1(text,text,text,text,text,uuid,timestamptz,text,text,text,text,text,text,text,text,text,integer,integer,text,text,text);
