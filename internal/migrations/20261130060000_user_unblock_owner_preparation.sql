-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- This owner preparation collects identity evidence before an authority decision.
-- It has no registered runtime entry, finalizer, or persistent business effect.
-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_user_unblock_prepare_v1(p_request text,p_actor_type text,p_actor text,p_target text,
    p_nonce uuid,p_revision bigint,p_digest text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE
    proof jsonb; owner_oid oid:=current_user::regrole; actor_image jsonb; target_image jsonb;
    home text; status text; target_inviter text; request_image jsonb; first_cutoff jsonb; minted_cutoff jsonb;
    members jsonb; reverse_paths jsonb; accounts jsonb; cluster_paths jsonb; scope_ids text[]; evidence jsonb;
    bound constant integer:=1024;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF current_user IS DISTINCT FROM session_user OR pg_trigger_depth()<>0
       OR current_setting('transaction_isolation')<>'read committed'
       OR current_setting('session_replication_role')<>'origin'
       OR NOT coalesce(p_request COLLATE "C" ~ '^iop[0-9abcdefghjkmnpqrstvwxyz]{17}$',false)
       OR NOT coalesce(p_target COLLATE "C" ~ '^usr[0-9abcdefghjkmnpqrstvwxyz]{17}$',false)
       OR NOT coalesce((p_actor_type='user' AND p_actor COLLATE "C" ~ '^usr[0-9abcdefghjkmnpqrstvwxyz]{17}$')
            OR (p_actor_type='service_account' AND p_actor COLLATE "C" ~ '^sva[0-9abcdefghjkmnpqrstvwxyz]{17}$'),false)
       OR p_nonce IS NULL OR p_revision IS NULL OR p_revision<0
       OR to_regclass('pg_temp.kaname_user_unblock_pending') IS NOT NULL THEN
        RAISE EXCEPTION 'invalid user unblock preparation frame' USING ERRCODE='42501';
    END IF;

    proof:=kaname.authority_protocol_attestation();
    IF proof IS NULL OR proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'protocol' IS DISTINCT FROM '1' OR proof->>'consumer_abi' IS DISTINCT FROM '2'
       OR proof->>'consumer_profile' IS DISTINCT FROM 'full' OR proof->>'consumer_finalized' IS DISTINCT FROM 'false'
       OR proof->>'invoker_oid' IS DISTINCT FROM owner_oid::text OR (proof->>'nonce')::uuid IS DISTINCT FROM p_nonce
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c WHERE c.singleton
          AND c.required_contract=c.staged_contract AND c.required_contract::text=proof->>'writer_contract'
          AND ((c.required_contract=1 AND proof->>'purpose'='participant' AND p_revision=0)
            OR (c.required_contract=2 AND proof->>'purpose'='decision')))
       OR p_digest IS DISTINCT FROM (CASE WHEN p_revision=0 THEN '' ELSE 'sha256:'|| (proof->>'model_id') END)
       OR NOT coalesce((SELECT (r.revision,r.digest,r.catalog_id)=(p_revision,p_digest,proof->>'catalog_id')
                        FROM ONLY kaname.publication_model_revision r ORDER BY r.revision DESC LIMIT 1),p_revision=0)
       OR (p_revision>0 AND NOT EXISTS(SELECT FROM ONLY kaname.authority_publication_activation
               WHERE singleton AND revision=p_revision AND NOT manual_hold)) THEN
        RAISE EXCEPTION 'user unblock preparation requires its signed identity frame' USING ERRCODE='42501';
    END IF;

    SELECT jsonb_build_object('xmin',o.xmin::text,'sha256',encode(sha256(record_send(o)),'hex'))
      INTO request_image FROM ONLY kaname.operations o
      WHERE o.id=p_request AND NOT o.done AND (o.principal_type,o.principal_id)=(p_actor_type,p_actor)
        AND o.resource_id=p_target AND o.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.UnblockUserMetadata'
        AND octet_length(o.metadata_data) BETWEEN 1 AND 256 FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'pending user unblock request differs' USING ERRCODE='42501';
    END IF;

    -- The identity row is held before its dependent memberships and both cutoff rows.
    SELECT coalesce(u.account_id,''),u.invite_status,u.invited_by,
           jsonb_build_object('xmin',u.xmin::text,'sha256',encode(sha256(record_send(u)),'hex'))
      INTO home,status,target_inviter,target_image FROM ONLY kaname.users u
      WHERE u.id=p_target AND u.invite_status IN ('BLOCKED','ACTIVE') AND u.external_id<>'' FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'user unblock identity is unavailable' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS(SELECT FROM ONLY kaname.operations o WHERE o.id=p_request AND coalesce(o.account_id,'')=home) THEN
        RAISE EXCEPTION 'user unblock request home account changed' USING ERRCODE='40001';
    END IF;

    IF p_actor_type='user' THEN
        SELECT jsonb_build_object('xmin',u.xmin::text,'sha256',encode(sha256(record_send(u)),'hex'))
          INTO actor_image FROM ONLY kaname.users u
          WHERE u.id=p_actor AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL FOR SHARE;
    ELSE
        SELECT jsonb_build_object('xmin',s.xmin::text,'sha256',encode(sha256(record_send(s)),'hex'))
          INTO actor_image FROM ONLY kaname.service_accounts s WHERE s.id=p_actor AND s.enabled FOR SHARE;
    END IF;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'user unblock actor is unavailable' USING ERRCODE='42501';
    END IF;

    -- Pin the current mirror. BLOCKED/ACTIVE only synchronizes an existing home
    -- row; promotion across accounts belongs to PENDING admission.
    IF NOT EXISTS(SELECT FROM pg_proc f JOIN pg_language l ON l.oid=f.prolang
          WHERE f.oid='kaname.membership_mirror_from_user()'::regprocedure AND f.proowner=owner_oid
            AND f.prokind='f' AND f.prorettype='trigger'::regtype AND l.lanname='plpgsql'
            AND f.provolatile='v' AND NOT f.prosecdef AND f.proconfig IS NULL
            AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')='d763127654c0d5852aee7f86d8c5f5ea4fa89464c7f1e3c7df9efbace4e6c405')
       OR (SELECT count(*) FROM pg_trigger WHERE tgfoid='kaname.membership_mirror_from_user()'::regprocedure)<>1
       OR NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='kaname.users'::regclass
           AND t.tgname='membership_mirrors_user_row' AND t.tgfoid='kaname.membership_mirror_from_user()'::regprocedure
           AND t.tgenabled='O' AND NOT t.tgisinternal AND t.tgtype=21 AND t.tgconstraint=0 AND t.tgparentid=0
           AND NOT(t.tgdeferrable OR t.tginitdeferred) AND t.tgnargs=0 AND octet_length(t.tgargs)=0
           AND t.tgqual IS NULL AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
           AND (SELECT array_agg(a.attname::text ORDER BY x.position)
                FROM unnest(t.tgattr) WITH ORDINALITY x(attnum,position)
                JOIN pg_attribute a ON a.attrelid=t.tgrelid AND a.attnum=x.attnum AND NOT a.attisdropped)
               =ARRAY['account_id','invite_status','invited_by']) THEN
        RAISE EXCEPTION 'user unblock membership mirror changed' USING ERRCODE='55000';
    END IF;

    -- The global authority frame covers signed producers. These relation locks
    -- also stabilize absence on the physical scope surfaces of this owner probe.
    LOCK TABLE ONLY kaname.memberships,ONLY kaname.accounts,ONLY kaname.relation_fact IN SHARE MODE;
    SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.account COLLATE "C"),'[]'::jsonb)
      INTO members FROM (SELECT m.id,m.account_id AS account,m.state,m.xmin::text AS xmin,
               encode(sha256(record_send(m)),'hex') AS sha256,
               coalesce(m.account_id=home AND (m.state<>'ACTIVE' OR m.invited_by IS DISTINCT FROM target_inviter),false) AS home_sync
          FROM ONLY kaname.memberships m WHERE m.user_id=p_target ORDER BY m.account_id COLLATE "C" LIMIT bound+1) x;
    SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.speaker COLLATE "C"),'[]'::jsonb)
      INTO reverse_paths FROM (SELECT f.subject AS speaker,f.xmin::text AS xmin,encode(sha256(record_send(f)),'hex') AS sha256,
          (f.condition_name<>'' OR f.condition_params<>'{}'::jsonb) AS conditioned
          FROM ONLY kaname.relation_fact f WHERE f.object_type='iam_user' AND f.object_id=p_target AND f.relation='account'
          ORDER BY f.subject COLLATE "C" LIMIT bound+1) x;
    IF jsonb_array_length(members)+jsonb_array_length(reverse_paths)>bound THEN
        RAISE EXCEPTION 'user unblock scope evidence limit exceeded' USING ERRCODE='54000';
    END IF;
    IF EXISTS(SELECT FROM jsonb_array_elements(reverse_paths) x
          WHERE x->>'conditioned' IS DISTINCT FROM 'false' OR coalesce(x->>'speaker','') COLLATE "C" !~ '^account:acc[0-9abcdefghjkmnpqrstvwxyz]{17}$') THEN
        RAISE EXCEPTION 'user unblock account pointer is unconfirmed' USING ERRCODE='42501';
    END IF;

    SELECT ARRAY(SELECT id FROM (
        SELECT nullif(home,'') AS id
        UNION SELECT x->>'account' FROM jsonb_array_elements(members) x
        UNION SELECT substring(x->>'speaker' FROM 9) FROM jsonb_array_elements(reverse_paths) x
    ) p WHERE id IS NOT NULL ORDER BY id COLLATE "C") INTO scope_ids;
    SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.id COLLATE "C"),'[]'::jsonb)
      INTO accounts FROM (SELECT a.id,a.xmin::text AS xmin,a.owner_user_id=p_target AS owns,
          encode(sha256(record_send(a)),'hex') AS sha256 FROM ONLY kaname.accounts a
          WHERE a.id=ANY(scope_ids) OR a.owner_user_id=p_target ORDER BY a.id COLLATE "C" LIMIT bound+1) x;
    IF jsonb_array_length(members)+jsonb_array_length(reverse_paths)+jsonb_array_length(accounts)>bound THEN
        RAISE EXCEPTION 'user unblock scope evidence limit exceeded' USING ERRCODE='54000';
    END IF;
    IF EXISTS(SELECT unnest(scope_ids) EXCEPT SELECT a->>'id' FROM jsonb_array_elements(accounts) a) THEN
        RAISE EXCEPTION 'user unblock account scope is unconfirmed' USING ERRCODE='42501';
    END IF;

    SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.account COLLATE "C",x.speaker COLLATE "C"),'[]'::jsonb)
      INTO cluster_paths FROM (SELECT f.object_id AS account,f.subject AS speaker,f.xmin::text AS xmin,
           encode(sha256(record_send(f)),'hex') AS sha256,
           (f.condition_name<>'' OR f.condition_params<>'{}'::jsonb) AS conditioned
        FROM ONLY kaname.relation_fact f WHERE f.object_type='account' AND f.relation='cluster'
          AND f.object_id IN(SELECT a->>'id' FROM jsonb_array_elements(accounts) a)
        ORDER BY f.object_id COLLATE "C",f.subject COLLATE "C" LIMIT bound+1) x;
    IF jsonb_array_length(members)+jsonb_array_length(reverse_paths)+jsonb_array_length(accounts)+jsonb_array_length(cluster_paths)>bound THEN
        RAISE EXCEPTION 'user unblock scope evidence limit exceeded' USING ERRCODE='54000';
    END IF;
    IF EXISTS(SELECT FROM jsonb_array_elements(cluster_paths) x
          WHERE x->>'conditioned' IS DISTINCT FROM 'false' OR x->>'speaker' IS DISTINCT FROM 'cluster:cluster_root') THEN
        RAISE EXCEPTION 'user unblock cluster pointer is unconfirmed' USING ERRCODE='42501';
    END IF;

    -- First cutoff writers lock the user-cutoff row before mirroring to minted.
    -- Permit no unresolved first-cutoff insert before taking the minted key.
    LOCK TABLE ONLY kaname.user_token_revocations IN SHARE MODE;
    SELECT jsonb_build_object('xmin',c.xmin::text,'sha256',encode(sha256(record_send(c)),'hex'),'before',c.revoke_before)
      INTO first_cutoff FROM ONLY kaname.user_token_revocations c WHERE c.user_id=p_target;
    LOCK TABLE ONLY kaname.minted_token_revocations IN ROW EXCLUSIVE MODE;
    PERFORM kaname._authority_minted_cutoff_key_v3(p_target);
    SELECT jsonb_build_object('xmin',c.xmin::text,'sha256',encode(sha256(record_send(c)),'hex'),'before',c.revoke_before)
      INTO minted_cutoff FROM ONLY kaname.minted_token_revocations c WHERE c.subject=p_target FOR SHARE;

    IF EXISTS(SELECT FROM unnest(ARRAY['kaname.users'::regclass,'kaname.operations'::regclass,
          'kaname.memberships'::regclass,'kaname.accounts'::regclass,'kaname.relation_fact'::regclass,
          'kaname.user_token_revocations'::regclass,'kaname.minted_token_revocations'::regclass]) t(id)
        WHERE NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=t.id AND c.relowner=owner_oid
          AND c.relkind='r' AND c.relpersistence='p' AND NOT(c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules)
          AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN(i.inhrelid,i.inhparent)))) THEN
        RAISE EXCEPTION 'user unblock physical scope changed' USING ERRCODE='55000';
    END IF;

    evidence:=jsonb_build_object('request',p_request,'actor_type',p_actor_type,'actor',p_actor,'target',p_target,
        'request_image',request_image,'actor_image',actor_image,'target_image',target_image,'status',status,'home',home,
        'membership_rows',members,'reverse_account_facts',reverse_paths,'account_rows',accounts,'cluster_facts',cluster_paths,
        'user_cutoff',first_cutoff,'minted_cutoff',minted_cutoff);
    CREATE TEMP TABLE pg_temp.kaname_user_unblock_pending (
        nonce uuid PRIMARY KEY, backend integer NOT NULL, transaction_id xid8 NOT NULL, invoker oid NOT NULL,
        identity jsonb NOT NULL, revision bigint NOT NULL, digest text NOT NULL, evidence jsonb NOT NULL
    ) ON COMMIT DROP;
    IF EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
        WHERE c.oid='pg_temp.kaname_user_unblock_pending'::regclass AND a.grantee<>owner_oid) THEN
        RAISE EXCEPTION 'user unblock evidence storage is not private' USING ERRCODE='42501';
    END IF;
    INSERT INTO pg_temp.kaname_user_unblock_pending
    VALUES(p_nonce,pg_backend_pid(),pg_current_xact_id(),owner_oid,proof,p_revision,p_digest,evidence);
    RETURN evidence;
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $custody$
DECLARE
    fn constant regprocedure:='kaname._authority_user_unblock_prepare_v1(text,text,text,text,uuid,bigint,text)'::regprocedure;
    item record;
BEGIN
    FOR item IN SELECT a.grantee,r.rolname FROM pg_proc f
        CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
        LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE f.oid=fn AND a.grantee<>f.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
            CASE WHEN item.grantee=0 THEN 'PUBLIC' ELSE quote_ident(item.rolname) END);
    END LOOP;
END;
$custody$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
DROP FUNCTION kaname._authority_user_unblock_prepare_v1(text,text,text,text,uuid,bigint,text);
