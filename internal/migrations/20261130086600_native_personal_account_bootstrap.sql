-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();


CREATE TABLE kaname.authority_personal_bootstrap_ticket (
    id uuid PRIMARY KEY,
    secret_bytes bytea NOT NULL CHECK(octet_length(secret_bytes)=32),
    runtime_oid oid NOT NULL,
    runtime_name name NOT NULL,
    executor_oid oid NOT NULL,
    executor_name name NOT NULL,
    branch text NOT NULL CHECK(branch IN ('fresh','verification','recovery')),
    user_id text,
    expires_at timestamptz NOT NULL,
    held_backend integer,
    held_transaction xid8,
    CHECK(runtime_oid<>executor_oid),
    CHECK((branch='fresh' AND user_id IS NULL) OR
          (branch<>'fresh' AND user_id IS NOT NULL AND user_id COLLATE "C" ~ '^usr[a-zA-Z0-9_-]{1,61}$')),
    CHECK((held_backend IS NULL)=(held_transaction IS NULL))
);

ALTER TABLE ONLY kaname.authority_personal_bootstrap_ticket ALTER COLUMN secret_bytes SET STATISTICS 0;
CREATE INDEX authority_personal_bootstrap_ticket_expiry
    ON kaname.authority_personal_bootstrap_ticket (expires_at,id);

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_personal_bootstrap_ticket_hmac_v1(p_key bytea,p_message bytea)
RETURNS bytea
LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $ticket_hmac$
DECLARE
    effective_key bytea;
    key_block bytea;
    ipad bytea;
    opad bytea;
    byte_index integer;
    key_byte integer;
BEGIN
    IF p_key IS NULL OR p_message IS NULL THEN RETURN NULL; END IF;
    effective_key:=CASE WHEN octet_length(p_key)>64 THEN sha256(p_key) ELSE p_key END;
    key_block:=effective_key||decode(repeat('00',64-octet_length(effective_key)),'hex');
    ipad:=key_block;
    opad:=key_block;
    FOR byte_index IN 0..63 LOOP
        key_byte:=get_byte(key_block,byte_index);
        ipad:=set_byte(ipad,byte_index,key_byte # 54);
        opad:=set_byte(opad,byte_index,key_byte # 92);
    END LOOP;
    RETURN sha256(opad||sha256(ipad||p_message));
END;
$ticket_hmac$;
-- +goose StatementEnd

-- Finite executor only. The caller must issue this as its own autocommit
-- statement, outside the primary transaction. Discard expired rows
-- without taking any identity, account or authority protocol lock.
-- +goose StatementBegin
CREATE FUNCTION kaname.authority_personal_bootstrap_ticket_issue_v1(p_branch text,p_user_id text)
RETURNS TABLE(ticket_id uuid,secret bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ticket_issue$
DECLARE
    enrolled kaname.authority_account_create_executor%ROWTYPE;
    issued_at timestamptz;
BEGIN
    SELECT e.* INTO enrolled FROM ONLY kaname.authority_account_create_executor e
    WHERE e.singleton AND e.executor_oid=session_user::regrole::oid AND e.executor_name=session_user;
    IF NOT FOUND OR current_setting('role')<>'none'
       OR pg_current_xact_id_if_assigned() IS NOT NULL
       OR kaname.authority_personal_bootstrap_ready_v1() IS DISTINCT FROM true
       OR p_branch IS NULL OR p_branch NOT IN ('fresh','verification','recovery')
       OR (p_branch='fresh' AND p_user_id IS NOT NULL)
       OR (p_branch<>'fresh' AND (p_user_id IS NULL OR p_user_id COLLATE "C" !~ '^usr[a-zA-Z0-9_-]{1,61}$')) THEN
        RAISE EXCEPTION 'personal bootstrap ticket issuer or branch unavailable' USING ERRCODE='42501';
    END IF;

    issued_at:=clock_timestamp();
    WITH candidates AS MATERIALIZED (
        SELECT t.id FROM ONLY kaname.authority_personal_bootstrap_ticket t
        WHERE t.expires_at<=issued_at ORDER BY t.expires_at,t.id LIMIT 32
    ), locked AS MATERIALIZED (
        SELECT t.id FROM candidates c JOIN ONLY kaname.authority_personal_bootstrap_ticket t ON t.id=c.id
        WHERE t.expires_at<=issued_at FOR UPDATE OF t SKIP LOCKED
    )
    DELETE FROM ONLY kaname.authority_personal_bootstrap_ticket t
    USING locked WHERE t.id=locked.id AND t.expires_at<=issued_at;

    ticket_id:=gen_random_uuid();
    secret:=uuid_send(gen_random_uuid())||uuid_send(gen_random_uuid());
    INSERT INTO kaname.authority_personal_bootstrap_ticket
        (id,secret_bytes,runtime_oid,runtime_name,executor_oid,executor_name,branch,user_id,expires_at)
    VALUES(ticket_id,secret,enrolled.runtime_oid,enrolled.runtime_name,enrolled.executor_oid,enrolled.executor_name,
        p_branch,p_user_id,issued_at+interval '5 minutes');
    RETURN NEXT;
END;
$ticket_issue$;
-- +goose StatementEnd

-- A matching name, OID and enrollment are necessary before holding a row.
-- The outer owner-private command supplies the closed branch and subject.
-- The selected ticket remains locked until this primary attempt finishes.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_personal_bootstrap_ticket_hold_v1(p_ticket uuid,p_branch text,p_user_id text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ticket_hold$
DECLARE enrolled kaname.authority_account_create_executor%ROWTYPE;
BEGIN
    SELECT e.* INTO enrolled FROM ONLY kaname.authority_account_create_executor e
    WHERE e.singleton AND e.runtime_oid=session_user::regrole::oid AND e.runtime_name=session_user;
    IF NOT FOUND OR current_setting('role')<>'none'
       OR kaname.authority_personal_bootstrap_ready_v1() IS DISTINCT FROM true
    THEN
        RAISE EXCEPTION 'personal bootstrap ticket unavailable' USING ERRCODE='42501';
    END IF;
    PERFORM 1 FROM ONLY kaname.authority_personal_bootstrap_ticket t
    WHERE t.id=p_ticket AND t.branch=p_branch AND t.user_id IS NOT DISTINCT FROM p_user_id
      AND (t.runtime_oid,t.runtime_name,t.executor_oid,t.executor_name)
        =(enrolled.runtime_oid,enrolled.runtime_name,enrolled.executor_oid,enrolled.executor_name)
      AND t.expires_at>clock_timestamp() AND t.held_transaction IS NULL
    FOR UPDATE OF t NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'personal bootstrap ticket unavailable' USING ERRCODE='42501';
    END IF;
    UPDATE ONLY kaname.authority_personal_bootstrap_ticket t
    SET held_backend=pg_backend_pid(),held_transaction=pg_current_xact_id() WHERE t.id=p_ticket;
END;
$ticket_hold$;
-- +goose StatementEnd

-- The outer command derives the digest itself from the signed transaction,
-- exact intent and final clock. The request contributes only the HMAC.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_personal_bootstrap_ticket_spend_v1(p_ticket uuid,p_digest bytea,p_mac bytea)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $ticket_spend$
DECLARE
    ticket_key bytea;
    expected bytea;
    difference integer:=0;
    byte_index integer;
BEGIN
    IF current_setting('role')<>'none' OR kaname.authority_personal_bootstrap_ready_v1() IS DISTINCT FROM true
       OR octet_length(p_digest) IS DISTINCT FROM 32
       OR octet_length(p_mac) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'personal bootstrap ticket unavailable' USING ERRCODE='42501';
    END IF;
    SELECT t.secret_bytes INTO ticket_key FROM ONLY kaname.authority_personal_bootstrap_ticket t
    JOIN ONLY kaname.authority_account_create_executor e ON e.singleton
      AND (e.runtime_oid,e.runtime_name,e.executor_oid,e.executor_name)
        =(t.runtime_oid,t.runtime_name,t.executor_oid,t.executor_name)
    WHERE t.id=p_ticket AND t.runtime_oid=session_user::regrole::oid AND t.runtime_name=session_user
      AND t.held_backend=pg_backend_pid() AND t.held_transaction=pg_current_xact_id_if_assigned()
      AND t.expires_at>clock_timestamp();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'personal bootstrap ticket unavailable' USING ERRCODE='42501';
    END IF;
    expected:=kaname._authority_personal_bootstrap_ticket_hmac_v1(ticket_key,p_digest);
    FOR byte_index IN 0..31 LOOP
        difference:=difference | (get_byte(expected,byte_index) # get_byte(p_mac,byte_index));
    END LOOP;
    IF difference<>0 THEN
        RAISE EXCEPTION 'personal bootstrap ticket unavailable' USING ERRCODE='42501';
    END IF;
    DELETE FROM ONLY kaname.authority_personal_bootstrap_ticket t WHERE t.id=p_ticket;
END;
$ticket_spend$;
-- +goose StatementEnd

-- Discard default table ACL grants. The function ACL pass below keeps the
-- internal ticket helpers private and the installer grants the issuer to the seat.
-- +goose StatementBegin
DO $ticket_acl$
DECLARE grant_row record;
BEGIN
    FOR grant_row IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_class c
      CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
      LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
      WHERE c.oid='kaname.authority_personal_bootstrap_ticket'::regclass AND a.grantee<>c.relowner
    LOOP EXECUTE format('REVOKE ALL ON TABLE kaname.authority_personal_bootstrap_ticket FROM %s CASCADE',
        CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END); END LOOP;
END;
$ticket_acl$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_personal_bootstrap_frontier_v1(p_intent jsonb) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $personal_frontier$
DECLARE
    held_account_id text:=p_intent->>'AccountID';
    held_user_id text:=p_intent->>'UserID';
    held_identity_id text:=p_intent->>'ExternalID';
    keys text[];
    key_hash integer;
    sequence_id regclass;
    previous_timeout text:=current_setting('lock_timeout');
BEGIN
    -- Capture, FK/unique checks, identity transitions, Grant folds, queues,
    -- session/credential writes and deferred quota effects use this frontier.
    -- Acquisition never waits behind a pre-existing writer or row locker.
    LOCK TABLE ONLY kaname.access_binding_emitted_tuples,
        ONLY kaname.access_binding_subjects, ONLY kaname.access_binding_target_members,
        ONLY kaname.access_bindings, ONLY kaname.access_key_challenges,
        ONLY kaname.account_admission_rate_limits, ONLY kaname.accounts,
        ONLY kaname.audit_outbox, ONLY kaname.authority_binding_epoch,
        ONLY kaname.authority_policy_carrier_pending, ONLY kaname.authority_policy_epoch,
        ONLY kaname.authority_role_access_label_rule,
        ONLY kaname.catalog_module, ONLY kaname.catalog_resource, ONLY kaname.catalog_verb,
        ONLY kaname.cluster_admin_grants, ONLY kaname.clusters,
        ONLY kaname.email_verification_codes, ONLY kaname.fga_outbox, ONLY kaname.grant_delegations,
        ONLY kaname.group_members, ONLY kaname.groups,
        ONLY kaname.human_first_authentications, ONLY kaname.human_sessions,
        ONLY kaname.identity_admission_windows, ONLY kaname.identity_journal,
        ONLY kaname.invite_mail_outbox, ONLY kaname.invite_mail_windows,
        ONLY kaname.issued_account_ids, ONLY kaname.issued_user_ids,
        ONLY kaname.login_failures, ONLY kaname.memberships, ONLY kaname.minted_token_revocations,
        ONLY kaname.object_project_binding, ONLY kaname.own_ceilings,
        ONLY kaname.producer_source_receipt, ONLY kaname.project_resource_quotas, ONLY kaname.projects,
        ONLY kaname.public_read_publication, ONLY kaname.recovery_codes, ONLY kaname.recovery_completions,
        ONLY kaname.registration_account_writer_assignment, ONLY kaname.registration_account_writer_switch,
        ONLY kaname.registration_legacy_cluster_writer_identity,
        ONLY kaname.relation_fact, ONLY kaname.resource_journal, ONLY kaname.resource_mirror,
        ONLY kaname.resource_parent_edge, ONLY kaname.resource_reconcile_outbox,
        ONLY kaname.resource_registration_pointer, ONLY kaname.resource_registration_retirement,
        ONLY kaname.resource_registration_scope, ONLY kaname.role_bind_role_rule,
        ONLY kaname.role_create_binding_rule, ONLY kaname.role_rule_ref, ONLY kaname.role_rule_selectors,
        ONLY kaname.role_selector_verbs_pending, ONLY kaname.role_verb, ONLY kaname.roles,
        ONLY kaname.service_accounts, ONLY kaname.subject_change_outbox,
        ONLY kaname.user_access_keys, ONLY kaname.user_login_methods, ONLY kaname.user_oauth_clients,
        ONLY kaname.users IN EXCLUSIVE MODE NOWAIT;
    LOCK TABLE kaname.resource_scope_edge IN ACCESS SHARE MODE NOWAIT;

    IF NOT pg_try_advisory_xact_lock(hashtextextended('kaname.resource_registration_writers',0))
       OR NOT pg_try_advisory_xact_lock(hashtext('iam:bootstrap:'||held_user_id)) THEN
        RAISE EXCEPTION 'personal bootstrap source frontier is busy' USING ERRCODE='P1034';
    END IF;
    keys:=ARRAY[
        kaname._authority_crud_unique_key_v3('accounts',jsonb_build_object('id',held_account_id)),
        kaname._authority_crud_unique_key_v3('projects',jsonb_build_object('id',p_intent->>'ProjectID')),
        kaname._authority_crud_unique_key_v3('issued_account_ids',jsonb_build_object('id',held_account_id)),
        kaname._authority_crud_unique_key_v3('project_resource_quotas',
            jsonb_build_object('carrier_type','identity','carrier_id',held_identity_id,'kind','iam.account')),
        kaname._authority_crud_unique_key_v3('identity_admission_windows',
            jsonb_build_object('carrier_id',held_identity_id,'kind','iam.account'))
    ];
    IF p_intent->'Fresh'='true'::jsonb THEN
        keys:=array_append(keys,kaname._authority_crud_unique_key_v3('project_resource_quotas',
            jsonb_build_object('carrier_type','iam.user','carrier_id',held_user_id,'kind','iam.user.credential')));
    END IF;
    FOR key_hash IN SELECT DISTINCT hashtext(k) FROM unnest(keys) k ORDER BY 1 LOOP
        IF NOT pg_try_advisory_xact_lock(1262569303,key_hash) THEN
            RAISE EXCEPTION 'personal bootstrap unique frontier is busy' USING ERRCODE='P1034';
        END IF;
    END LOOP;

    -- PostgreSQL does not support LOCK TABLE for sequences. Match the native
    -- protocol's nextval admission while the caller is still before its clock,
    -- and bound a concurrent sequence DDL wait. Unused IDs can leave gaps.
    PERFORM set_config('lock_timeout','1ms',true);
    FOREACH sequence_id IN ARRAY ARRAY[
        'kaname.fga_outbox_id_seq'::regclass,
        'kaname.invite_mail_outbox_id_seq'::regclass,
        'kaname.resource_journal_sequence_no_seq'::regclass,
        'kaname.resource_reconcile_outbox_id_seq'::regclass,
        'kaname.subject_change_outbox_id_seq'::regclass]
    LOOP
        IF NOT EXISTS (SELECT FROM pg_catalog.pg_locks l WHERE l.pid=pg_backend_pid()
            AND l.locktype='relation' AND l.relation=sequence_id AND l.mode='RowExclusiveLock' AND l.granted) THEN
            PERFORM nextval(sequence_id);
        END IF;
    END LOOP;
    PERFORM set_config('lock_timeout',previous_timeout,true);
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'personal bootstrap physical frontier is busy' USING ERRCODE='P1034';
END;
$personal_frontier$;
-- +goose StatementEnd

-- The private caller has already verified the held invitation/code before
-- this check. That receipt, not the final rows, owns the OLD values.
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_personal_bootstrap_complete_v1(p_intent jsonb) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $personal_complete$
DECLARE
    held_attempt_xid xid:=mod(pg_current_xact_id()::text::numeric,4294967296)::text::xid;
    held_fresh boolean:=(p_intent->>'Fresh')::boolean;
    held_owner_id text:=p_intent->>'UserID';
    held_account_id text:=p_intent->>'AccountID';
    held_project_id text:=p_intent->>'ProjectID';
    held_owner_binding text:=p_intent->>'OwnerBindingID';
    held_project_binding text:=p_intent->>'ProjectBindingID';
    held_home_account text:=CASE WHEN held_fresh THEN held_account_id ELSE p_intent->>'PreviousAccount' END;
    held_actor_id text:=p_intent->>'Actor';
    held_owner_role constant text:='rol72122ce96bfec66e2';
    held_admin_role constant text:='rol21232f297a57a5a74';
    member record;
    fact record;
    effects jsonb;
    expected_audit jsonb;
BEGIN
    IF (SELECT count(*) FROM ONLY kaname.users u WHERE u.xmin=held_attempt_xid)<>1
       OR NOT EXISTS(SELECT FROM ONLY kaname.users u WHERE u.id=held_owner_id AND u.xmin=held_attempt_xid
           AND u.account_id=held_home_account AND u.email=p_intent->>'Email' AND u.external_id=p_intent->>'ExternalID'
           AND u.invite_status='ACTIVE' AND ((u.email_verified_at IS NULL)=held_fresh)
           AND (NOT held_fresh OR (u.labels='{}'::jsonb AND u.invited_by IS NULL AND u.invite_expires_at IS NULL)))
       OR NOT EXISTS(SELECT FROM ONLY kaname.identity_journal j WHERE j.identity=p_intent->>'ExternalID')
       OR (held_fresh AND NOT EXISTS(SELECT FROM ONLY kaname.issued_user_ids u WHERE u.id=held_owner_id AND u.xmin=held_attempt_xid))
       OR (held_fresh AND NOT EXISTS(SELECT FROM ONLY kaname.memberships m WHERE m.user_id=held_owner_id
           AND m.account_id=held_home_account AND m.state='ACTIVE' AND m.xmin=held_attempt_xid))
       OR EXISTS(SELECT FROM ONLY kaname.memberships m WHERE m.xmin=held_attempt_xid
           AND (m.user_id<>held_owner_id OR m.state<>'ACTIVE' OR (held_fresh AND m.account_id<>held_account_id))) THEN
        RAISE EXCEPTION 'personal bootstrap identity or membership differs' USING ERRCODE='42501';
    END IF;
    IF (SELECT count(*) FROM ONLY kaname.accounts a WHERE a.xmin=held_attempt_xid)<>1
       OR NOT EXISTS(SELECT FROM ONLY kaname.accounts a WHERE a.id=held_account_id AND a.xmin=held_attempt_xid
           AND a.owner_user_id=held_owner_id AND (p_intent->'Names') ? a.name
           AND a.description='' AND a.labels='{}'::jsonb AND a.access_labels='{}'::jsonb)
       OR NOT EXISTS(SELECT FROM ONLY kaname.issued_account_ids a WHERE a.id=held_account_id AND a.xmin=held_attempt_xid)
       OR (SELECT count(*) FROM ONLY kaname.projects p WHERE p.xmin=held_attempt_xid)<>1
       OR NOT EXISTS(SELECT FROM ONLY kaname.projects p WHERE p.id=held_project_id AND p.xmin=held_attempt_xid
           AND p.account_id=held_account_id AND p.name='default' AND p.description=''
           AND p.labels='{}'::jsonb AND p.access_labels='{}'::jsonb) THEN
        RAISE EXCEPTION 'personal bootstrap account or project differs' USING ERRCODE='42501';
    END IF;
    IF (SELECT count(*) FROM ONLY kaname.access_bindings b WHERE b.xmin=held_attempt_xid)<>2
       OR (SELECT count(*) FROM ONLY kaname.access_binding_subjects s WHERE s.xmin=held_attempt_xid)<>2
       OR (SELECT count(*) FROM ONLY kaname.access_binding_emitted_tuples l WHERE l.xmin=held_attempt_xid)<>4
       OR EXISTS(SELECT FROM ONLY kaname.access_binding_target_members m
           WHERE m.binding_id IN (held_owner_binding,held_project_binding) OR m.xmin=held_attempt_xid) THEN
        RAISE EXCEPTION 'personal bootstrap self-binding population differs' USING ERRCODE='42501';
    END IF;
    FOR member IN SELECT * FROM (VALUES
        (held_owner_binding,'account',held_account_id,held_owner_role,2,true,held_actor_id,'owner'),
        (held_project_binding,'project',held_project_id,held_admin_role,3,false,'','admin')
    ) b(id,kind,resource,role_id,scope_n,protected,granted_by,relation)
    LOOP
        IF NOT EXISTS(SELECT FROM ONLY kaname.access_bindings b WHERE b.id=member.id AND b.xmin=held_attempt_xid
              AND b.subject_type='user' AND b.subject_id=held_owner_id AND b.role_id=member.role_id
              AND (b.resource_type,b.resource_id,b.scope,b.deletion_protection,b.granted_by_user_id)
                  =(member.kind,member.resource,member.scope_n,member.protected,member.granted_by)
              AND b.status='ACTIVE' AND b.expires_at IS NULL AND b.revoked_at IS NULL
              AND b.labels='{}'::jsonb AND b.target='{"allInScope":true}'::jsonb AND b.target_digest='all'
              AND b.granted_relation='' AND NOT b.is_system AND b.grant_capability_version=0 AND b.delegation_id IS NULL)
           OR (SELECT count(*) FROM ONLY kaname.access_binding_subjects s
              WHERE s.binding_id=member.id AND s.xmin=held_attempt_xid AND s.ordinal=0
                AND s.subject_type='user' AND s.subject_id=held_owner_id
                AND (s.resource_type,s.resource_id)=(member.kind,member.resource))<>1
           OR (SELECT count(*) FROM ONLY kaname.access_binding_emitted_tuples l WHERE l.binding_id=member.id)<>2
           OR (SELECT count(*) FROM ONLY kaname.access_binding_emitted_tuples l
               WHERE l.binding_id=member.id AND l.xmin=held_attempt_xid AND l.source='binding'
                 AND l.member_object_type='' AND l.member_object_id=''
                 AND ((l.fga_user,l.relation,l.object)=('user:'||held_owner_id,member.relation,member.kind||':'||member.resource)
                   OR (l.fga_user,l.relation,l.object)=(member.kind||':'||member.resource,member.kind,'iam_access_binding:'||member.id)))<>2 THEN
            RAISE EXCEPTION 'personal bootstrap self-binding differs' USING ERRCODE='42501';
        END IF;
    END LOOP;

    effects:=jsonb_build_array(
        jsonb_build_array('user:'||held_owner_id,'owner','account:'||held_account_id),
        jsonb_build_array('user:'||held_owner_id,'subject','iam_user:'||held_owner_id),
        jsonb_build_array('account:'||held_account_id,'account','iam_user:'||held_owner_id),
        jsonb_build_array('account:'||held_account_id,'account','project:'||held_project_id),
        jsonb_build_array('account:'||held_account_id,'account','iam_access_binding:'||held_owner_binding),
        jsonb_build_array('cluster:cluster_root','cluster','account:'||held_account_id),
        jsonb_build_array('cluster:cluster_root','cluster','project:'||held_project_id),
        jsonb_build_array('user:'||held_owner_id,'admin','project:'||held_project_id),
        jsonb_build_array('project:'||held_project_id,'project','iam_access_binding:'||held_project_binding));
    IF NOT held_fresh THEN
        effects:=effects||jsonb_build_array(jsonb_build_array('account:'||held_home_account,'account','iam_user:'||held_owner_id));
    END IF;
    IF (SELECT count(*) FROM ONLY kaname.fga_outbox f WHERE f.xmin=held_attempt_xid)<>jsonb_array_length(effects) THEN
        RAISE EXCEPTION 'personal bootstrap FGA event population differs' USING ERRCODE='42501';
    END IF;
    FOR fact IN SELECT value->>0 AS subject,value->>1 AS relation,value->>2 AS object
        FROM jsonb_array_elements(effects)
    LOOP
        IF (SELECT count(*) FROM ONLY kaname.fga_outbox f WHERE f.xmin=held_attempt_xid AND f.event_type='fga.tuple.write'
            AND f.payload=jsonb_build_object('user',fact.subject,'relation',fact.relation,'object',fact.object))<>1
           OR NOT EXISTS(SELECT FROM ONLY kaname.relation_fact f WHERE f.object_type=split_part(fact.object,':',1)
              AND f.object_id=split_part(fact.object,':',2) AND f.subject=fact.subject AND f.relation=fact.relation
              AND f.condition_name='' AND f.condition_params='{}'::jsonb) THEN
            RAISE EXCEPTION 'personal bootstrap structural fact differs' USING ERRCODE='42501';
        END IF;
    END LOOP;
    IF EXISTS(SELECT FROM ONLY kaname.relation_fact f WHERE f.xmin=held_attempt_xid AND NOT EXISTS (
        SELECT FROM jsonb_array_elements(effects) e(value)
        WHERE (f.subject,f.relation,f.object_type||':'||f.object_id)=(e.value->>0,e.value->>1,e.value->>2)
          AND f.condition_name='' AND f.condition_params='{}'::jsonb)) THEN
        RAISE EXCEPTION 'personal bootstrap has an additional folded fact' USING ERRCODE='42501';
    END IF;

    FOR member IN SELECT * FROM (VALUES
        ('account',held_account_id,'CREATED'),
        ('project',held_project_id,'CREATED'),
        ('iam_access_binding',held_owner_binding,'CREATED'),
        ('iam_access_binding',held_project_binding,'CREATED'),
        ('iam_user',held_owner_id,CASE WHEN held_fresh THEN 'CREATED' ELSE 'UPDATED' END)
    ) j(kind,id,event)
    LOOP
        IF (SELECT count(*) FROM ONLY kaname.resource_journal j WHERE j.xmin=held_attempt_xid
              AND (j.resource_kind,j.resource_id,j.event_type)=(member.kind,member.id,member.event)
              AND j.payload->>'id'=member.id) < 1 THEN
            RAISE EXCEPTION 'personal bootstrap resource journal differs' USING ERRCODE='42501';
        END IF;
    END LOOP;
    IF EXISTS(SELECT FROM ONLY kaname.resource_journal j WHERE j.xmin=held_attempt_xid AND
          (j.resource_kind,j.resource_id) NOT IN (('account',held_account_id),('project',held_project_id),
            ('iam_access_binding',held_owner_binding),('iam_access_binding',held_project_binding),('iam_user',held_owner_id))) THEN
        RAISE EXCEPTION 'personal bootstrap has an additional resource journal entry' USING ERRCODE='42501';
    END IF;

    expected_audit:=jsonb_build_object('actor',held_actor_id,'subject_type','user','subject_id',held_owner_id,
        'resource_type','account','resource_id',held_account_id,'role_id',held_owner_role,'binding_id',held_owner_binding);
    IF (SELECT count(*) FROM ONLY kaname.audit_outbox a WHERE a.xmin=held_attempt_xid
        AND a.event_type='iam.access_binding.granted' AND a.tenant_account_id=held_account_id AND a.event_payload=expected_audit)<>1
       OR (SELECT count(*) FROM ONLY kaname.audit_outbox a WHERE a.xmin=held_attempt_xid AND a.event_type='iam.access_binding.granted')<>1 THEN
        RAISE EXCEPTION 'personal bootstrap self-binding audit differs' USING ERRCODE='42501';
    END IF;
    expected_audit:=jsonb_build_object('actor',held_actor_id,'resource_type','user','resource_id',held_owner_id,'account_id',held_home_account);
    IF NOT held_fresh THEN
        expected_audit:=expected_audit||jsonb_build_object('changed_fields',jsonb_build_array('external_id','display_name','invite_status'));
    END IF;
    IF (SELECT count(*) FROM ONLY kaname.audit_outbox a WHERE a.xmin=held_attempt_xid
        AND a.tenant_account_id=held_home_account AND a.event_payload=expected_audit
        AND a.event_type=CASE WHEN held_fresh THEN 'iam.user.created' ELSE 'iam.user.updated' END)<>1
       OR (SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox r WHERE r.xmin=held_attempt_xid)<>(CASE WHEN held_fresh THEN 0 ELSE 1 END)
       OR (NOT held_fresh AND NOT EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox r WHERE r.xmin=held_attempt_xid
              AND r.event_type='mirror.upsert' AND r.object_type='iam.user' AND r.object_id=held_owner_id)) THEN
        RAISE EXCEPTION 'personal bootstrap identity audit or reconcile event differs' USING ERRCODE='42501';
    END IF;
END;
$personal_complete$;
-- +goose StatementEnd

-- These keys are assigned in the legacy body. Keep the original check and
-- acquire the same key without waiting only inside the signed bootstrap body.
-- Resource journal and FGA use their existing physical EXCLUSIVE fast path.


-- +goose StatementBegin
DO $personal_frontier_acl$
DECLARE fn regprocedure; grantee record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_personal_bootstrap_frontier_v1(jsonb)'::regprocedure,
        'kaname._authority_personal_bootstrap_complete_v1(jsonb)'::regprocedure]
    LOOP
        FOR grantee IN SELECT a.grantee,r.rolname FROM pg_catalog.pg_proc p
         CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
         LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
         WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
              CASE WHEN grantee.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grantee.rolname) END);
        END LOOP;
    END LOOP;
END;
$personal_frontier_acl$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_personal_bootstrap_state_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $state$
DECLARE storage oid:=to_regclass('pg_temp.kaname_personal_admission'); proof jsonb; saved jsonb;
BEGIN
    IF storage IS NULL THEN RETURN NULL; END IF;
    IF NOT EXISTS(SELECT FROM pg_catalog.pg_class c WHERE c.oid=storage AND c.relowner=current_user::regrole
        AND c.relnamespace=pg_my_temp_schema() AND c.relkind='r' AND c.relpersistence='t') THEN
        RAISE EXCEPTION 'untrusted personal admission storage' USING ERRCODE='42501';
    END IF;
    SELECT to_jsonb(m) INTO STRICT saved FROM ONLY pg_temp.kaname_personal_admission m;
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'kind' IS DISTINCT FROM 'identity' OR proof->>'purpose' IS DISTINCT FROM 'participant'
       OR proof->>'consumer_abi' IS DISTINCT FROM '2' OR proof->>'consumer_profile' IS DISTINCT FROM 'typed'
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'false' OR proof->>'mode' IS DISTINCT FROM 'global'
       OR proof->>'writer_contract' IS DISTINCT FROM '1' OR current_setting('role')<>'none'
       OR (proof->>'backend',proof->>'transaction_id',proof->>'nonce',proof->>'invoker_oid')
          IS DISTINCT FROM (saved->>'backend',saved->>'transaction_id',saved->>'nonce',session_user::regrole::oid::text) THEN
        RAISE EXCEPTION 'personal bootstrap identity attestation differs' USING ERRCODE='42501';
    END IF;
    RETURN saved;
END;
$state$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_personal_bootstrap_body_open_v1() RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
    RETURN coalesce(kaname._authority_personal_bootstrap_state_v1()->>'phase'='authorized',false);
END;
$body$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_personal_bootstrap_prepare_v1(p_ticket uuid,p_branch text,p_intent jsonb,p_credential text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $prepare$
DECLARE proof jsonb; uid text:=p_intent->>'UserID'; new_account_id text:=p_intent->>'AccountID';
    old_user jsonb; old_members jsonb; code_row jsonb; credential_expiry timestamptz; grantee record;
BEGIN
    IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
       OR to_regclass('pg_temp.kaname_personal_admission') IS NOT NULL
       OR jsonb_typeof(p_intent) IS DISTINCT FROM 'object' OR octet_length(p_intent::text)>4096
       OR (p_intent - ARRAY['Fresh','UserID','Email','ExternalID','PreviousAccount','AccountID','ProjectID','OwnerBindingID','ProjectBindingID','Names','Actor'])<>'{}'::jsonb
       OR NOT (p_intent ?& ARRAY['Fresh','UserID','Email','ExternalID','PreviousAccount','AccountID','ProjectID','OwnerBindingID','ProjectBindingID','Names','Actor'])
       OR p_branch IS NULL OR p_branch NOT IN ('fresh','recovery','verification')
       OR p_intent->'Fresh' IS DISTINCT FROM to_jsonb(p_branch='fresh')
       OR NOT kaname.account_id_has_generator_form(new_account_id)
       OR coalesce(uid,'') COLLATE "C" !~ '^usr[0123456789abcdefghjkmnpqrstvwxyz]{17}$'
       OR coalesce(p_intent->>'ProjectID','') COLLATE "C" !~ '^prj[0123456789abcdefghjkmnpqrstvwxyz]{17}$'
       OR coalesce(p_intent->>'OwnerBindingID','') COLLATE "C" !~ '^acb[0123456789abcdefghjkmnpqrstvwxyz]{17}$'
       OR coalesce(p_intent->>'ProjectBindingID','') COLLATE "C" !~ '^acb[0123456789abcdefghjkmnpqrstvwxyz]{17}$'
       OR p_intent->>'OwnerBindingID'=p_intent->>'ProjectBindingID'
       OR coalesce(p_intent->>'ExternalID','') COLLATE "C" !~ '^own:sub-[0123456789abcdefghjkmnpqrstvwxyz]{17}$'
       OR jsonb_typeof(p_intent->'Names') IS DISTINCT FROM 'array' OR jsonb_array_length(p_intent->'Names')<>2
       OR p_intent#>>'{Names,0}' IS DISTINCT FROM 'personal-cloud-'||right(new_account_id,6)
       OR coalesce(p_intent#>>'{Names,1}','') COLLATE "C" !~ '^personal-cloud-[0123456789abcdefghjkmnpqrstvwxyz]{6}$' THEN
        RAISE EXCEPTION 'invalid personal resource program' USING ERRCODE='42501';
    END IF;
    -- This entry can only hold a ticket made by the independent executor.
    -- The primary receives no permission to insert its resources at this stage.
    PERFORM kaname._authority_personal_bootstrap_ticket_hold_v1(p_ticket,p_branch,
        CASE WHEN p_branch='fresh' THEN NULL ELSE uid END);
    proof:=kaname.authority_protocol_attestation();
    PERFORM kaname._authority_personal_bootstrap_frontier_v1(p_intent);
    IF EXISTS(SELECT FROM ONLY kaname.accounts a WHERE a.id=new_account_id OR a.owner_user_id=uid)
       OR EXISTS(SELECT FROM ONLY kaname.issued_account_ids i WHERE i.id=new_account_id)
       OR EXISTS(SELECT FROM ONLY kaname.projects p WHERE p.id=p_intent->>'ProjectID')
       OR EXISTS(SELECT FROM ONLY kaname.access_bindings b WHERE b.id IN (p_intent->>'OwnerBindingID',p_intent->>'ProjectBindingID')) THEN
        RAISE EXCEPTION 'personal bootstrap target changed' USING ERRCODE='P1034';
    END IF;
    IF p_branch='fresh' THEN
        IF p_intent->>'Actor' IS DISTINCT FROM 'system' OR p_intent->>'PreviousAccount' IS DISTINCT FROM ''
           OR p_credential IS DISTINCT FROM '' OR EXISTS(SELECT FROM ONLY kaname.users u
               WHERE u.id=uid OR lower(u.email)=lower(p_intent->>'Email') OR u.external_id=p_intent->>'ExternalID') THEN
            RAISE EXCEPTION 'personal registration identity already held' USING ERRCODE='23505',CONSTRAINT='users_email_unique';
        END IF;
    ELSE
        SELECT to_jsonb(u) INTO old_user FROM ONLY kaname.users u WHERE u.id=uid AND u.account_id=p_intent->>'PreviousAccount'
            AND u.invite_status='PENDING' AND u.external_id='' AND u.invited_by IS NOT NULL
            AND u.email=p_intent->>'Email' AND u.email_verified_at IS NOT NULL;
        IF p_intent->>'Actor' IS DISTINCT FROM uid OR old_user IS NULL OR coalesce(p_credential,'') !~ '^[0-9a-f]{64}$' THEN
            RAISE EXCEPTION 'personal invitation transition differs' USING ERRCODE='42501';
        END IF;
        IF p_branch='verification' THEN
            SELECT jsonb_build_object('id',c.id,'consumed',c.consumed_at,'expires',c.expires_at),c.expires_at
            INTO code_row,credential_expiry FROM ONLY kaname.email_verification_codes c
            WHERE c.user_id=uid AND c.code_digest=p_credential AND lower(c.email)=lower(old_user->>'email')
                AND c.superseded_at IS NULL AND c.consumed_at IS NOT NULL AND c.xmin=pg_current_xact_id()::xid;
        ELSE
            SELECT jsonb_build_object('id',c.id,'consumed',c.consumed_at,'expires',c.expires_at),c.expires_at
            INTO code_row,credential_expiry FROM ONLY kaname.recovery_codes c
            WHERE c.user_id=uid AND c.code_digest=p_credential AND c.consumed_at IS NOT NULL AND c.xmin=pg_current_xact_id()::xid;
        END IF;
        IF code_row IS NULL THEN RAISE EXCEPTION 'consumed admission challenge differs' USING ERRCODE='42501'; END IF;
    END IF;
    SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY m.id),'[]'::jsonb) INTO old_members
    FROM (SELECT * FROM ONLY kaname.memberships WHERE user_id=uid ORDER BY id LIMIT 1025) m;
    IF jsonb_array_length(old_members)>1024 OR (p_branch='fresh' AND old_members<>'[]'::jsonb) THEN
        RAISE EXCEPTION 'personal membership population unconfirmed' USING ERRCODE='54000';
    END IF;
    CREATE TEMP TABLE pg_temp.kaname_personal_admission(
        singleton boolean PRIMARY KEY CHECK(singleton),backend integer NOT NULL,transaction_id xid8 NOT NULL,nonce uuid NOT NULL,
        ticket uuid NOT NULL,branch text NOT NULL,intent jsonb NOT NULL,old_user jsonb,old_members jsonb NOT NULL,
        code_row jsonb,credential_expiry timestamptz,phase text NOT NULL,decision_at timestamptz,digest bytea
    ) ON COMMIT DROP;
    REVOKE ALL ON pg_temp.kaname_personal_admission FROM PUBLIC;
    FOR grantee IN SELECT DISTINCT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee WHERE c.oid='pg_temp.kaname_personal_admission'::regclass AND c.relowner<>r.oid
    LOOP EXECUTE format('REVOKE ALL ON pg_temp.kaname_personal_admission FROM %I CASCADE',grantee.rolname); END LOOP;
    CREATE CONSTRAINT TRIGGER personal_bootstrap_complete AFTER INSERT ON pg_temp.kaname_personal_admission
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaname._authority_personal_bootstrap_deferred_v1();
    INSERT INTO pg_temp.kaname_personal_admission VALUES(true,pg_backend_pid(),pg_current_xact_id(),
        (proof->>'nonce')::uuid,p_ticket,p_branch,p_intent,old_user,old_members,code_row,credential_expiry,'prepared',NULL,NULL);
    PERFORM kaname._authority_personal_bootstrap_state_v1();
END;
$prepare$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_personal_bootstrap_clock_v1(p_ticket uuid)
RETURNS TABLE(decision_at timestamptz,digest bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $clock$
DECLARE held jsonb:=kaname._authority_personal_bootstrap_state_v1();
BEGIN
    IF pg_trigger_depth()<>0 OR held->>'phase' IS DISTINCT FROM 'prepared' OR (held->>'ticket')::uuid IS DISTINCT FROM p_ticket THEN
        RAISE EXCEPTION 'personal bootstrap clock unavailable' USING ERRCODE='42501';
    END IF;
    decision_at:=clock_timestamp();
    IF (held->>'credential_expiry')::timestamptz<=decision_at OR (held#>>'{old_user,invite_expires_at}')::timestamptz<=decision_at THEN
        RAISE EXCEPTION 'personal invitation expired' USING ERRCODE='42501';
    END IF;
    digest:=sha256(convert_to(jsonb_build_array('personal-bootstrap-v1',held,decision_at)::text,'UTF8'));
    UPDATE ONLY pg_temp.kaname_personal_admission m SET decision_at=authority_personal_bootstrap_clock_v1.decision_at,
        digest=authority_personal_bootstrap_clock_v1.digest,phase='clocked' WHERE m.singleton;
    RETURN NEXT;
END;
$clock$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_personal_bootstrap_accept_v1(p_ticket uuid,p_mac bytea) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $accept$
DECLARE held jsonb:=kaname._authority_personal_bootstrap_state_v1(); saved bytea;
BEGIN
    IF pg_trigger_depth()<>0 OR held->>'phase' IS DISTINCT FROM 'clocked' OR (held->>'ticket')::uuid IS DISTINCT FROM p_ticket THEN
        RAISE EXCEPTION 'personal bootstrap decision differs' USING ERRCODE='42501';
    END IF;
    SELECT digest INTO STRICT saved FROM ONLY pg_temp.kaname_personal_admission;
    PERFORM kaname._authority_personal_bootstrap_ticket_spend_v1(p_ticket,saved,p_mac);
    UPDATE ONLY pg_temp.kaname_personal_admission SET phase='authorized' WHERE singleton;
END;
$accept$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname._authority_personal_bootstrap_account_v1(p_new jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $account$
DECLARE held jsonb:=kaname._authority_personal_bootstrap_state_v1(); i jsonb:=held->'intent';
BEGIN
    IF held IS NULL THEN RETURN false; END IF;
    IF held->>'phase' IS DISTINCT FROM 'authorized' OR p_new->>'id' IS DISTINCT FROM i->>'AccountID'
       OR p_new->>'owner_user_id' IS DISTINCT FROM i->>'UserID' OR p_new->>'description' IS DISTINCT FROM ''
       OR p_new->'labels' IS DISTINCT FROM '{}'::jsonb OR p_new->'access_labels' IS DISTINCT FROM '{}'::jsonb
       OR NOT isfinite((p_new->>'created_at')::timestamptz) OR NOT (i->'Names' ? (p_new->>'name'))
       OR (p_new->>'name' IS DISTINCT FROM i#>>'{Names,0}' AND NOT EXISTS(SELECT FROM ONLY kaname.accounts occupied
           WHERE occupied.name=i#>>'{Names,0}' AND occupied.id<>i->>'AccountID'))
       OR NOT EXISTS(SELECT FROM ONLY kaname.users u WHERE u.id=i->>'UserID' AND u.invite_status='ACTIVE'
           AND u.external_id=i->>'ExternalID' AND u.email=i->>'Email'
           AND u.account_id=CASE WHEN (i->>'Fresh')::boolean THEN i->>'AccountID' ELSE i->>'PreviousAccount' END) THEN
        RAISE EXCEPTION 'personal account does not match admission' USING ERRCODE='42501';
    END IF;
    RETURN true;
END;
$account$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION kaname._authority_personal_bootstrap_deferred_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $deferred$
DECLARE held jsonb:=kaname._authority_personal_bootstrap_state_v1(); i jsonb:=held->'intent';
    u jsonb; m jsonb; code_row jsonb;
BEGIN
    IF TG_OP<>'INSERT' OR TG_LEVEL<>'ROW' OR TG_WHEN<>'AFTER'
       OR TG_RELID IS DISTINCT FROM to_regclass('pg_temp.kaname_personal_admission')
       OR held->>'phase' IS DISTINCT FROM 'authorized' OR (held->>'ticket')::uuid IS DISTINCT FROM NEW.ticket THEN
        RAISE EXCEPTION 'personal bootstrap incomplete' USING ERRCODE='42501';
    END IF;
    PERFORM kaname._authority_personal_bootstrap_complete_v1(i);
    SELECT to_jsonb(p) INTO STRICT u FROM ONLY kaname.users p WHERE p.id=i->>'UserID';
    IF u->>'invite_status' IS DISTINCT FROM 'ACTIVE' OR u->>'external_id' IS DISTINCT FROM i->>'ExternalID'
       OR u->>'email' IS DISTINCT FROM i->>'Email' OR u->>'account_id' IS DISTINCT FROM
           (CASE WHEN (i->>'Fresh')::boolean THEN i->>'AccountID' ELSE i->>'PreviousAccount' END) THEN
        RAISE EXCEPTION 'personal identity outcome differs' USING ERRCODE='42501';
    END IF;
    IF (i->>'Fresh')::boolean THEN
        IF u->>'email_verified_at' IS NOT NULL OR u->>'invited_by' IS NOT NULL OR u->'labels'<>'{}'::jsonb OR u->'access_labels'<>'{}'::jsonb
           OR NOT EXISTS(SELECT FROM ONLY kaname.memberships m WHERE m.user_id=i->>'UserID' AND m.account_id=i->>'AccountID'
               AND m.invited_by IS NULL AND m.state='ACTIVE' AND m.xmin=pg_current_xact_id()::xid)
           OR EXISTS(SELECT FROM ONLY kaname.memberships m WHERE m.user_id=i->>'UserID' AND m.account_id<>i->>'AccountID') THEN
            RAISE EXCEPTION 'personal registration image differs' USING ERRCODE='42501';
        END IF;
    ELSE
        IF EXISTS(SELECT FROM unnest(ARRAY['id','account_id','email','display_name','created_at','invited_by',
                'invite_expires_at','labels','access_labels','email_verified_at']) k
                WHERE u->k IS DISTINCT FROM held->'old_user'->k) THEN
            RAISE EXCEPTION 'activated person differs' USING ERRCODE='42501';
        END IF;
        SELECT coalesce(jsonb_agg(to_jsonb(k)-'state'-'updated_at' ORDER BY k.id),'[]'::jsonb) INTO m
        FROM ONLY kaname.memberships k WHERE k.user_id=i->>'UserID' AND k.state='ACTIVE';
        IF m IS DISTINCT FROM (SELECT coalesce(jsonb_agg(v-'state'-'updated_at' ORDER BY v->>'id'),'[]'::jsonb)
               FROM jsonb_array_elements(held->'old_members') entries(v))
           OR EXISTS(SELECT FROM ONLY kaname.memberships k WHERE k.user_id=i->>'UserID' AND k.state<>'ACTIVE') THEN
            RAISE EXCEPTION 'activated memberships differ' USING ERRCODE='42501';
        END IF;
        IF held->>'branch'='verification' THEN
            SELECT jsonb_build_object('id',c.id,'consumed',c.consumed_at,'expires',c.expires_at) INTO code_row
            FROM ONLY kaname.email_verification_codes c WHERE c.id=held#>>'{code_row,id}' AND c.user_id=i->>'UserID' AND c.superseded_at IS NULL;
        ELSE
            SELECT jsonb_build_object('id',c.id,'consumed',c.consumed_at,'expires',c.expires_at) INTO code_row
            FROM ONLY kaname.recovery_codes c WHERE c.id=held#>>'{code_row,id}' AND c.user_id=i->>'UserID';
        END IF;
        IF code_row IS DISTINCT FROM held->'code_row' THEN
            RAISE EXCEPTION 'admission challenge outcome differs' USING ERRCODE='42501';
        END IF;
    END IF;
    UPDATE ONLY pg_temp.kaname_personal_admission SET phase='completed' WHERE singleton;
    RETURN NULL;
END;
$deferred$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.authority_personal_bootstrap_ready_v1() RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $personal_ready$
DECLARE enrolled kaname.authority_account_create_executor%ROWTYPE; root oid:=current_user::regrole;
BEGIN
    SELECT e.* INTO enrolled FROM ONLY kaname.authority_account_create_executor e
    WHERE e.singleton AND ((e.executor_oid,e.executor_name)=(session_user::regrole::oid,session_user) OR
                          (e.runtime_oid,e.runtime_name)=(session_user::regrole::oid,session_user));
    IF NOT FOUND OR current_setting('role')<>'none'
       OR NOT EXISTS(SELECT FROM ONLY kaname.authority_writer_contract c
           CROSS JOIN ONLY kaname.authority_semantic_identity a
           WHERE c.singleton AND a.singleton AND c.required_contract=1 AND c.staged_contract=1
             AND a.phase IN ('prepared','active')) THEN
        RETURN false;
    END IF;
    IF enrolled.executor_oid=session_user::regrole::oid THEN
        IF kaname.authority_account_create_ready_v1(enrolled.runtime_oid,enrolled.runtime_name::text) IS DISTINCT FROM true THEN
            RETURN false;
        END IF;
    ELSIF kaname._authority_account_create_pair_v1(enrolled.runtime_oid,enrolled.runtime_name::text,enrolled.executor_oid) IS DISTINCT FROM true
       OR kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RETURN false;
    END IF;
    RETURN EXISTS(SELECT FROM pg_class c
        WHERE c.oid='kaname.authority_personal_bootstrap_ticket'::regclass
          AND c.relowner=root AND c.relkind='r' AND c.relpersistence='p'
          AND NOT(c.relrowsecurity OR c.relforcerowsecurity)
          AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN (i.inhrelid,i.inhparent))
          AND NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=c.oid)
          AND NOT EXISTS(SELECT FROM pg_rewrite r WHERE r.ev_class=c.oid)
          AND NOT EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND (a.attacl IS NOT NULL OR a.atthasdef OR a.attidentity<>'' OR a.attgenerated<>''))
          AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',root))) a WHERE a.grantee<>root)
          AND (SELECT array_agg(format('%s/%s/%s',a.attname,a.atttypid::regtype,CASE WHEN a.attnotnull THEN 't' ELSE 'f' END) ORDER BY a.attnum)
                FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)
                =ARRAY['id/uuid/t','secret_bytes/bytea/t','runtime_oid/oid/t','runtime_name/name/t',
                       'executor_oid/oid/t','executor_name/name/t','branch/text/t','user_id/text/f',
                       'expires_at/timestamp with time zone/t','held_backend/integer/f','held_transaction/xid8/f']
          AND EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname='secret_bytes'
                AND a.attstattarget=0)
          AND (SELECT count(*) FROM pg_index i WHERE i.indrelid=c.oid)=2
          AND EXISTS(SELECT FROM pg_index i WHERE i.indrelid=c.oid AND i.indisprimary AND i.indisvalid
                AND i.indkey::text='1' AND i.indnkeyatts=1)
          AND EXISTS(SELECT FROM pg_index i WHERE i.indrelid=c.oid AND i.indisvalid AND i.indisready
                AND i.indkey::text='9 1' AND i.indnkeyatts=2 AND i.indpred IS NULL AND i.indexprs IS NULL))
       AND EXISTS(SELECT FROM pg_trigger t JOIN pg_attribute a ON a.attrelid=t.tgrelid
           WHERE t.tgrelid='kaname.resource_reconcile_outbox'::regclass
             AND a.attname='id' AND a.attnum>0 AND NOT a.attisdropped AND t.tgattr::text=a.attnum::text
             AND t.tgname='authority_reconcile_id_guard_v2' AND t.tgenabled='O' AND t.tgtype=23
             AND NOT(t.tgisinternal OR t.tgdeferrable OR t.tginitdeferred)
             AND t.tgnargs=0 AND t.tgqual IS NULL AND t.tgconstraint=0
             AND t.tgfoid='kaname.authority_reconcile_id_guard_v2()'::regprocedure)
       AND EXISTS(SELECT FROM pg_proc f JOIN pg_language l ON l.oid=f.prolang
           WHERE f.oid='kaname.authority_personal_bootstrap_ready_v1()'::regprocedure
             AND f.proowner=root AND f.prokind='f' AND l.lanname='plpgsql' AND f.provolatile='s' AND f.prosecdef
             AND NOT(f.proisstrict OR f.proleakproof OR f.proretset) AND f.proparallel='u' AND f.prosupport=0
             AND f.pronargdefaults=0 AND f.pronargs=0 AND f.prorettype='boolean'::regtype
             AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp'])
       AND has_function_privilege(enrolled.executor_oid,'kaname.authority_personal_bootstrap_ready_v1()','EXECUTE')
       AND NOT EXISTS(SELECT FROM pg_proc f CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',root))) a
           WHERE f.oid='kaname.authority_personal_bootstrap_ready_v1()'::regprocedure AND a.grantee<>root
             AND (a.grantee<>enrolled.executor_oid OR a.privilege_type<>'EXECUTE' OR a.is_grantable))
       AND NOT EXISTS(SELECT FROM (VALUES
           ('_authority_personal_bootstrap_ticket_hmac_v1(bytea,bytea)', '2cec0b10f5dedbaf99d4bc9dd876908a75a7d0def6853d627599fee92fb1c456', 'plpgsql', 'i', 'bytea', false, false, 2, 'private', NULL),
           ('authority_personal_bootstrap_ticket_issue_v1(text,text)', '24b3065969e5f70bb2a6bae8ce8b305134533ba1e258768a311c41db38c93b96', 'plpgsql', 'v', 'record', true, true, 2, 'seat', 'TABLE(ticket_id uuid, secret bytea)'),
           ('_authority_personal_bootstrap_ticket_hold_v1(uuid,text,text)', '5cf73a548fbe926eefc22b6dbf6fe21aa04e83a4c5e6b2b6cb013e65456caf17', 'plpgsql', 'v', 'void', true, false, 3, 'private', NULL),
           ('_authority_personal_bootstrap_ticket_spend_v1(uuid,bytea,bytea)', '6f929abac7e2f84521ee5d1274b84de82ddf6b88e47c50916072b5ff23b534e7', 'plpgsql', 'v', 'void', true, false, 3, 'private', NULL),
           ('_authority_personal_bootstrap_frontier_v1(jsonb)', '847d3ad5fb794eabf980760e35b38efb406146f033096a1a9898809e63e46071', 'plpgsql', 'v', 'void', true, false, 1, 'private', NULL),
           ('_authority_personal_bootstrap_complete_v1(jsonb)', '804ea82426165ac0286a6410c7309f37b4eef5eabc3f8b36ab9560b3d08636ab', 'plpgsql', 'v', 'void', true, false, 1, 'private', NULL),
           ('_authority_personal_bootstrap_state_v1()', '88d57b99cef97c6e1b7d2bdfb4091feaa94d812c05ac089a055ac0d3c2040a56', 'plpgsql', 'v', 'jsonb', true, false, 0, 'private', NULL),
           ('_authority_personal_bootstrap_body_open_v1()', '5e10f57a7a6fe2777619214c3042bcca2e9e2862316c5fe59e25f297e56c72a2', 'plpgsql', 'v', 'boolean', true, false, 0, 'private', NULL),
           ('authority_personal_bootstrap_prepare_v1(uuid,text,jsonb,text)', '0eae7a48dac3afb07a05160505ebb007e71cf475a0fb4d4b4ba632fd0c3e3965', 'plpgsql', 'v', 'void', true, false, 4, 'runtime', NULL),
           ('authority_personal_bootstrap_clock_v1(uuid)', '33e57210072b7e2348aed2cf75116419b842e7559ab83d37f57b5df60a0b7b5b', 'plpgsql', 'v', 'record', true, true, 1, 'runtime', 'TABLE(decision_at timestamp with time zone, digest bytea)'),
           ('authority_personal_bootstrap_accept_v1(uuid,bytea)', 'bab07af11b1f9fe9bde1447cb0bd616256254d5a5f64e71ccaef054edfb90483', 'plpgsql', 'v', 'void', true, false, 2, 'runtime', NULL),
           ('_authority_personal_bootstrap_account_v1(jsonb)', '4b98bb97f2ad50a1f258e5bf5917caba197d8a222309beab212288263128c990', 'plpgsql', 'v', 'boolean', true, false, 1, 'private', NULL),
           ('_authority_personal_bootstrap_deferred_v1()', '02bc79586deac93048ca3dea48069e8982dff141b45bd70db6ceb6b984f5b86c', 'plpgsql', 'v', 'trigger', true, false, 0, 'private', NULL),
           ('authority_reconcile_id_guard_v2()', '65a082068a1279c640a8c57d002ef4ef31c4e8dd4a146006ce70bbdcc86c558b', 'plpgsql', 'v', 'trigger', true, false, 0, 'private', NULL)
       ) x(signature,digest,language,vol,ret,definer,returns_set,argc,offered,result_shape)
       CROSS JOIN LATERAL (SELECT CASE x.offered WHEN 'seat' THEN enrolled.executor_oid
           WHEN 'runtime' THEN enrolled.runtime_oid ELSE root END AS expected_oid) acl
       WHERE NOT EXISTS(SELECT FROM pg_proc f JOIN pg_language l ON l.oid=f.prolang
           WHERE f.oid=to_regprocedure('kaname.'||x.signature) AND f.proowner=root AND f.prokind='f'
             AND l.lanname=x.language AND f.provolatile::text=x.vol AND f.prosecdef=x.definer
             AND NOT(f.proisstrict OR f.proleakproof) AND f.proparallel='u' AND f.prosupport=0
             AND f.pronargdefaults=0 AND f.pronargs=x.argc AND f.prorettype=to_regtype(x.ret)
             AND f.proretset=x.returns_set AND (x.result_shape IS NULL OR pg_get_function_result(f.oid)=x.result_shape)
             AND f.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
             AND encode(sha256(convert_to(f.prosrc,'UTF8')),'hex')=x.digest
             AND (x.offered='private' OR has_function_privilege(acl.expected_oid,f.oid,'EXECUTE'))
             AND NOT EXISTS(SELECT FROM aclexplode(coalesce(f.proacl,acldefault('f',root))) a WHERE a.grantee<>root
                 AND (a.grantee<>acl.expected_oid OR a.privilege_type<>'EXECUTE' OR a.is_grantable))));
END;
$personal_ready$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $personal_exports$
DECLARE fn regprocedure; grant_row record;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname._authority_personal_bootstrap_ticket_hmac_v1(bytea,bytea)'::regprocedure,
        'kaname.authority_personal_bootstrap_ticket_issue_v1(text,text)'::regprocedure,
        'kaname._authority_personal_bootstrap_ticket_hold_v1(uuid,text,text)'::regprocedure,
        'kaname._authority_personal_bootstrap_ticket_spend_v1(uuid,bytea,bytea)'::regprocedure,
        'kaname._authority_personal_bootstrap_frontier_v1(jsonb)'::regprocedure,
        'kaname._authority_personal_bootstrap_complete_v1(jsonb)'::regprocedure,
        'kaname._authority_personal_bootstrap_state_v1()'::regprocedure,
        'kaname._authority_personal_bootstrap_body_open_v1()'::regprocedure,
        'kaname.authority_personal_bootstrap_prepare_v1(uuid,text,jsonb,text)'::regprocedure,
        'kaname.authority_personal_bootstrap_clock_v1(uuid)'::regprocedure,
        'kaname.authority_personal_bootstrap_accept_v1(uuid,bytea)'::regprocedure,
        'kaname._authority_personal_bootstrap_account_v1(jsonb)'::regprocedure,
        'kaname._authority_personal_bootstrap_deferred_v1()'::regprocedure,
        'kaname.authority_personal_bootstrap_ready_v1()'::regprocedure
    ]
    LOOP
        FOR grant_row IN SELECT a.grantee,r.rolname FROM pg_proc p
          CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
          LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %s CASCADE',fn,
                CASE WHEN grant_row.grantee=0 THEN 'PUBLIC' ELSE quote_ident(grant_row.rolname) END);
        END LOOP;
    END LOOP;
END;
$personal_exports$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $personal_profile$
DECLARE item record; change jsonb; fn regprocedure; original text; rewritten text; definition text; marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('_authority_account_create_insert_guard_v1()','b5afe50a37ea6980be5c20642e580f31edce26a56dfcc7ee8b07e220a5d86c50','2b025228d4dc2a4a49740929f8f865e79933951227b93d7ab4b6d9a4108a2733',$changes$[["    proof:=kaname.authority_protocol_attestation();", "    IF kaname._authority_personal_bootstrap_account_v1(to_jsonb(NEW)) THEN RETURN NEW; END IF;\n    proof:=kaname.authority_protocol_attestation();"]]$changes$::jsonb),
        ('authority_account_create_install_v1(regrole,regrole)','d9c94fbc7e0846a8749a8cc71aafb952b62832baff2bc797120d8a79fdf8e872','4ac1d13d1377d46a52c75de17ad63d73989d98f777477d1473392c41fc59082e',$changes$[["'kaname.authority_account_create_apply_v1(timestamptz)'::regprocedure]", "'kaname.authority_account_create_apply_v1(timestamptz)'::regprocedure,\n        'kaname.authority_personal_bootstrap_ready_v1()'::regprocedure,\n        'kaname.authority_personal_bootstrap_ticket_issue_v1(text,text)'::regprocedure,\n        'kaname.authority_personal_bootstrap_prepare_v1(uuid,text,jsonb,text)'::regprocedure,\n        'kaname.authority_personal_bootstrap_clock_v1(uuid)'::regprocedure,\n        'kaname.authority_personal_bootstrap_accept_v1(uuid,bytea)'::regprocedure]"], ["        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,seat);", "        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,CASE\n            WHEN fn=ANY(ARRAY[\n                'kaname.authority_personal_bootstrap_prepare_v1(uuid,text,jsonb,text)'::regprocedure,\n                'kaname.authority_personal_bootstrap_clock_v1(uuid)'::regprocedure,\n                'kaname.authority_personal_bootstrap_accept_v1(uuid,bytea)'::regprocedure])\n            THEN runtime_name ELSE seat END);"]]$changes$::jsonb),
        ('authority_account_create_ready_v1(oid,text)','855e5d12b9afae796b5b452b4ff9fe4afa3072a80889c2cb63074b2c3aef1bf6','938b2e480dd692e7342719ed9ae920b7fcfcb88e56998027fa06d42157eea8cb',$changes$[["b5afe50a37ea6980be5c20642e580f31edce26a56dfcc7ee8b07e220a5d86c50", "2b025228d4dc2a4a49740929f8f865e79933951227b93d7ab4b6d9a4108a2733"], ["d9c94fbc7e0846a8749a8cc71aafb952b62832baff2bc797120d8a79fdf8e872", "4ac1d13d1377d46a52c75de17ad63d73989d98f777477d1473392c41fc59082e"]]$changes$::jsonb),
        ('authority_audit_id_guard_v2()','a349a4a051b336afdec4cb5422edf5738fe4e354acec98163abc0d4a2c70d8f2','0cf104b6afeca23dd8ab6932ae5d48383132b08ce8feccf7a4cf320eac2fdc84',$changes$[["PERFORM pg_advisory_xact_lock(1262569298,hashtext(NEW.id));", "IF kaname._authority_personal_bootstrap_body_open_v1() THEN\n   IF NOT pg_try_advisory_xact_lock(1262569298,hashtext(NEW.id)) THEN\n    RAISE EXCEPTION 'personal bootstrap callback key is busy' USING ERRCODE='P1034';END IF;\n  ELSE\n   PERFORM pg_advisory_xact_lock(1262569298,hashtext(NEW.id));\n  END IF;"]]$changes$::jsonb),
        ('authority_subject_change_id_guard_v2()','aa4bc39730f137bdf11491afaf41d9c8451c88e2cda40358fc0e33be2f29cb53','8b19ee8ca58cf3e45db754945528aeab15f31d9e85edb1d93074102a2fd0decd',$changes$[["PERFORM pg_advisory_xact_lock(1262569301,hashtext(NEW.id::text));", "IF kaname._authority_personal_bootstrap_body_open_v1() THEN\n   IF NOT pg_try_advisory_xact_lock(1262569301,hashtext(NEW.id::text)) THEN\n    RAISE EXCEPTION 'personal bootstrap callback key is busy' USING ERRCODE='P1034';END IF;\n  ELSE\n   PERFORM pg_advisory_xact_lock(1262569301,hashtext(NEW.id::text));\n  END IF;"]]$changes$::jsonb),
        ('_authority_crud_storage_v3()','b5a59f89a4499e435cdbb15a7666bf0478b0e0a3cc3bb0da35145d6d6772d041','130925c2ef98390a87fa360b502c468bc113a55d9573a55ffed318b4b89ebb64',$changes$[["b5afe50a37ea6980be5c20642e580f31edce26a56dfcc7ee8b07e220a5d86c50", "2b025228d4dc2a4a49740929f8f865e79933951227b93d7ab4b6d9a4108a2733"], ["d9c94fbc7e0846a8749a8cc71aafb952b62832baff2bc797120d8a79fdf8e872", "4ac1d13d1377d46a52c75de17ad63d73989d98f777477d1473392c41fc59082e"], ["855e5d12b9afae796b5b452b4ff9fe4afa3072a80889c2cb63074b2c3aef1bf6", "938b2e480dd692e7342719ed9ae920b7fcfcb88e56998027fa06d42157eea8cb"], ["a349a4a051b336afdec4cb5422edf5738fe4e354acec98163abc0d4a2c70d8f2", "0cf104b6afeca23dd8ab6932ae5d48383132b08ce8feccf7a4cf320eac2fdc84"], ["aa4bc39730f137bdf11491afaf41d9c8451c88e2cda40358fc0e33be2f29cb53", "8b19ee8ca58cf3e45db754945528aeab15f31d9e85edb1d93074102a2fd0decd"]]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()','90162347c5000f09e22f34f4848666b0e4715b0e394ab5adef46b2a3b01a242d','351a541583da9cf2948e9baf6272f1b4fdaa0fcd91abea0420e4e1f4960caca7',$changes$[["b5a59f89a4499e435cdbb15a7666bf0478b0e0a3cc3bb0da35145d6d6772d041", "130925c2ef98390a87fa360b502c468bc113a55d9573a55ffed318b4b89ebb64"]]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','b74caa5484a589c5b7cba031782072e8ed9587fffeedf934bc87ef3df31211f3','163c50e094d048b507a2a02d76ca27da9a67153345053af7fd43ad88dab35ecc',$changes$[["b5a59f89a4499e435cdbb15a7666bf0478b0e0a3cc3bb0da35145d6d6772d041", "130925c2ef98390a87fa360b502c468bc113a55d9573a55ffed318b4b89ebb64"], ["90162347c5000f09e22f34f4848666b0e4715b0e394ab5adef46b2a3b01a242d", "351a541583da9cf2948e9baf6272f1b4fdaa0fcd91abea0420e4e1f4960caca7"]]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','259d66d36b2e4b309605fe00ecea80c30b6b89f46ef288c9ac93923f92b5beda','a1cced8101c69ed3eb850d7d241891fedc47f41a1e00fabe375a9bdb06be40b6',$changes$[["90162347c5000f09e22f34f4848666b0e4715b0e394ab5adef46b2a3b01a242d", "351a541583da9cf2948e9baf6272f1b4fdaa0fcd91abea0420e4e1f4960caca7"]]$changes$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','8ae1c76ef8c3ea985cbdeb3fa40dab1c2714d5fe1ad059d897c41307a34b98b3','cffed6d38425ad55c4bdc08b460851272cf94d1c26d4322bd876e1c90115a0fb',$changes$[["259d66d36b2e4b309605fe00ecea80c30b6b89f46ef288c9ac93923f92b5beda", "a1cced8101c69ed3eb850d7d241891fedc47f41a1e00fabe375a9bdb06be40b6"]]$changes$::jsonb),
        ('authority_reconcile_id_guard_v2()','6e414e43962580748f91ca1cbd9ba4f1a842baa0d3f7d004967444aaea9f85f9','65a082068a1279c640a8c57d002ef4ef31c4e8dd4a146006ce70bbdcc86c558b',$changes$[["PERFORM pg_advisory_xact_lock(1262569299,hashtext(NEW.id::text));", "IF kaname._authority_personal_bootstrap_body_open_v1() THEN\n   IF NOT pg_try_advisory_xact_lock(1262569299,hashtext(NEW.id::text)) THEN\n    RAISE EXCEPTION 'personal bootstrap callback key is busy' USING ERRCODE='P1034';END IF;\n  ELSE\n   PERFORM pg_advisory_xact_lock(1262569299,hashtext(NEW.id::text));\n  END IF;"]]$changes$::jsonb)
    ) patch(signature,previous,installed,changes)
    LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.previous
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'personal bootstrap predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR change IN SELECT value FROM jsonb_array_elements(item.changes)
        LOOP
            marker:=change->>0;
            IF marker='' OR octet_length(rewritten)-octet_length(replace(rewritten,marker,''))<>octet_length(marker) THEN
                RAISE EXCEPTION 'personal bootstrap rewrite boundary differs: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,marker,change->>1);
        END LOOP;
        IF encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'personal bootstrap contract differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,rewritten);
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p WHERE p.oid=fn) IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'personal bootstrap installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'personal bootstrap storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$personal_profile$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $personal_reinstall$
DECLARE enrolled kaname.authority_account_create_executor%ROWTYPE;
BEGIN
    SELECT e.* INTO enrolled FROM ONLY kaname.authority_account_create_executor e WHERE e.singleton;
    IF FOUND THEN
        PERFORM kaname.authority_account_create_install_v1(enrolled.runtime_oid::regrole,enrolled.executor_oid::regrole);
    END IF;
END;
$personal_reinstall$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();
-- +goose StatementBegin
DO $personal_down$
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname.authority_account_create_executor) THEN
        RAISE EXCEPTION 'drain and unenroll account creation before removing personal bootstrap' USING ERRCODE='55000';
    END IF;
END;
$personal_down$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $personal_profile$
DECLARE item record; change jsonb; fn regprocedure; original text; rewritten text; definition text; marker text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('authority_reconcile_id_guard_v2()','65a082068a1279c640a8c57d002ef4ef31c4e8dd4a146006ce70bbdcc86c558b','6e414e43962580748f91ca1cbd9ba4f1a842baa0d3f7d004967444aaea9f85f9',$changes$[["IF kaname._authority_personal_bootstrap_body_open_v1() THEN\n   IF NOT pg_try_advisory_xact_lock(1262569299,hashtext(NEW.id::text)) THEN\n    RAISE EXCEPTION 'personal bootstrap callback key is busy' USING ERRCODE='P1034';END IF;\n  ELSE\n   PERFORM pg_advisory_xact_lock(1262569299,hashtext(NEW.id::text));\n  END IF;", "PERFORM pg_advisory_xact_lock(1262569299,hashtext(NEW.id::text));"]]$changes$::jsonb),
        ('authority_metadata_user_install_v1(regrole,regrole,boolean)','cffed6d38425ad55c4bdc08b460851272cf94d1c26d4322bd876e1c90115a0fb','8ae1c76ef8c3ea985cbdeb3fa40dab1c2714d5fe1ad059d897c41307a34b98b3',$changes$[["a1cced8101c69ed3eb850d7d241891fedc47f41a1e00fabe375a9bdb06be40b6", "259d66d36b2e4b309605fe00ecea80c30b6b89f46ef288c9ac93923f92b5beda"]]$changes$::jsonb),
        ('_authority_metadata_user_exports_v1(oid,boolean)','a1cced8101c69ed3eb850d7d241891fedc47f41a1e00fabe375a9bdb06be40b6','259d66d36b2e4b309605fe00ecea80c30b6b89f46ef288c9ac93923f92b5beda',$changes$[["351a541583da9cf2948e9baf6272f1b4fdaa0fcd91abea0420e4e1f4960caca7", "90162347c5000f09e22f34f4848666b0e4715b0e394ab5adef46b2a3b01a242d"]]$changes$::jsonb),
        ('authority_metadata_service_account_access_label_ready_v1()','163c50e094d048b507a2a02d76ca27da9a67153345053af7fd43ad88dab35ecc','b74caa5484a589c5b7cba031782072e8ed9587fffeedf934bc87ef3df31211f3',$changes$[["351a541583da9cf2948e9baf6272f1b4fdaa0fcd91abea0420e4e1f4960caca7", "90162347c5000f09e22f34f4848666b0e4715b0e394ab5adef46b2a3b01a242d"], ["130925c2ef98390a87fa360b502c468bc113a55d9573a55ffed318b4b89ebb64", "b5a59f89a4499e435cdbb15a7666bf0478b0e0a3cc3bb0da35145d6d6772d041"]]$changes$::jsonb),
        ('_authority_full_contract_storage_v3()','351a541583da9cf2948e9baf6272f1b4fdaa0fcd91abea0420e4e1f4960caca7','90162347c5000f09e22f34f4848666b0e4715b0e394ab5adef46b2a3b01a242d',$changes$[["130925c2ef98390a87fa360b502c468bc113a55d9573a55ffed318b4b89ebb64", "b5a59f89a4499e435cdbb15a7666bf0478b0e0a3cc3bb0da35145d6d6772d041"]]$changes$::jsonb),
        ('_authority_crud_storage_v3()','130925c2ef98390a87fa360b502c468bc113a55d9573a55ffed318b4b89ebb64','b5a59f89a4499e435cdbb15a7666bf0478b0e0a3cc3bb0da35145d6d6772d041',$changes$[["8b19ee8ca58cf3e45db754945528aeab15f31d9e85edb1d93074102a2fd0decd", "aa4bc39730f137bdf11491afaf41d9c8451c88e2cda40358fc0e33be2f29cb53"], ["0cf104b6afeca23dd8ab6932ae5d48383132b08ce8feccf7a4cf320eac2fdc84", "a349a4a051b336afdec4cb5422edf5738fe4e354acec98163abc0d4a2c70d8f2"], ["938b2e480dd692e7342719ed9ae920b7fcfcb88e56998027fa06d42157eea8cb", "855e5d12b9afae796b5b452b4ff9fe4afa3072a80889c2cb63074b2c3aef1bf6"], ["4ac1d13d1377d46a52c75de17ad63d73989d98f777477d1473392c41fc59082e", "d9c94fbc7e0846a8749a8cc71aafb952b62832baff2bc797120d8a79fdf8e872"], ["2b025228d4dc2a4a49740929f8f865e79933951227b93d7ab4b6d9a4108a2733", "b5afe50a37ea6980be5c20642e580f31edce26a56dfcc7ee8b07e220a5d86c50"]]$changes$::jsonb),
        ('authority_subject_change_id_guard_v2()','8b19ee8ca58cf3e45db754945528aeab15f31d9e85edb1d93074102a2fd0decd','aa4bc39730f137bdf11491afaf41d9c8451c88e2cda40358fc0e33be2f29cb53',$changes$[["IF kaname._authority_personal_bootstrap_body_open_v1() THEN\n   IF NOT pg_try_advisory_xact_lock(1262569301,hashtext(NEW.id::text)) THEN\n    RAISE EXCEPTION 'personal bootstrap callback key is busy' USING ERRCODE='P1034';END IF;\n  ELSE\n   PERFORM pg_advisory_xact_lock(1262569301,hashtext(NEW.id::text));\n  END IF;", "PERFORM pg_advisory_xact_lock(1262569301,hashtext(NEW.id::text));"]]$changes$::jsonb),
        ('authority_audit_id_guard_v2()','0cf104b6afeca23dd8ab6932ae5d48383132b08ce8feccf7a4cf320eac2fdc84','a349a4a051b336afdec4cb5422edf5738fe4e354acec98163abc0d4a2c70d8f2',$changes$[["IF kaname._authority_personal_bootstrap_body_open_v1() THEN\n   IF NOT pg_try_advisory_xact_lock(1262569298,hashtext(NEW.id)) THEN\n    RAISE EXCEPTION 'personal bootstrap callback key is busy' USING ERRCODE='P1034';END IF;\n  ELSE\n   PERFORM pg_advisory_xact_lock(1262569298,hashtext(NEW.id));\n  END IF;", "PERFORM pg_advisory_xact_lock(1262569298,hashtext(NEW.id));"]]$changes$::jsonb),
        ('authority_account_create_ready_v1(oid,text)','938b2e480dd692e7342719ed9ae920b7fcfcb88e56998027fa06d42157eea8cb','855e5d12b9afae796b5b452b4ff9fe4afa3072a80889c2cb63074b2c3aef1bf6',$changes$[["4ac1d13d1377d46a52c75de17ad63d73989d98f777477d1473392c41fc59082e", "d9c94fbc7e0846a8749a8cc71aafb952b62832baff2bc797120d8a79fdf8e872"], ["2b025228d4dc2a4a49740929f8f865e79933951227b93d7ab4b6d9a4108a2733", "b5afe50a37ea6980be5c20642e580f31edce26a56dfcc7ee8b07e220a5d86c50"]]$changes$::jsonb),
        ('authority_account_create_install_v1(regrole,regrole)','4ac1d13d1377d46a52c75de17ad63d73989d98f777477d1473392c41fc59082e','d9c94fbc7e0846a8749a8cc71aafb952b62832baff2bc797120d8a79fdf8e872',$changes$[["        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,CASE\n            WHEN fn=ANY(ARRAY[\n                'kaname.authority_personal_bootstrap_prepare_v1(uuid,text,jsonb,text)'::regprocedure,\n                'kaname.authority_personal_bootstrap_clock_v1(uuid)'::regprocedure,\n                'kaname.authority_personal_bootstrap_accept_v1(uuid,bytea)'::regprocedure])\n            THEN runtime_name ELSE seat END);", "        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',fn,seat);"], ["'kaname.authority_account_create_apply_v1(timestamptz)'::regprocedure,\n        'kaname.authority_personal_bootstrap_ready_v1()'::regprocedure,\n        'kaname.authority_personal_bootstrap_ticket_issue_v1(text,text)'::regprocedure,\n        'kaname.authority_personal_bootstrap_prepare_v1(uuid,text,jsonb,text)'::regprocedure,\n        'kaname.authority_personal_bootstrap_clock_v1(uuid)'::regprocedure,\n        'kaname.authority_personal_bootstrap_accept_v1(uuid,bytea)'::regprocedure]", "'kaname.authority_account_create_apply_v1(timestamptz)'::regprocedure]"]]$changes$::jsonb),
        ('_authority_account_create_insert_guard_v1()','2b025228d4dc2a4a49740929f8f865e79933951227b93d7ab4b6d9a4108a2733','b5afe50a37ea6980be5c20642e580f31edce26a56dfcc7ee8b07e220a5d86c50',$changes$[["    IF kaname._authority_personal_bootstrap_account_v1(to_jsonb(NEW)) THEN RETURN NEW; END IF;\n    proof:=kaname.authority_protocol_attestation();", "    proof:=kaname.authority_protocol_attestation();"]]$changes$::jsonb)
    ) patch(signature,previous,installed,changes)
    LOOP
        fn:=to_regprocedure('kaname.'||item.signature);
        SELECT p.prosrc,pg_get_functiondef(p.oid) INTO STRICT original,definition
        FROM pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM item.previous
           OR octet_length(definition)-octet_length(replace(definition,original,''))<>octet_length(original) THEN
            RAISE EXCEPTION 'personal bootstrap predecessor differs: %',item.signature USING ERRCODE='55000';
        END IF;
        rewritten:=original;
        FOR change IN SELECT value FROM jsonb_array_elements(item.changes)
        LOOP
            marker:=change->>0;
            IF marker='' OR octet_length(rewritten)-octet_length(replace(rewritten,marker,''))<>octet_length(marker) THEN
                RAISE EXCEPTION 'personal bootstrap rewrite boundary differs: %',item.signature USING ERRCODE='55000';
            END IF;
            rewritten:=replace(rewritten,marker,change->>1);
        END LOOP;
        IF encode(sha256(convert_to(rewritten,'UTF8')),'hex') IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'personal bootstrap contract differs: %',item.signature USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,original,rewritten);
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') FROM pg_proc p WHERE p.oid=fn) IS DISTINCT FROM item.installed THEN
            RAISE EXCEPTION 'personal bootstrap installed body differs: %',item.signature USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'personal bootstrap storage graph differs' USING ERRCODE='55000';
    END IF;
END;
$personal_profile$;
-- +goose StatementEnd

DROP FUNCTION kaname.authority_personal_bootstrap_ready_v1();
DROP FUNCTION kaname._authority_personal_bootstrap_deferred_v1();
DROP FUNCTION kaname._authority_personal_bootstrap_account_v1(jsonb);
DROP FUNCTION kaname.authority_personal_bootstrap_accept_v1(uuid,bytea);
DROP FUNCTION kaname.authority_personal_bootstrap_clock_v1(uuid);
DROP FUNCTION kaname.authority_personal_bootstrap_prepare_v1(uuid,text,jsonb,text);
DROP FUNCTION kaname._authority_personal_bootstrap_body_open_v1();
DROP FUNCTION kaname._authority_personal_bootstrap_state_v1();
DROP FUNCTION kaname._authority_personal_bootstrap_complete_v1(jsonb);
DROP FUNCTION kaname._authority_personal_bootstrap_frontier_v1(jsonb);
DROP FUNCTION kaname._authority_personal_bootstrap_ticket_spend_v1(uuid,bytea,bytea);
DROP FUNCTION kaname._authority_personal_bootstrap_ticket_hold_v1(uuid,text,text);
DROP FUNCTION kaname.authority_personal_bootstrap_ticket_issue_v1(text,text);
DROP FUNCTION kaname._authority_personal_bootstrap_ticket_hmac_v1(bytea,bytea);
DROP TABLE kaname.authority_personal_bootstrap_ticket;
