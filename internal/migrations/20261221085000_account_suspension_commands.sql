-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1061
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- Idempotency survives the operation retention interval. Neither the raw
-- key nor an authentication secret is persisted. Re-creating an account
-- with the same ID cannot inherit a receipt from an older generation.
CREATE TABLE kaname.authority_account_access_commands (
    operator_id text NOT NULL,
    request_key bytea NOT NULL CHECK (octet_length(request_key)=32),
    session_id text NOT NULL,
    account_id text NOT NULL,
    generation uuid NOT NULL,
    suspend boolean NOT NULL,
    before_revision bigint NOT NULL CHECK(before_revision>=0),
    operation_id text UNIQUE NOT NULL,
    issued_at timestamptz NOT NULL,
    metadata_type text NOT NULL,
    metadata_digest bytea NOT NULL,
    admitted_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
    PRIMARY KEY(operator_id,request_key)
);

-- Durable invalidations. Only the canonical account, its generation and
-- committed transition are needed to retire an older cached decision.
CREATE TABLE kaname.authority_account_access_events (
    account_id text NOT NULL,
    generation uuid NOT NULL,
    revision bigint NOT NULL,
    suspended boolean NOT NULL,
    changed_at timestamptz NOT NULL,
    operation_id text UNIQUE NOT NULL REFERENCES kaname.authority_account_access_commands(operation_id),
    PRIMARY KEY(account_id,generation,revision)
);
-- +goose StatementBegin
DO $acl$
DECLARE role_name text;
BEGIN
    REVOKE ALL ON kaname.authority_account_access_commands,kaname.authority_account_access_events FROM PUBLIC;
    FOR role_name IN
        SELECT DISTINCT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee
        WHERE c.oid IN ('kaname.authority_account_access_commands'::regclass,'kaname.authority_account_access_events'::regclass)
            AND r.oid<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON kaname.authority_account_access_commands,kaname.authority_account_access_events FROM %I',role_name);
    END LOOP;
END
$acl$;
-- +goose StatementEnd

-- Lock the live login and the target before the policy writer samples time.
-- A cutoff may not exist yet, so a row lock alone cannot serialize insertion.
-- +goose StatementBegin
CREATE FUNCTION kaname.account_access_lock(person text, sid text, target text, changing boolean)
RETURNS TABLE(is_owner boolean, is_suspended boolean, current_revision bigint, last_change timestamptz, instance uuid)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE proof jsonb;
BEGIN
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'purpose' IS DISTINCT FROM 'decision' OR proof->>'kind' IS DISTINCT FROM 'resource'
       OR (proof->>'mode' IS DISTINCT FROM 'global' AND (proof->'accounts' ? target) IS DISTINCT FROM true) THEN
        RAISE EXCEPTION 'Account decision required' USING ERRCODE='42501';
    END IF;
    PERFORM FROM ONLY kaname.users WHERE id=person FOR SHARE;
    PERFORM FROM ONLY kaname.human_sessions WHERE id=sid AND user_id=person FOR SHARE;
    IF NOT FOUND THEN RETURN; END IF;
    IF changing THEN
        PERFORM FROM ONLY kaname.user_login_methods
         WHERE user_id=person AND kind='totp' AND state='active' FOR SHARE;
    END IF;
    PERFORM kaname._authority_minted_cutoff_key_v3(person);
    PERFORM FROM ONLY kaname.user_token_revocations WHERE user_id=person FOR SHARE;
    IF changing THEN
        PERFORM FROM ONLY kaname.authority_account_access_state WHERE account_id=target FOR UPDATE;
    ELSE
        PERFORM FROM ONLY kaname.authority_account_access_state WHERE account_id=target FOR SHARE;
    END IF;
    RETURN QUERY
        SELECT coalesce(a.owner_user_id=person,false), s.suspended, s.revision, s.changed_at, t.generation
          FROM ONLY kaname.authority_account_access_state s
          JOIN ONLY kaname.accounts a ON a.id=s.account_id
          JOIN kaname.operation_live_target('iam.account',target) t ON t.account_id=a.id
         WHERE s.account_id=target;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.account_access_lock(text,text,text,boolean) FROM PUBLIC;

-- The SQL grant is intentionally narrow. It is not a generic state setter.
-- The policy writer already checked the native identity_suspender relation.
-- Independently require the live cluster grant and the original session here.
-- A NULL audit_id selects admission. Completion must name the exact pending
-- operation in a later transaction. A repeated admission cannot apply it.
-- +goose StatementBegin
CREATE FUNCTION kaname.account_access_command(
    person text, sid text, target text, key_digest bytea, stop_access boolean,
    expected bigint, op text, metadata bytea, audit_id text)
RETURNS TABLE(outcome text, receipt text, finished boolean, failure integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    state record;
    cmd kaname.authority_account_access_commands%ROWTYPE;
    previous kaname.operations%ROWTYPE;
    decision_time timestamptz;
    changed timestamptz;
    kind text;
    applying boolean := audit_id IS NOT NULL;
BEGIN
    SELECT * INTO state FROM kaname.account_access_lock(person,sid,target,true);
    IF NOT FOUND OR op IS NULL OR op='' OR stop_access IS NULL OR expected IS NULL
       OR key_digest IS NULL OR octet_length(key_digest)<>32 OR metadata IS NULL
       OR (stop_access AND expected<>0) OR (NOT stop_access AND expected<=0) THEN
        RETURN;
    END IF;
    kind:='type.googleapis.com/kaname.cloud.iam.v1.' ||
        CASE WHEN stop_access THEN 'SuspendAccountMetadata' ELSE 'ResumeAccountMetadata' END;
    SELECT * INTO cmd FROM ONLY kaname.authority_account_access_commands
     WHERE operator_id=person AND request_key=key_digest;
    IF cmd.operation_id IS NOT NULL AND cmd.account_id=target AND cmd.generation=state.instance THEN
        SELECT * INTO previous FROM ONLY kaname.operations o
         WHERE o.id=cmd.operation_id AND o.created_at=cmd.issued_at
           AND o.principal_type='user' AND o.principal_id=person
           AND o.metadata_type=cmd.metadata_type AND sha256(o.metadata_data)=cmd.metadata_digest
           AND o.account_id=target AND o.resource_id=target FOR UPDATE;
    END IF;
    decision_time:=clock_timestamp();
    IF kaname.account_access_factor_current(person,sid,decision_time) IS DISTINCT FROM true
       OR NOT EXISTS (SELECT FROM kaname.operation_live_session(person,sid,NULL) l
                      WHERE l.scope_mode='global' OR (l.scope_mode='account' AND l.account_id=target))
       OR NOT EXISTS (SELECT FROM ONLY kaname.cluster_admin_grants
                      WHERE cluster_id=kaname.cluster_anchor() AND subject_type='user' AND subject_id=person
                        AND (granted_until IS NULL OR (isfinite(granted_until) AND granted_until>decision_time))) THEN
        RETURN;
    END IF;

    IF cmd.operation_id IS NOT NULL THEN
        IF previous.id IS NULL OR cmd.suspend<>stop_access OR cmd.metadata_type<>kind
           OR cmd.metadata_digest<>sha256(metadata) OR (NOT stop_access AND cmd.before_revision<>expected) THEN
            RETURN QUERY SELECT 'conflict'::text,NULL::text,false,NULL::integer;
            RETURN;
        END IF;
        IF NOT applying OR previous.done THEN
            RETURN QUERY SELECT 'existing'::text,previous.id,previous.done,previous.error_code;
            RETURN;
        END IF;
        IF cmd.operation_id<>op OR cmd.session_id<>sid OR cmd.admitted_xid=pg_current_xact_id() THEN RETURN; END IF;
    ELSIF applying THEN
        RETURN;
    END IF;

    IF state.is_suspended=stop_access OR (NOT stop_access AND state.current_revision<>expected)
       OR (applying AND cmd.before_revision<>state.current_revision) THEN
        RETURN QUERY SELECT 'stale'::text,NULL::text,false,NULL::integer;
        RETURN;
    END IF;
    IF NOT applying THEN
        INSERT INTO kaname.operations
            (id,description,created_at,created_by,modified_at,done,metadata_type,metadata_data,resource_id,
             account_id,principal_type,principal_id,principal_display_name)
        VALUES (op,CASE WHEN stop_access THEN 'Suspend account' ELSE 'Resume account' END,
                decision_time,person,decision_time,false,kind,metadata,target,target,'user',person,'');
        INSERT INTO kaname.authority_account_access_commands
            (operator_id,request_key,session_id,account_id,generation,suspend,before_revision,
             operation_id,issued_at,metadata_type,metadata_digest)
        VALUES (person,key_digest,sid,target,state.instance,stop_access,state.current_revision,
                op,decision_time,kind,sha256(metadata));
        RETURN QUERY SELECT 'accepted'::text,op,false,NULL::integer;
        RETURN;
    END IF;

    UPDATE ONLY kaname.authority_account_access_state SET suspended=stop_access,revision=revision+1
     WHERE account_id=target AND revision=cmd.before_revision AND suspended<>stop_access
     RETURNING changed_at INTO STRICT changed;
    INSERT INTO kaname.authority_account_access_events
        (account_id,generation,revision,suspended,changed_at,operation_id)
    VALUES (target,cmd.generation,cmd.before_revision+1,stop_access,changed,op);
    INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload)
    VALUES (audit_id,CASE WHEN stop_access THEN 'iam.account.suspended' ELSE 'iam.account.resumed' END,
        target,jsonb_build_object('account_id',target,'operation_id',op,'operator_id',person,
           'reason',CASE WHEN stop_access THEN 'ABUSE' ELSE 'ABUSE_RESOLVED' END,
           'revision',cmd.before_revision+1));
    UPDATE ONLY kaname.operations SET done=true,modified_at=changed,
        response_type='type.googleapis.com/google.protobuf.Empty',response_data=''::bytea
     WHERE id=op AND NOT done AND error_code IS NULL AND response_type IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'Cannot complete account operation' USING ERRCODE='40001'; END IF;
    RETURN QUERY SELECT 'applied'::text,op,true,NULL::integer;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.account_access_command(text,text,text,bytea,boolean,bigint,text,bytea,text) FROM PUBLIC;

-- Only an index for finding the decision scope. This function never grants
-- permission to read the receipt or any field of the underlying operation.
-- +goose StatementBegin
CREATE FUNCTION kaname.account_access_receipt_target(person text,op text)
RETURNS TABLE(target text,instance uuid,issued_at timestamptz,kind text,digest bytea)
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT c.account_id,c.generation,c.issued_at,c.metadata_type,c.metadata_digest
    FROM ONLY kaname.authority_account_access_commands c
    WHERE c.operator_id=person AND c.operation_id=op;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.account_access_receipt_target(text,text) FROM PUBLIC;

-- +goose StatementBegin
DO $runtime$
DECLARE runtime_role text;
BEGIN
    FOR runtime_role IN
        SELECT DISTINCT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname.operations'::regclass AND r.oid<>c.relowner
            AND a.privilege_type='INSERT' AND has_table_privilege(r.oid,'kaname.operations','UPDATE')
    LOOP
        EXECUTE format('GRANT EXECUTE ON FUNCTION kaname.account_access_lock(text,text,text,boolean), kaname.account_access_command(text,text,text,bytea,boolean,bigint,text,bytea,text), kaname.account_access_receipt_target(text,text) TO %I',runtime_role);
    END LOOP;
END
$runtime$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname.authority_account_access_commands) THEN
        RAISE EXCEPTION 'Cannot drop account access receipts' USING ERRCODE='55000';
    END IF;
END
$guard$;
-- +goose StatementEnd
DROP FUNCTION kaname.account_access_receipt_target(text,text);
DROP FUNCTION kaname.account_access_command(text,text,text,bytea,boolean,bigint,text,bytea,text);
DROP FUNCTION kaname.account_access_lock(text,text,text,boolean);
DROP TABLE kaname.authority_account_access_events;
DROP TABLE kaname.authority_account_access_commands;
