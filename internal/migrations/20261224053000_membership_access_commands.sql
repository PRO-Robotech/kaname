-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1197

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- Keep the admission even on a failed execution. An immutable key names
-- the original outcome and cannot be re-used by a new membership generation.
CREATE TABLE kaname_history.membership_commands (
    operator_id text NOT NULL,
    request_key bytea NOT NULL CHECK (octet_length(request_key)=32),
    operation_id text UNIQUE NOT NULL,
    admitted_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
    issued_at timestamptz NOT NULL,
    account_id text NOT NULL,
    account_generation uuid NOT NULL,
    account_revision bigint NOT NULL CHECK (account_revision>=0),
    membership_id text NOT NULL,
    user_id text NOT NULL,
    incarnation uuid NOT NULL,
    before_revision bigint NOT NULL CHECK (before_revision>=0),
    suspend boolean NOT NULL CHECK (suspend OR before_revision>0),
    scope_mode text NOT NULL CHECK (scope_mode IN ('global','account')),
    execution_login bytea NOT NULL CHECK (octet_length(execution_login)=32),
    authority_profile jsonb NOT NULL,
    receipt_expired boolean NOT NULL DEFAULT false,
    PRIMARY KEY (operator_id,request_key)
);
CREATE TABLE kaname_history.membership_access_events (
    operation_id text PRIMARY KEY REFERENCES kaname_history.membership_changes(operation_id),
    account_id text NOT NULL,
    account_generation uuid NOT NULL,
    user_id text NOT NULL,
    incarnation uuid NOT NULL,
    revision bigint NOT NULL,
    suspended boolean NOT NULL,
    changed_at timestamptz NOT NULL,
    execution_xid xid8 NOT NULL,
    decision_at timestamptz NOT NULL CHECK (isfinite(decision_at)),
    login_until timestamptz NOT NULL CHECK (isfinite(login_until) AND login_until>decision_at),
    authority_until timestamptz CHECK (isfinite(authority_until) AND authority_until>decision_at),
    UNIQUE (account_id,user_id,revision)
);
-- +goose StatementBegin
DO $acl$
DECLARE role_name name;
BEGIN
    REVOKE ALL ON kaname_history.membership_commands,kaname_history.membership_access_events FROM PUBLIC;
    FOR role_name IN
        SELECT DISTINCT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee
        WHERE c.oid IN ('kaname_history.membership_commands'::regclass,'kaname_history.membership_access_events'::regclass)
          AND a.grantee<>c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON kaname_history.membership_commands,kaname_history.membership_access_events FROM %I',role_name);
    END LOOP;
END $acl$;
-- +goose StatementEnd

-- Both replay and retention require the same operation and admission.
-- The compact marker records only a proved deletion, not receipt contents.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.membership_receipt_matches(
    cmd kaname_history.membership_commands, op kaname.operations, admission kaname.operation_admissions
) RETURNS boolean LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT (op.id,op.created_at,op.created_by,op.principal_type,op.principal_id,op.resource_id,op.account_id)
          = (cmd.operation_id,cmd.issued_at,cmd.operator_id,'user',cmd.operator_id,cmd.account_id,cmd.account_id)
       AND op.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.' ||
           CASE WHEN cmd.suspend THEN 'SuspendMembershipMetadata' ELSE 'ResumeMembershipMetadata' END
       AND op.metadata_data=decode('0a','hex') ||
           set_byte(decode('00','hex'),0,octet_length(cmd.account_id)) || convert_to(cmd.account_id,'UTF8')
       AND NOT op.user_access_labels
       AND (admission.operation_id,admission.issued_at,admission.principal_type,admission.principal_id,admission.metadata_type)
          = (op.id,op.created_at,'user',cmd.operator_id,op.metadata_type)
       AND (admission.target_type,admission.target_id,admission.target_generation,admission.account_id,admission.account_generation)
          = ('iam.account',cmd.account_id,cmd.account_generation,cmd.account_id,cmd.account_generation)
       AND admission.execution_login=cmd.execution_login AND NOT admission.proposed AND NOT admission.mirror
       AND admission.project_id IS NULL;
$$;

CREATE FUNCTION kaname_history.membership_receipt_retire() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    admitted kaname.operation_admissions%ROWTYPE;
BEGIN
    -- Corelib v1.17.0 RetentionSubject uses OperationRetention + ClockDrift,
    -- a strict inequality from modified_at and the transaction's now().
    IF (isfinite(OLD.modified_at) AND OLD.modified_at < now()-interval '168 hours 5 minutes') IS NOT TRUE THEN
        RETURN OLD;
    END IF;
    -- The FK cascade removes this admission after the operation is deleted.
    SELECT * INTO admitted FROM ONLY kaname.operation_admissions a WHERE a.operation_id=OLD.id FOR SHARE;
    IF FOUND THEN
        UPDATE ONLY kaname_history.membership_commands c SET receipt_expired=true
         WHERE c.operation_id=OLD.id AND NOT c.receipt_expired
           AND kaname_history.membership_receipt_matches(c,OLD,admitted);
    END IF;
    RETURN OLD;
END $$;
-- +goose StatementEnd

CREATE TRIGGER membership_receipt_retire BEFORE DELETE ON kaname.operations FOR EACH ROW
    WHEN (OLD.done AND OLD.metadata_type IN ('type.googleapis.com/kaname.cloud.iam.v1.SuspendMembershipMetadata',
                                            'type.googleapis.com/kaname.cloud.iam.v1.ResumeMembershipMetadata'))
    EXECUTE FUNCTION kaname_history.membership_receipt_retire();
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER membership_receipt_retire;

-- The effect and its successful receipt must share the transaction that
-- held the original authorization. A self-suspension removes its own
-- membership authority, so COMMIT validates the protected OLD interval.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.membership_access_finish_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    op_id text;
    decision kaname_history.membership_access_events%ROWTYPE;
    checked_at timestamptz;
BEGIN
    IF TG_RELID='kaname_history.membership_access_events'::regclass THEN
        op_id:=NEW.operation_id;
    ELSIF TG_RELID='kaname.operations'::regclass THEN
        op_id:=NEW.id;
    ELSE
        RAISE EXCEPTION 'Invalid membership completion guard' USING ERRCODE='42501';
    END IF;
    SELECT e.* INTO decision FROM ONLY kaname_history.membership_access_events e
      JOIN ONLY kaname_history.membership_commands c ON c.operation_id=e.operation_id
      JOIN ONLY kaname.operations o ON o.id=c.operation_id
      JOIN ONLY kaname.operation_admissions a ON a.operation_id=c.operation_id
     WHERE e.operation_id=op_id AND e.execution_xid=pg_current_xact_id()
       AND c.admitted_xid<>e.execution_xid AND NOT c.receipt_expired
       AND (e.account_id,e.account_generation,e.user_id,e.incarnation,e.revision,e.suspended)
           =(c.account_id,c.account_generation,c.user_id,c.incarnation,c.before_revision+1,c.suspend)
       AND kaname_history.membership_receipt_matches(c,o,a)
       AND o.done AND o.error_code IS NULL AND o.modified_at=e.changed_at
       AND o.response_type='type.googleapis.com/google.protobuf.Empty' AND o.response_data=''::bytea;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Incomplete membership operation' USING ERRCODE='42501',CONSTRAINT='membership_access_receipt';
    END IF;
    checked_at:=clock_timestamp();
    IF checked_at>=decision.login_until THEN
        RAISE EXCEPTION 'Expired membership login' USING ERRCODE='42501',CONSTRAINT='membership_access_login';
    END IF;
    IF checked_at<decision.decision_at OR checked_at>=decision.authority_until THEN
        RAISE EXCEPTION 'Expired membership authority' USING ERRCODE='40001',CONSTRAINT='membership_access_window';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd

CREATE CONSTRAINT TRIGGER membership_access_event_finish AFTER INSERT ON kaname_history.membership_access_events
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaname_history.membership_access_finish_guard();
ALTER TABLE kaname_history.membership_access_events ENABLE ALWAYS TRIGGER membership_access_event_finish;

CREATE CONSTRAINT TRIGGER membership_access_receipt_finish AFTER UPDATE OF done ON kaname.operations
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (NOT OLD.done AND NEW.done AND NEW.error_code IS NULL AND OLD.metadata_type IN (
        'type.googleapis.com/kaname.cloud.iam.v1.SuspendMembershipMetadata',
        'type.googleapis.com/kaname.cloud.iam.v1.ResumeMembershipMetadata'))
    EXECUTE FUNCTION kaname_history.membership_access_finish_guard();
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER membership_access_receipt_finish;

-- Only a discovery hint. The final result is selected after authorizing
-- the current caller under the primary's signed global decision.
-- +goose StatementBegin
CREATE FUNCTION kaname.membership_access_known(person text,key_digest bytea)
RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF kaname_history.membership_writer_ready() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Membership seat is unavailable' USING ERRCODE='42501';
    END IF;
    RETURN EXISTS (SELECT FROM ONLY kaname_history.membership_commands c
                    WHERE c.operator_id=person AND c.request_key=key_digest);
END $$;
-- +goose StatementEnd

-- Admission and execution use separate global decisions. Bind every input
-- in the owner's transaction-local frame before the policy epoch lock
-- chooses the final clock. The frame carries references, never a bearer.
-- +goose StatementBegin
CREATE FUNCTION kaname.membership_access_prepare(
    runtime_oid oid,runtime_name text,model_id text,catalog_id text,projector text,
    publication bigint,digest text,population jsonb,args jsonb,key_digest bytea,sid text,issuance text
) RETURNS timestamptz LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    started timestamptz;
    proof jsonb;
    contract integer;
    profile jsonb;
    request record;
    current_pair record;
    prior kaname_history.membership_commands%ROWTYPE;
    owner_generation uuid;
    login_stamp bytea;
    known boolean;
BEGIN
    IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
      OR current_setting('session_replication_role')<>'origin' OR pg_is_in_recovery()
      OR to_regclass('pg_temp.kaname_membership_work') IS NOT NULL
      OR octet_length(key_digest)<>32 OR sid='' OR issuance=''
      OR kaname.membership_access_ready(runtime_oid,runtime_name,model_id,catalog_id,projector,publication,digest)
          IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Enrolled membership executor required' USING ERRCODE='42501';
    END IF;
    SELECT * INTO request FROM jsonb_to_record(args) AS r(
        actor text,account text,membership text,person text,generation uuid,revision bigint,account_revision bigint,
        suspended boolean,pause boolean,expected bigint,scope_mode text,operation text,step text);
    IF NOT coalesce(request.operation COLLATE "C" ~ '^iop[0-9abcdefghjkmnpqrstvwxyz]{17}$'
        AND request.actor<>'' AND request.person<>''
        AND kaname.account_id_is_assignable(request.account)
        AND (request.pause OR request.person<>request.actor) AND request.membership<>''
        AND request.generation IS NOT NULL AND request.revision>=0 AND request.account_revision>=0
        AND request.suspended IS NOT NULL AND request.step IN ('admit','apply','replay')
        AND request.scope_mode IN ('global','account')
        AND ((request.pause AND request.expected=0) OR (NOT request.pause AND request.expected>0)),false) THEN
        RAISE EXCEPTION 'Incomplete membership coordinates' USING ERRCODE='22023';
    END IF;
    SELECT c.required_contract INTO STRICT contract FROM ONLY kaname.authority_writer_contract c
     WHERE c.singleton AND c.staged_contract=c.required_contract;
    IF contract=1 THEN
        started:=kaname.authority_protocol_enter_full_v2('global',ARRAY[]::text[],'[]'::jsonb,'identity',
            model_id,catalog_id,projector,'participant',population);
    ELSIF contract=2 THEN
        started:=kaname.authority_protocol_enter_full_v3('global',ARRAY[]::text[],'[]'::jsonb,'identity',
            model_id,catalog_id,projector,'decision',population);
    ELSE
        RAISE EXCEPTION 'Unrecognized membership contract' USING ERRCODE='42501';
    END IF;
    LOCK TABLE ONLY kaname.publication_model_revision,ONLY kaname.authority_publication_activation IN SHARE MODE;
    proof:=kaname.authority_protocol_attestation();
    IF (proof->>'kind',proof->>'mode',proof->>'writer_contract',proof->>'purpose') IS DISTINCT FROM
            ('identity','global',contract::text,CASE WHEN contract=1 THEN 'participant' ELSE 'decision' END)
       OR (proof->>'protocol',proof->>'consumer_abi',proof->>'consumer_profile',proof->>'consumer_finalized')
          IS DISTINCT FROM ('1','2','full','false')
       OR (proof->>'model_id',proof->>'catalog_id',proof->>'projector_version') IS DISTINCT FROM (model_id,catalog_id,projector)
       OR (proof->>'invoker_oid')::oid IS DISTINCT FROM session_user::regrole::oid
       OR (proof->>'backend')::integer IS DISTINCT FROM pg_backend_pid()
       OR (proof->>'transaction_id')::xid8 IS DISTINCT FROM pg_current_xact_id_if_assigned()
       OR nullif(proof->>'nonce','') IS NULL OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM started
       OR kaname.membership_access_ready(runtime_oid,runtime_name,model_id,catalog_id,projector,publication,digest)
          IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Membership decision differs' USING ERRCODE='42501';
    END IF;
    profile:=jsonb_build_array(runtime_oid,runtime_name,session_user::regrole::oid,contract,
        model_id,catalog_id,projector,publication,digest);
    -- Serialize keys and targets under the same ordered barriers as the
    -- permission change. SQL statements after a wait take fresh RC snapshots.
    -- Retention updates only a non-key marker after locking the operation.
    SELECT * INTO prior FROM ONLY kaname_history.membership_commands c
        WHERE c.operator_id=request.actor AND c.request_key=key_digest FOR KEY SHARE NOWAIT;
    known:=FOUND;
    IF known IS DISTINCT FROM (request.step<>'admit') THEN
        RAISE EXCEPTION 'Membership request changed' USING ERRCODE='40001';
    END IF;
    SELECT t.generation INTO owner_generation FROM kaname.operation_live_target('iam.account',request.account) t
        WHERE t.account_id=request.account AND t.generation=t.account_generation;
    IF owner_generation IS NULL THEN
        RAISE EXCEPTION 'Membership account unavailable' USING ERRCODE='42501';
    END IF;
    SELECT i.generation,coalesce(s.revision,0) AS revision,coalesce(s.suspended,false) AS suspended,
           a.revision AS account_revision INTO current_pair
      FROM ONLY kaname.memberships m
      JOIN ONLY kaname_history.membership_instances i ON (i.account_id,i.user_id,i.membership_id)=(m.account_id,m.user_id,m.id)
      JOIN ONLY kaname.accounts parent ON parent.id=m.account_id AND parent.owner_user_id IS DISTINCT FROM m.user_id
      JOIN ONLY kaname.authority_account_access_state a ON a.account_id=m.account_id AND NOT a.suspended
      LEFT JOIN ONLY kaname_history.membership_access s ON s.account_id=m.account_id AND s.user_id=m.user_id
     WHERE (m.id,m.account_id,m.user_id,m.state)=(request.membership,request.account,request.person,'ACTIVE')
     FOR SHARE OF i,parent,a NOWAIT FOR UPDATE OF m NOWAIT;
    IF NOT FOUND OR (current_pair.generation,current_pair.revision,current_pair.suspended,current_pair.account_revision)
        IS DISTINCT FROM (request.generation,request.revision,request.suspended,request.account_revision) THEN
        RAISE EXCEPTION 'Membership target changed' USING ERRCODE='40001';
    END IF;
    PERFORM FROM ONLY kaname.user_login_methods f
        JOIN ONLY kaname.users u ON u.id=f.user_id AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL
        WHERE f.user_id=request.actor AND f.kind='totp' AND f.state='active' FOR SHARE OF f,u NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Membership operator unavailable' USING ERRCODE='42501';
    END IF;
    login_stamp:=kaname.operation_session_stamp(request.operation,request.actor,sid,issuance,request.account);
    IF login_stamp IS NULL THEN
        RAISE EXCEPTION 'Membership login unavailable' USING ERRCODE='42501';
    END IF;
    IF request.step='apply' THEN
        -- Recheck the membership revision in finish, after the current
        -- command right has been confirmed. A stale revision must not be
        -- classified as an invalid execution login.
        IF prior.admitted_xid=pg_current_xact_id()
          OR (NOT request.pause AND prior.before_revision IS DISTINCT FROM request.expected)
          OR (prior.operation_id,prior.account_id,prior.account_generation,prior.account_revision,prior.membership_id,
              prior.user_id,prior.incarnation,prior.suspend,prior.scope_mode,
              prior.execution_login,prior.authority_profile) IS DISTINCT FROM
             (request.operation,request.account,owner_generation,request.account_revision,request.membership,
              request.person,request.generation,request.pause,request.scope_mode,login_stamp,profile)
          OR kaname.operation_hold_login(request.operation,request.actor,sid,issuance,request.account) IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'Membership admission changed' USING ERRCODE='42501';
        END IF;
        PERFORM FROM ONLY kaname.operations o WHERE o.id=prior.operation_id AND NOT o.done
           AND NOT o.user_access_labels AND o.modified_at=o.created_at
           AND num_nonnulls(o.error_code,o.error_message,o.error_details,o.response_type,o.response_data)=0
           FOR UPDATE NOWAIT;
        IF NOT FOUND THEN RAISE EXCEPTION 'No pending membership change' USING ERRCODE='55000'; END IF;
    END IF;
    CREATE TEMP TABLE pg_temp.kaname_membership_work (
        singleton boolean PRIMARY KEY CHECK(singleton), identity jsonb NOT NULL, arguments jsonb NOT NULL,
        authority_profile jsonb NOT NULL, account_generation uuid NOT NULL, request_key bytea NOT NULL,
        login_stamp bytea NOT NULL, session_ref text NOT NULL, issuance_ref text NOT NULL
    ) ON COMMIT DROP;
    IF EXISTS (SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
        WHERE c.oid='pg_temp.kaname_membership_work'::regclass AND a.grantee<>c.relowner) THEN
        RAISE EXCEPTION 'Membership frame is not private' USING ERRCODE='42501';
    END IF;
    INSERT INTO pg_temp.kaname_membership_work VALUES(true,proof,args,profile,owner_generation,key_digest,login_stamp,sid,issuance);
    RETURN started;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.membership_access_finish(at_time timestamptz,audit_id text,authority_deadline timestamptz)
RETURNS TABLE(outcome text,receipt text,finished boolean,failure integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    frame_oid oid:=to_regclass('pg_temp.kaname_membership_work');
    proof jsonb;
    frame record;
    request record;
    cmd kaname_history.membership_commands%ROWTYPE;
    previous kaname.operations%ROWTYPE;
    replay_outcome text := 'existing';
    proved_removal boolean;
    kind text;
    metadata bytea;
    changed timestamptz;
    reason_code text;
    wall_clock timestamptz;
    login_deadline timestamptz;
BEGIN
    IF pg_trigger_depth()<>0 OR current_setting('transaction_isolation')<>'read committed'
      OR current_setting('session_replication_role')<>'origin' OR pg_is_in_recovery()
      OR kaname_history.membership_writer_ready() IS DISTINCT FROM true
      OR NOT EXISTS(SELECT FROM pg_class c WHERE c.oid=frame_oid AND c.relowner=current_user::regrole
        AND c.relnamespace=pg_my_temp_schema() AND c.relkind='r' AND c.relpersistence='t'
        AND NOT(c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition)
        AND NOT EXISTS(SELECT FROM pg_inherits i WHERE c.oid IN(i.inhrelid,i.inhparent))
        AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
        AND NOT EXISTS(SELECT FROM pg_attribute x WHERE x.attrelid=c.oid AND x.attacl IS NOT NULL)) THEN
        RAISE EXCEPTION 'Missing private membership decision' USING ERRCODE='42501';
    END IF;
    DELETE FROM ONLY pg_temp.kaname_membership_work WHERE singleton RETURNING * INTO STRICT frame;
    proof:=kaname.authority_protocol_attestation();
    IF at_time IS NULL OR (proof->>'decision_at')::timestamptz IS DISTINCT FROM at_time
      OR ((frame.identity->>'decision_at')::timestamptz<at_time) IS DISTINCT FROM true
      OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
      OR (frame.identity-ARRAY['decision_at','consumer_finalized']) IS DISTINCT FROM
         (proof-ARRAY['decision_at','consumer_finalized'])
      OR (proof->>'backend')::integer IS DISTINCT FROM pg_backend_pid()
      OR (proof->>'transaction_id')::xid8 IS DISTINCT FROM pg_current_xact_id_if_assigned()
      OR (proof->>'invoker_oid')::oid IS DISTINCT FROM session_user::regrole::oid THEN
        RAISE EXCEPTION 'No final membership decision' USING ERRCODE='42501';
    END IF;
    SELECT * INTO request FROM jsonb_to_record(frame.arguments) AS r(
        actor text,account text,membership text,person text,generation uuid,revision bigint,account_revision bigint,
        suspended boolean,pause boolean,expected bigint,scope_mode text,operation text,step text);
    IF (request.step='apply') IS DISTINCT FROM (audit_id IS NOT NULL)
       OR (authority_deadline IS NOT NULL AND (request.step<>'apply'
           OR NOT isfinite(authority_deadline) OR authority_deadline<=at_time)) THEN
        RAISE EXCEPTION 'Wrong membership stage' USING ERRCODE='42501';
    END IF;
    kind:='type.googleapis.com/kaname.cloud.iam.v1.' ||
        CASE WHEN request.pause THEN 'SuspendMembershipMetadata' ELSE 'ResumeMembershipMetadata' END;
    -- Protobuf field 1. Client account IDs are 3 to 30 ASCII bytes, so
    -- the length is exactly one varint byte for every accepted ID.
    metadata:=decode('0a','hex') || set_byte(decode('00','hex'),0,octet_length(request.account))
        || convert_to(request.account,'UTF8');
    reason_code:=CASE WHEN request.pause THEN 'ABUSE' ELSE 'ABUSE_RESOLVED' END;
    IF request.step<>'admit' THEN
        SELECT * INTO STRICT cmd FROM ONLY kaname_history.membership_commands c
            WHERE c.operator_id=request.actor AND c.request_key=frame.request_key;
        IF (cmd.account_id,cmd.membership_id,cmd.suspend)
            IS DISTINCT FROM (request.account,request.membership,request.pause)
          OR (NOT request.pause AND cmd.before_revision<>request.expected) THEN
            IF request.step<>'replay' THEN
                RAISE EXCEPTION 'Membership receipt mismatch' USING ERRCODE='55000';
            END IF;
            replay_outcome:='conflict';
        ELSIF (cmd.account_generation,cmd.user_id,cmd.incarnation)
            IS DISTINCT FROM (frame.account_generation,request.person,request.generation) THEN
            RAISE EXCEPTION 'Membership receipt scope mismatch' USING ERRCODE='55000';
        ELSE
            BEGIN
                SELECT o.* INTO previous FROM ONLY kaname.operations o
                    JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
                   WHERE o.id=cmd.operation_id AND kaname_history.membership_receipt_matches(cmd,o,a)
                     FOR SHARE OF o,a NOWAIT;
            EXCEPTION WHEN lock_not_available THEN
                RAISE EXCEPTION 'Membership receipt changed' USING ERRCODE='40001';
            END;
            IF NOT FOUND THEN
                -- Retention can commit after the first command read. Recheck
                -- the marker and absence together on the fresh snapshot.
                SELECT c.receipt_expired AND
                       NOT EXISTS (SELECT FROM ONLY kaname.operations o WHERE o.id=c.operation_id) AND
                       NOT EXISTS (SELECT FROM ONLY kaname.operation_admissions a WHERE a.operation_id=c.operation_id)
                    INTO proved_removal FROM ONLY kaname_history.membership_commands c WHERE c.operation_id=cmd.operation_id;
                IF request.step<>'replay' OR proved_removal IS DISTINCT FROM true THEN
                    RAISE EXCEPTION 'Membership receipt mismatch' USING ERRCODE='55000';
                END IF;
                replay_outcome:='expired';
            ELSIF cmd.receipt_expired THEN
                RAISE EXCEPTION 'Membership receipt mismatch' USING ERRCODE='55000';
            END IF;
        END IF;
    END IF;
    IF request.step='admit' THEN
        IF request.suspended=request.pause OR (NOT request.pause AND request.revision<>request.expected) THEN
            RAISE EXCEPTION 'Stale membership change' USING ERRCODE='55000';
        END IF;
        INSERT INTO kaname_history.membership_commands
           (operator_id,request_key,operation_id,issued_at,account_id,account_generation,account_revision,
            membership_id,user_id,incarnation,before_revision,suspend,scope_mode,execution_login,authority_profile)
        VALUES(request.actor,frame.request_key,request.operation,at_time,request.account,frame.account_generation,
            request.account_revision,request.membership,request.person,request.generation,request.revision,request.pause,
            request.scope_mode,frame.login_stamp,frame.authority_profile);
        INSERT INTO kaname.operations
           (id,description,created_at,created_by,modified_at,done,metadata_type,metadata_data,resource_id,
            account_id,principal_type,principal_id,principal_display_name)
        VALUES(request.operation,CASE WHEN request.pause THEN 'Suspend membership' ELSE 'Resume membership' END,
            at_time,request.actor,at_time,false,kind,metadata,request.account,request.account,'user',request.actor,'');
        INSERT INTO kaname.operation_admissions
           (operation_id,issued_at,principal_type,principal_id,metadata_type,target_type,target_id,
            target_generation,account_id,account_generation,proposed,mirror,execution_login)
        VALUES(request.operation,at_time,'user',request.actor,kind,'iam.account',request.account,
            frame.account_generation,request.account,frame.account_generation,false,false,frame.login_stamp);
    END IF;

    -- The pending row exists now. Lock this exact issuance and its cutoff
    -- keys before the last wall-clock check. Replay never takes over a worker.
    IF request.step<>'replay' AND kaname.operation_hold_login(request.operation,request.actor,
        frame.session_ref,frame.issuance_ref,request.account) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Membership login changed' USING ERRCODE='42501';
    END IF;
    wall_clock:=clock_timestamp();
    IF kaname.account_access_factor_current(request.actor,frame.session_ref,wall_clock) IS DISTINCT FROM true
      OR kaname.operation_session_stamp(request.operation,request.actor,frame.session_ref,frame.issuance_ref,request.account)
           IS DISTINCT FROM frame.login_stamp
      OR NOT EXISTS(SELECT FROM ONLY kaname.access_tokens t
         JOIN ONLY kaname.human_sessions s ON s.id=frame.session_ref AND s.user_id=request.actor
         JOIN LATERAL kaname.operation_live_session(request.actor,frame.session_ref,t.family_id) l ON l.session_id=s.id
          WHERE t.jti=frame.issuance_ref AND t.expires_at>wall_clock AND l.scope_mode=request.scope_mode
            AND (l.scope_mode='global' OR (l.account_id=request.account AND l.generation=frame.account_generation))) THEN
        RAISE EXCEPTION 'Membership authorization expired' USING ERRCODE='42501';
    END IF;
    IF request.step='replay' THEN
        IF replay_outcome='existing' THEN
            RETURN QUERY SELECT replay_outcome,previous.id,previous.done,previous.error_code;
        ELSE
            RETURN QUERY SELECT replay_outcome,NULL::text,false,NULL::integer;
        END IF;
        RETURN;
    ELSIF request.step='admit' THEN
        RETURN QUERY SELECT 'accepted'::text,request.operation,false,NULL::integer;
        RETURN;
    END IF;
    IF previous.done OR previous.id<>request.operation OR audit_id=''
      OR cmd.account_revision<>request.account_revision
      OR cmd.authority_profile<>frame.authority_profile OR cmd.execution_login<>frame.login_stamp THEN
        RAISE EXCEPTION 'Membership admission moved' USING ERRCODE='55000';
    END IF;
    IF cmd.before_revision<>request.revision OR request.suspended=request.pause
       OR (NOT request.pause AND request.expected<>request.revision) THEN
        RETURN QUERY SELECT 'stale'::text,NULL::text,false,NULL::integer;
        RETURN;
    END IF;
    -- The login, factor, issuance and policy barriers are still held. Fix
    -- the deadline on OLD so a change to the recipient cannot alter proof.
    SELECT least(s.expires_at,t.expires_at,s.second_factor_verified_at+interval '300 seconds') INTO login_deadline
      FROM ONLY kaname.human_sessions s JOIN ONLY kaname.access_tokens t ON t.jti=frame.issuance_ref
     WHERE s.user_id=request.actor AND s.id=frame.session_ref AND s.second_factor_verified_at IS NOT NULL;
    IF login_deadline IS NULL OR NOT isfinite(login_deadline) OR wall_clock>=login_deadline THEN
        RAISE EXCEPTION 'Expired membership login' USING ERRCODE='42501',CONSTRAINT='membership_access_login';
    END IF;
    IF wall_clock<at_time OR wall_clock>=authority_deadline THEN
        RAISE EXCEPTION 'Expired membership authority' USING ERRCODE='40001',CONSTRAINT='membership_access_window';
    END IF;
    IF kaname_history.record_membership_access(request.actor,frame.request_key,request.operation,request.membership,
        request.account,request.person,request.generation,request.revision,request.pause,reason_code)
        IS DISTINCT FROM request.operation THEN
        RAISE EXCEPTION 'Membership decision differs' USING ERRCODE='40001';
    END IF;
    SELECT confirmed_at INTO STRICT changed FROM ONLY kaname_history.membership_changes e
        WHERE e.operation_id=request.operation AND e.revision=request.revision+1;
    INSERT INTO kaname_history.membership_access_events
        (operation_id,account_id,account_generation,user_id,incarnation,revision,suspended,changed_at,
         execution_xid,decision_at,login_until,authority_until)
    VALUES(request.operation,request.account,frame.account_generation,request.person,request.generation,
           request.revision+1,request.pause,changed,pg_current_xact_id(),at_time,login_deadline,authority_deadline);
    INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload)
    VALUES (audit_id,CASE WHEN request.pause THEN 'iam.membership.suspended' ELSE 'iam.membership.resumed' END,
        request.account,jsonb_build_object('account_id',request.account,'operation_id',request.operation,
        'operator_id',request.actor,'scope_mode',request.scope_mode,'membership_id',request.membership,
        'incarnation',request.generation,'reason',reason_code,'before_revision',request.revision,
        'revision',request.revision+1,'result','applied'));
    UPDATE ONLY kaname.operations SET done=true,modified_at=changed,
        response_type='type.googleapis.com/google.protobuf.Empty',response_data=''::bytea
     WHERE id=request.operation AND NOT done AND error_code IS NULL AND response_type IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'Lost membership receipt' USING ERRCODE='40001'; END IF;
    RETURN QUERY SELECT 'applied'::text,request.operation,true,NULL::integer;
END $$;
-- +goose StatementEnd

-- Remove PUBLIC and any ALTER DEFAULT PRIVILEGES grants. Enrollment is
-- separate and applies only to the actual executor on this primary.
-- +goose StatementBegin
DO $acl$
DECLARE fn regprocedure; role_name name;
BEGIN
    FOREACH fn IN ARRAY ARRAY[
        'kaname.membership_access_known(text,bytea)'::regprocedure,
        'kaname.membership_access_prepare(oid,text,text,text,text,bigint,text,jsonb,jsonb,bytea,text,text)'::regprocedure,
        'kaname.membership_access_finish(timestamptz,text,timestamptz)'::regprocedure,
        'kaname_history.membership_receipt_matches(kaname_history.membership_commands,kaname.operations,kaname.operation_admissions)'::regprocedure,
        'kaname_history.membership_access_finish_guard()'::regprocedure,
        'kaname_history.membership_receipt_retire()'::regprocedure]
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',fn);
        FOR role_name IN
            SELECT DISTINCT r.rolname FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
                JOIN pg_roles r ON r.oid=a.grantee WHERE p.oid=fn AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',fn,role_name);
        END LOOP;
    END LOOP;
END $acl$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
DROP FUNCTION kaname.membership_access_finish(timestamptz,text,timestamptz);
DROP FUNCTION kaname.membership_access_prepare(oid,text,text,text,text,bigint,text,jsonb,jsonb,bytea,text,text);
DROP FUNCTION kaname.membership_access_known(text,bytea);
DROP TRIGGER membership_receipt_retire ON kaname.operations;
DROP TRIGGER membership_access_receipt_finish ON kaname.operations;
DROP TRIGGER membership_access_event_finish ON kaname_history.membership_access_events;
DROP FUNCTION kaname_history.membership_access_finish_guard();
DROP FUNCTION kaname_history.membership_receipt_retire();
DROP FUNCTION kaname_history.membership_receipt_matches(kaname_history.membership_commands,kaname.operations,kaname.operation_admissions);
DROP TABLE kaname_history.membership_access_events,kaname_history.membership_commands;
