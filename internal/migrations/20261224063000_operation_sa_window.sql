-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1197

-- +goose Up
ALTER TABLE kaname.operation_admissions ADD COLUMN sa_window jsonb;

-- A state command or membership removal can revoke the very authority
-- used to execute it. Both use the same receipt and login checks.
-- Confirm and hold the original identity on OLD, then carry only the
-- effective interval and the transaction identity to the deferred checks.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_sa_hold() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    command kaname.operations%ROWTYPE;
    decision timestamptz;
    expires timestamptz;
    login_deadline timestamptz;
    verified_at timestamptz;
    proof jsonb;
    sid text;
    issuance text;
    client text;
    actor text;
    checked_at timestamptz;
    target_kind text;
BEGIN
    IF TG_OP='INSERT' THEN
        IF NEW.sa_window IS NOT NULL THEN
            RAISE EXCEPTION 'Premature state decision' USING ERRCODE='42501',CONSTRAINT='operation_sa_login';
        END IF;
        RETURN NEW;
    END IF;
    target_kind:=CASE OLD.metadata_type
        WHEN 'type.googleapis.com/kaname.cloud.iam.v1.EnableServiceAccountMetadata' THEN 'iam.serviceAccount'
        WHEN 'type.googleapis.com/kaname.cloud.iam.v1.DisableServiceAccountMetadata' THEN 'iam.serviceAccount'
        WHEN 'type.googleapis.com/kaname.cloud.iam.v1.CreateMembershipMetadata' THEN 'iam.account'
        WHEN 'type.googleapis.com/kaname.cloud.iam.v1.ResendInviteMetadata' THEN 'iam.account'
        WHEN 'type.googleapis.com/kaname.cloud.iam.v1.RemoveUserFromAccountMetadata' THEN 'iam.account'
    END;
    IF OLD.sa_window IS NOT NULL OR NEW.sa_window IS NULL
       OR (to_jsonb(OLD)-'sa_window') IS DISTINCT FROM (to_jsonb(NEW)-'sa_window')
       OR target_kind IS NULL OR OLD.target_type IS DISTINCT FROM target_kind OR OLD.proposed OR OLD.mirror
       OR (target_kind='iam.account' AND (OLD.target_id IS DISTINCT FROM OLD.account_id
           OR OLD.project_id IS NOT NULL OR OLD.project_generation IS NOT NULL))
       OR OLD.target_generation IS NULL OR OLD.account_generation IS NULL
       OR pg_is_in_recovery() OR current_setting('transaction_isolation')<>'read committed' THEN
        RAISE EXCEPTION 'Invalid state decision' USING ERRCODE='42501',CONSTRAINT='operation_sa_login';
    END IF;
    decision:=(NEW.sa_window->>'at')::timestamptz;
    expires:=(NEW.sa_window->>'until')::timestamptz;
    SELECT o.* INTO command FROM ONLY kaname.operations o
     WHERE o.id=OLD.operation_id AND NOT o.done AND o.error_code IS NULL AND o.response_type IS NULL
       AND (o.created_at,o.principal_type,o.principal_id,o.metadata_type)=
           (OLD.issued_at,OLD.principal_type,OLD.principal_id,OLD.metadata_type) FOR UPDATE NOWAIT;
    IF NOT FOUND OR decision IS NULL OR NOT isfinite(decision)
       OR (expires IS NOT NULL AND (NOT isfinite(expires) OR expires<=decision))
       OR (NEW.sa_window->>'unbounded')::boolean IS DISTINCT FROM (expires IS NULL)
       OR NOT EXISTS (SELECT FROM kaname.operation_live_target(target_kind,OLD.target_id) t
          WHERE (t.generation,t.account_id,t.account_generation)=
                (OLD.target_generation,OLD.account_id,OLD.account_generation)) THEN
        RAISE EXCEPTION 'Changed state command' USING ERRCODE='42501',CONSTRAINT='operation_sa_login';
    END IF;
    actor:=OLD.principal_id;
    IF OLD.principal_type='user' AND OLD.execution_login IS NOT NULL AND OLD.execution_standing IS NULL THEN
        -- Hold the session, family, account and both revocation coordinates
        -- in the same attempt as the state claim, then the active factor.
        proof:=nullif(current_setting('kaname.operation_sa_login',true),'')::jsonb;
        sid:=proof->>0;
        issuance:=proof->>1;
        IF kaname.operation_hold_login(command.id,actor,sid,issuance,OLD.account_id) IS NOT TRUE THEN
            RAISE EXCEPTION 'Missing held state login' USING ERRCODE='42501',CONSTRAINT='operation_sa_login';
        END IF;
        LOCK TABLE ONLY kaname.user_login_methods IN ROW SHARE MODE NOWAIT;
        PERFORM FROM ONLY kaname.user_login_methods m
          WHERE m.user_id=actor AND m.kind='totp' AND m.state='active' FOR SHARE NOWAIT;
        checked_at:=clock_timestamp();
        IF kaname.operation_session_stamp(command.id,actor,sid,issuance,OLD.account_id)
           IS DISTINCT FROM OLD.execution_login THEN
            RAISE EXCEPTION 'Changed state login' USING ERRCODE='42501',CONSTRAINT='operation_sa_login';
        END IF;
        -- The same factors as memberLoginSQL. Only the time of a verified
        -- factor counts. Session activity and token rotation do not refresh it.
        SELECT least(s.expires_at,t.expires_at), greatest(
            CASE WHEN 'webauthn'=ANY(s.presented_methods)
                AND s.webauthn_verified_at BETWEEN s.authenticated_at AND checked_at THEN s.webauthn_verified_at END,
            CASE WHEN s.presented_methods @> ARRAY['password','lookup_secret']
                AND s.lookup_secret_verified_at BETWEEN s.authenticated_at AND checked_at THEN s.lookup_secret_verified_at END,
            CASE WHEN s.second_factor_verified_at IS NULL AND s.presented_methods @> ARRAY['password','totp']
                AND s.login_totp_verified_at=s.authenticated_at AND s.authenticated_at<=checked_at
                AND EXISTS (SELECT FROM ONLY kaname.user_login_methods m WHERE m.user_id=actor AND m.kind='totp' AND m.state='active')
                THEN s.login_totp_verified_at END,
            CASE WHEN kaname.account_access_factor_current(actor,sid,checked_at) THEN s.second_factor_verified_at END)
          INTO login_deadline,verified_at
          FROM ONLY kaname.human_sessions s
          JOIN ONLY kaname.users u ON u.id=s.user_id AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL
          LEFT JOIN ONLY kaname.access_tokens t ON issuance<>'' AND t.jti=issuance
         WHERE s.user_id=actor AND s.id=sid AND s.ended_at IS NULL AND s.assurance_level IN ('2','3')
           AND (issuance='' OR t.expires_at IS NOT NULL)
           AND NOT EXISTS (SELECT FROM ONLY kaname.user_token_revocations r
                            WHERE r.user_id=actor AND r.revoke_before>=s.authenticated_at);
        IF NOT FOUND OR verified_at IS NULL THEN
            RAISE EXCEPTION 'Missing state factor' USING ERRCODE='42501',CONSTRAINT='operation_sa_login';
        END IF;
        login_deadline:=least(login_deadline,verified_at+interval '300 seconds');
    ELSIF OLD.principal_type='service_account' AND OLD.execution_login IS NULL AND OLD.execution_standing IS NOT NULL THEN
        proof:=nullif(current_setting('kaname.operation_standing',true),'')::jsonb;
        client:=proof->>'client';
        LOCK TABLE ONLY kaname.accounts, ONLY kaname.authority_account_access_state,
            ONLY kaname.service_accounts, ONLY kaname.service_account_oauth_clients IN ROW SHARE MODE NOWAIT;
        LOCK TABLE ONLY kaname.operation_live_instances, ONLY kaname.minted_token_revocations,
            ONLY kaname.session_revocations, ONLY kaname.access_tokens, ONLY kaname.personal_token_issuances
            IN ACCESS SHARE MODE NOWAIT;
        PERFORM FROM ONLY kaname.accounts WHERE id=OLD.account_id FOR SHARE NOWAIT;
        PERFORM FROM ONLY kaname.authority_account_access_state WHERE account_id=OLD.account_id FOR SHARE NOWAIT;
        PERFORM FROM ONLY kaname.service_accounts WHERE id=actor AND enabled FOR SHARE NOWAIT;
        SELECT coalesce(c.expires_at,'infinity'::timestamptz) INTO login_deadline
          FROM ONLY kaname.service_account_oauth_clients c WHERE c.id=client AND c.sva_id=actor FOR SHARE NOWAIT;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Missing standing identity' USING ERRCODE='42501',CONSTRAINT='operation_sa_login';
        END IF;
        IF NOT pg_try_advisory_xact_lock_shared(1262569302,hashtext(actor))
           OR NOT pg_try_advisory_xact_lock_shared(1262569302,hashtext(client))
           OR (proof->>'basic'='false' AND NOT pg_try_advisory_xact_lock_shared(1262569311,hashtext(proof->>'issuance'))) THEN
            RAISE EXCEPTION 'Concurrent state login change' USING ERRCODE='40001';
        END IF;
        IF kaname.operation_standing_stamp(command.id,OLD.principal_type,actor,OLD.account_id,
           OLD.target_type,OLD.target_id,OLD.metadata_type,command.metadata_data,proof,clock_timestamp())
           IS DISTINCT FROM OLD.execution_standing THEN
            RAISE EXCEPTION 'Changed standing identity' USING ERRCODE='42501',CONSTRAINT='operation_sa_login';
        END IF;
        IF proof->>'basic'='false' THEN
            login_deadline:=least(login_deadline,to_timestamp((proof->>'expires')::bigint));
        END IF;
    ELSE
        RAISE EXCEPTION 'Missing state login' USING ERRCODE='42501',CONSTRAINT='operation_sa_login';
    END IF;
    checked_at:=clock_timestamp();
    IF login_deadline IS NULL OR checked_at>=login_deadline THEN
        RAISE EXCEPTION 'Expired state login' USING ERRCODE='42501',CONSTRAINT='operation_sa_login';
    END IF;
    IF checked_at<decision OR checked_at>=expires THEN
        RAISE EXCEPTION 'Expired state decision' USING ERRCODE='40001',CONSTRAINT='operation_sa_window';
    END IF;
    NEW.sa_window:=jsonb_build_object('at',decision,'until',least(expires,login_deadline),
        'xid',pg_current_xact_id()::text);
    RETURN NEW;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.operation_sa_hold() FROM PUBLIC;

CREATE TRIGGER operation_sa_hold BEFORE INSERT OR UPDATE OF sa_window ON kaname.operation_admissions
    FOR EACH ROW EXECUTE FUNCTION kaname.operation_sa_hold();
ALTER TABLE kaname.operation_admissions ENABLE ALWAYS TRIGGER operation_sa_hold;

-- A claimed attempt must finish, and a successful public result must have
-- a claim. A cancellation or a failed attempt has neither a receipt update
-- nor a successful result. Neither side alone commits.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_sa_finish() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    receipt kaname.operation_admissions%ROWTYPE;
    command kaname.operations%ROWTYPE;
    checked_at timestamptz;
    expected_type text;
BEGIN
    IF TG_RELID='kaname.operation_admissions'::regclass THEN
        receipt:=NEW;
        SELECT o.* INTO STRICT command FROM ONLY kaname.operations o WHERE o.id=receipt.operation_id;
    ELSIF TG_RELID='kaname.operations'::regclass THEN
        command:=NEW;
        SELECT a.* INTO receipt FROM ONLY kaname.operation_admissions a WHERE a.operation_id=command.id;
        -- Trusted internal operations do not use the public admission port.
        IF NOT FOUND THEN RETURN NULL; END IF;
    ELSE
        RAISE EXCEPTION 'Invalid state trigger' USING ERRCODE='42501',CONSTRAINT='operation_sa_login';
    END IF;
    expected_type:=CASE receipt.metadata_type
        WHEN 'type.googleapis.com/kaname.cloud.iam.v1.EnableServiceAccountMetadata' THEN 'type.googleapis.com/kaname.cloud.iam.v1.ServiceAccount'
        WHEN 'type.googleapis.com/kaname.cloud.iam.v1.DisableServiceAccountMetadata' THEN 'type.googleapis.com/kaname.cloud.iam.v1.ServiceAccount'
        WHEN 'type.googleapis.com/kaname.cloud.iam.v1.CreateMembershipMetadata' THEN 'type.googleapis.com/kaname.cloud.iam.v1.Membership'
        WHEN 'type.googleapis.com/kaname.cloud.iam.v1.ResendInviteMetadata' THEN 'type.googleapis.com/kaname.cloud.iam.v1.User'
        WHEN 'type.googleapis.com/kaname.cloud.iam.v1.RemoveUserFromAccountMetadata' THEN 'type.googleapis.com/google.protobuf.Empty'
    END;
    IF (receipt.sa_window->>'xid')::xid8 IS DISTINCT FROM pg_current_xact_id()
       OR (command.created_at,command.principal_type,command.principal_id,command.metadata_type)
          IS DISTINCT FROM (receipt.issued_at,receipt.principal_type,receipt.principal_id,receipt.metadata_type)
       OR command.done IS NOT TRUE OR command.error_code IS NOT NULL
       OR expected_type IS NULL OR command.response_type IS DISTINCT FROM expected_type
       OR (expected_type='type.googleapis.com/google.protobuf.Empty') IS DISTINCT FROM
          (coalesce(octet_length(command.response_data),0)=0)
       OR (receipt.target_type='iam.serviceAccount' AND NOT EXISTS (SELECT FROM ONLY kaname.service_accounts s
             WHERE s.id=receipt.target_id AND s.account_id=receipt.account_id
               AND s.enabled=(receipt.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.EnableServiceAccountMetadata')
               AND s.xmin=pg_current_xact_id()::xid)) THEN
        RAISE EXCEPTION 'Incomplete state operation' USING ERRCODE='42501',CONSTRAINT='operation_sa_login';
    END IF;
    checked_at:=clock_timestamp();
    IF (checked_at>=(receipt.sa_window->>'at')::timestamptz AND
        checked_at<(receipt.sa_window->>'until')::timestamptz) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Expired state decision' USING ERRCODE='40001',CONSTRAINT='operation_sa_window';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.operation_sa_finish() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER operation_sa_receipt_finish AFTER UPDATE OF sa_window ON kaname.operation_admissions
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.sa_window IS NOT NULL)
    EXECUTE FUNCTION kaname.operation_sa_finish();
ALTER TABLE kaname.operation_admissions ENABLE ALWAYS TRIGGER operation_sa_receipt_finish;

CREATE CONSTRAINT TRIGGER operation_sa_result_finish AFTER UPDATE OF done ON kaname.operations
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NOT OLD.done AND NEW.done AND NEW.error_code IS NULL
      AND OLD.metadata_type IN ('type.googleapis.com/kaname.cloud.iam.v1.EnableServiceAccountMetadata',
          'type.googleapis.com/kaname.cloud.iam.v1.DisableServiceAccountMetadata'))
    EXECUTE FUNCTION kaname.operation_sa_finish();
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER operation_sa_result_finish;

CREATE CONSTRAINT TRIGGER operation_member_result_finish AFTER UPDATE OF done ON kaname.operations
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NOT OLD.done AND NEW.done AND NEW.error_code IS NULL
      AND OLD.metadata_type IN ('type.googleapis.com/kaname.cloud.iam.v1.CreateMembershipMetadata',
          'type.googleapis.com/kaname.cloud.iam.v1.ResendInviteMetadata',
          'type.googleapis.com/kaname.cloud.iam.v1.RemoveUserFromAccountMetadata'))
    EXECUTE FUNCTION kaname.operation_sa_finish();
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER operation_member_result_finish;

-- +goose Down
DROP TRIGGER operation_member_result_finish ON kaname.operations;
DROP TRIGGER operation_sa_result_finish ON kaname.operations;
DROP TRIGGER operation_sa_receipt_finish ON kaname.operation_admissions;
DROP TRIGGER operation_sa_hold ON kaname.operation_admissions;
DROP FUNCTION kaname.operation_sa_finish();
DROP FUNCTION kaname.operation_sa_hold();
ALTER TABLE kaname.operation_admissions DROP COLUMN sa_window;
