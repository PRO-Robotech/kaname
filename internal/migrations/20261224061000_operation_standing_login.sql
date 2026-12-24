-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md
-- PRO-Robotech/kaname#1197

-- +goose Up
ALTER TABLE kaname.operation_admissions ADD COLUMN execution_standing bytea;

-- A standing login has no SID. Index the exact physical credential and
-- issuer. The proof carries the signed issuance times or the verified
-- Basic row identity, plus a random one-operation witness. Never select
-- key data. The operation retains only a digest.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_standing_stamp(
    op text, actor_kind text, actor text, owner_id text, target_kind text, target text,
    meta text, data bytea, proof jsonb, at_time timestamptz)
RETURNS bytea LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
WITH identity_row AS (
    SELECT 'iam.user' AS kind,c.created_at,c.expires_at,c.credential_kind,
           kaname.operation_membership_stamp(owner_id,actor) AS membership
      FROM ONLY kaname.user_oauth_clients c
      JOIN ONLY kaname.users u ON u.id=c.user_id
     WHERE actor_kind='user' AND u.id=actor AND c.id=proof->>'client'
       AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL
       AND (proof->>'basic'='false' OR NOT EXISTS (
           SELECT FROM ONLY kaname.user_token_revocations r
            WHERE r.user_id=actor AND r.revoke_before>=c.created_at))
    UNION ALL
    SELECT 'iam.serviceAccount',c.created_at,c.expires_at,c.credential_kind,NULL::text
      FROM ONLY kaname.service_account_oauth_clients c
      JOIN ONLY kaname.service_accounts s ON s.id=c.sva_id
     WHERE actor_kind='service_account' AND s.id=actor AND c.id=proof->>'client' AND s.enabled
)
SELECT sha256(convert_to(jsonb_build_array('kaname.operation.standing/1',op,actor_kind,actor,
          principal.generation,owner_id,kaname.account_page_visibility(ARRAY[owner_id]),c.membership,
          target_kind,target,meta,encode(sha256(data),'hex'),proof,c.credential_kind,
          extract(epoch FROM c.created_at),extract(epoch FROM c.expires_at))::text,'UTF8'))
 FROM identity_row c
 JOIN ONLY kaname.operation_live_instances principal ON principal.object_id=actor AND principal.object_type=c.kind
 WHERE nullif(proof->>'nonce','') IS NOT NULL AND nullif(proof->>'client','') IS NOT NULL
   AND EXISTS(SELECT FROM kaname.active_account_ids WHERE account_id=owner_id)
   AND (c.expires_at IS NULL OR c.expires_at>at_time)
   AND ((proof->>'basic'='true' AND c.credential_kind='SECRET' AND c.expires_at IS NOT NULL
         AND proof->>'issuance'='' AND proof->>'issued'='0' AND proof->>'expires'='0')
     OR (proof->>'basic'='false' AND nullif(proof->>'issuance','') IS NOT NULL
         -- Admission and commit use the primary clock. The ingress
         -- allowance for clock skew does not extend an outstanding write.
         AND (proof->>'issued')::bigint>0 AND (proof->>'expires')::bigint>extract(epoch FROM at_time)
         AND NOT EXISTS (SELECT FROM ONLY kaname.minted_token_revocations r
                          WHERE r.subject IN (actor,proof->>'client')
                            AND extract(epoch FROM r.revoke_before)>=(proof->>'issued')::bigint)
         AND NOT EXISTS (SELECT FROM ONLY kaname.session_revocations j
                          WHERE j.token_jti=proof->>'issuance' AND j.ttl_expires_at>at_time)
         AND NOT EXISTS (SELECT FROM ONLY kaname.access_tokens t WHERE t.jti=proof->>'issuance')
         AND NOT EXISTS (SELECT FROM ONLY kaname.personal_token_issuances i WHERE i.jti=proof->>'issuance'
                          AND (actor_kind<>'user' OR i.user_id<>actor OR i.client_id<>proof->>'client'
                           OR extract(epoch FROM i.issued_at)<>(proof->>'issued')::bigint
                           OR extract(epoch FROM i.expires_at)<>(proof->>'expires')::bigint))));
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.operation_standing_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    receipt kaname.operation_admissions%ROWTYPE;
    command kaname.operations%ROWTYPE;
    proof jsonb;
    expected_type text;
    actor text;
    client text;
    completed boolean;
BEGIN
    IF TG_OP='UPDATE' AND TG_RELID='kaname.operation_admissions'::regclass
       AND TG_NAME IN ('operation_standing_birth','operation_standing_birth_finish') THEN
        receipt:=OLD;
        SELECT o.* INTO STRICT command FROM ONLY kaname.operations o WHERE o.id=receipt.operation_id;
        IF NOT receipt.proposed OR receipt.write_proof IS NULL OR NEW.write_proof IS NOT NULL
           OR NEW.execution_standing IS DISTINCT FROM receipt.execution_standing
           OR (NEW.account_id,NEW.account_generation) IS DISTINCT FROM (receipt.account_id,receipt.account_generation) THEN
            RAISE EXCEPTION 'Invalid creation witness' USING ERRCODE='42501',CONSTRAINT='operation_standing_login';
        END IF;
        completed:=false;
    ELSIF TG_OP='UPDATE' AND TG_RELID='kaname.operations'::regclass
       AND TG_NAME IN ('operation_standing_change','operation_standing_change_finish') THEN
        command:=NEW;
        SELECT a.* INTO receipt FROM ONLY kaname.operation_admissions a WHERE a.operation_id=OLD.id;
        IF NOT FOUND OR receipt.execution_standing IS NULL THEN RETURN NULL; END IF;
        expected_type := CASE WHEN receipt.metadata_type LIKE 'type.googleapis.com/kaname.cloud.iam.v1.Delete%'
             THEN 'type.googleapis.com/google.protobuf.Empty'
             ELSE 'type.googleapis.com/kaname.cloud.iam.v1.' ||
                CASE receipt.target_type WHEN 'iam.project' THEN 'Project' WHEN 'iam.group' THEN 'Group'
                      WHEN 'iam.serviceAccount' THEN 'ServiceAccount' END END;
        IF receipt.proposed OR receipt.target_generation IS NULL OR expected_type IS NULL
           OR command.response_type IS DISTINCT FROM expected_type
           OR ((expected_type='type.googleapis.com/google.protobuf.Empty') IS DISTINCT FROM
               (coalesce(octet_length(command.response_data),0)=0)) THEN
            RAISE EXCEPTION 'Invalid change result' USING ERRCODE='42501',CONSTRAINT='operation_standing_login';
        END IF;
        completed:=true;
    ELSE
        RAISE EXCEPTION 'Invalid standing admission source' USING ERRCODE='42501';
    END IF;
    proof:=nullif(current_setting('kaname.operation_standing',true),'')::jsonb;
    actor:=receipt.principal_id;
    client:=proof->>'client';
    IF proof IS NULL OR client IS NULL OR receipt.execution_login IS NOT NULL OR receipt.mirror
       OR current_setting('transaction_isolation')<>'read committed' OR pg_is_in_recovery()
       OR receipt.execution_standing IS NULL OR receipt.account_id IS NULL
       OR (command.id,command.created_at,command.principal_type,command.principal_id,command.metadata_type,command.done)
          IS DISTINCT FROM (receipt.operation_id,receipt.issued_at,receipt.principal_type,actor,receipt.metadata_type,completed)
       OR command.error_code IS NOT NULL THEN
        RAISE EXCEPTION 'Missing standing login' USING ERRCODE='42501',CONSTRAINT='operation_standing_login';
    END IF;
    IF TG_NAME IN ('operation_standing_birth','operation_standing_change') THEN
        BEGIN
            -- Protect absent cutoff rows with the same keys used by the
            -- revocation writers. Never wait after a protected decision.
            -- FOR SHARE NOWAIT only covers tuples. Take relation locks
            -- first, including the sources used to plan both stamp arms.
            LOCK TABLE ONLY kaname.operation_admissions, ONLY kaname.accounts,
                ONLY kaname.authority_account_access_state IN ROW SHARE MODE NOWAIT;
            LOCK TABLE ONLY kaname.operation_live_instances, ONLY kaname_history.membership_instances,
                ONLY kaname_history.membership_access, ONLY kaname.users, ONLY kaname.user_oauth_clients,
                ONLY kaname.user_token_revocations, ONLY kaname.service_accounts,
                ONLY kaname.service_account_oauth_clients, ONLY kaname.minted_token_revocations,
                ONLY kaname.session_revocations, ONLY kaname.access_tokens,
                ONLY kaname.personal_token_issuances IN ACCESS SHARE MODE NOWAIT;
            PERFORM FROM ONLY kaname.operation_admissions WHERE operation_id=receipt.operation_id FOR SHARE NOWAIT;
            PERFORM FROM ONLY kaname.accounts WHERE id=receipt.account_id FOR SHARE NOWAIT;
            PERFORM FROM ONLY kaname.authority_account_access_state WHERE account_id=receipt.account_id FOR SHARE NOWAIT;
            IF receipt.principal_type='user' THEN
                LOCK TABLE ONLY kaname.users, ONLY kaname.user_oauth_clients,
                    ONLY kaname.memberships, ONLY kaname.user_token_revocations IN ROW SHARE MODE NOWAIT;
                PERFORM FROM ONLY kaname.users WHERE id=actor FOR SHARE NOWAIT;
                PERFORM FROM ONLY kaname.user_oauth_clients WHERE id=client AND user_id=actor FOR SHARE NOWAIT;
                PERFORM FROM ONLY kaname.memberships WHERE account_id=receipt.account_id AND user_id=actor FOR SHARE NOWAIT;
                PERFORM FROM ONLY kaname.user_token_revocations WHERE user_id=actor FOR SHARE NOWAIT;
            ELSE
                LOCK TABLE ONLY kaname.service_accounts, ONLY kaname.service_account_oauth_clients
                    IN ROW SHARE MODE NOWAIT;
                PERFORM FROM ONLY kaname.service_accounts WHERE id=actor FOR SHARE NOWAIT;
                PERFORM FROM ONLY kaname.service_account_oauth_clients WHERE id=client AND sva_id=actor FOR SHARE NOWAIT;
            END IF;
            IF NOT pg_try_advisory_xact_lock_shared(1262569302,hashtext(actor))
              OR NOT pg_try_advisory_xact_lock_shared(1262569302,hashtext(client))
              OR (proof->>'basic'='false' AND NOT pg_try_advisory_xact_lock_shared(1262569311,hashtext(proof->>'issuance'))) THEN
                RAISE EXCEPTION 'Concurrent standing login change' USING ERRCODE='40001';
            END IF;
        EXCEPTION WHEN lock_not_available THEN
            RAISE EXCEPTION 'Concurrent standing login change' USING ERRCODE='40001';
        END;
    END IF;
    IF kaname.operation_standing_stamp(command.id,receipt.principal_type,actor,receipt.account_id,
       receipt.target_type,receipt.target_id,command.metadata_type,command.metadata_data,proof,clock_timestamp())
       IS DISTINCT FROM receipt.execution_standing THEN
        RAISE EXCEPTION 'Changed standing login' USING ERRCODE='42501',CONSTRAINT='operation_standing_login';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.operation_standing_guard() FROM PUBLIC;

CREATE TRIGGER operation_standing_birth AFTER UPDATE OF target_generation ON kaname.operation_admissions
    FOR EACH ROW WHEN (OLD.proposed AND OLD.target_generation IS NULL AND NEW.target_generation IS NOT NULL
      AND OLD.execution_standing IS NOT NULL AND OLD.target_type IN ('iam.project','iam.group','iam.serviceAccount'))
    EXECUTE FUNCTION kaname.operation_standing_guard();
ALTER TABLE kaname.operation_admissions ENABLE ALWAYS TRIGGER operation_standing_birth;

CREATE CONSTRAINT TRIGGER operation_standing_birth_finish AFTER UPDATE OF target_generation ON kaname.operation_admissions
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW WHEN (OLD.proposed AND OLD.target_generation IS NULL AND NEW.target_generation IS NOT NULL
      AND OLD.execution_standing IS NOT NULL AND OLD.target_type IN ('iam.project','iam.group','iam.serviceAccount'))
    EXECUTE FUNCTION kaname.operation_standing_guard();
ALTER TABLE kaname.operation_admissions ENABLE ALWAYS TRIGGER operation_standing_birth_finish;

CREATE TRIGGER operation_standing_change AFTER UPDATE OF done ON kaname.operations
    FOR EACH ROW WHEN (NOT OLD.done AND NEW.done AND NEW.error_code IS NULL AND OLD.metadata_type IN (
        'type.googleapis.com/kaname.cloud.iam.v1.UpdateProjectMetadata',
        'type.googleapis.com/kaname.cloud.iam.v1.DeleteProjectMetadata',
        'type.googleapis.com/kaname.cloud.iam.v1.UpdateGroupMetadata',
        'type.googleapis.com/kaname.cloud.iam.v1.DeleteGroupMetadata',
        'type.googleapis.com/kaname.cloud.iam.v1.UpdateServiceAccountMetadata',
        'type.googleapis.com/kaname.cloud.iam.v1.DeleteServiceAccountMetadata'))
    EXECUTE FUNCTION kaname.operation_standing_guard();
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER operation_standing_change;

CREATE CONSTRAINT TRIGGER operation_standing_change_finish AFTER UPDATE OF done ON kaname.operations
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW WHEN (NOT OLD.done AND NEW.done AND NEW.error_code IS NULL AND OLD.metadata_type IN (
        'type.googleapis.com/kaname.cloud.iam.v1.UpdateProjectMetadata',
        'type.googleapis.com/kaname.cloud.iam.v1.DeleteProjectMetadata',
        'type.googleapis.com/kaname.cloud.iam.v1.UpdateGroupMetadata',
        'type.googleapis.com/kaname.cloud.iam.v1.DeleteGroupMetadata',
        'type.googleapis.com/kaname.cloud.iam.v1.UpdateServiceAccountMetadata',
        'type.googleapis.com/kaname.cloud.iam.v1.DeleteServiceAccountMetadata'))
    EXECUTE FUNCTION kaname.operation_standing_guard();
ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER operation_standing_change_finish;

-- +goose Down
DROP TRIGGER operation_standing_change_finish ON kaname.operations;
DROP TRIGGER operation_standing_change ON kaname.operations;
DROP TRIGGER operation_standing_birth_finish ON kaname.operation_admissions;
DROP TRIGGER operation_standing_birth ON kaname.operation_admissions;
DROP FUNCTION kaname.operation_standing_guard();
DROP FUNCTION kaname.operation_standing_stamp(text,text,text,text,text,text,text,bytea,jsonb,timestamptz);
ALTER TABLE kaname.operation_admissions DROP COLUMN execution_standing;
