-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md
-- PRO-Robotech/kaname#1248, PRO-Robotech/kaname#1197

-- +goose Up
-- Admission and execution have different lifetimes. History stays readable
-- under its own policy even after the login behind a pending command ends.
ALTER TABLE kaname.operation_admissions ADD COLUMN execution_login bytea;

-- A global session remains usable when a membership changes. An earlier
-- command issued under that membership still needs a new decision.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_membership_stamp(owner_id text, person text)
RETURNS text LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT encode(sha256(convert_to(jsonb_build_array(
        (SELECT generation FROM ONLY kaname_history.membership_instances
          WHERE account_id=owner_id AND user_id=person),
        (SELECT admission FROM ONLY kaname_history.membership_access
          WHERE account_id=owner_id AND user_id=person)
    )::text,'UTF8')),'hex');
$$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION kaname.operation_membership_stamp(text,text) TO PUBLIC;

-- Only the digest is stored with the receipt. The worker retains the
-- server-verified references, never the presented bearer. Distinguish the
-- scope of the login from the owner of the command, even for global users.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_session_stamp(op text, person text, sid text, issuance text, owner_id text)
RETURNS bytea LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT sha256(convert_to(jsonb_build_array(
        'kaname.operation.execution/1', op, person, sid, issuance, t.family_id,
        extract(epoch FROM s.authenticated_at), l.scope_mode, l.account_id, l.generation,
        s.operation_membership_generation, owner_id, kaname.account_page_visibility(ARRAY[owner_id]),
        kaname.operation_membership_stamp(owner_id,person)
    )::text,'UTF8'))
    FROM ONLY kaname.human_sessions s
    LEFT JOIN ONLY kaname.access_tokens t ON issuance<>'' AND t.jti=issuance
    JOIN LATERAL kaname.operation_live_session(person,sid,t.family_id) l ON l.session_id=s.id
    WHERE s.id=sid AND s.user_id=person
      AND (issuance='' OR (t.family_live AND t.expires_at>statement_timestamp()))
      AND (l.scope_mode='global' OR l.account_id=owner_id)
      AND EXISTS (SELECT FROM kaname.active_account_ids WHERE account_id=owner_id)
      AND NOT EXISTS (SELECT FROM ONLY kaname.session_revocations r
                       WHERE r.token_jti=issuance AND r.ttl_expires_at>statement_timestamp());
$$;
-- +goose StatementEnd

-- The policy writer already acquired its effect locks. Do not start a
-- new row or cutoff wait after that decision. Recheck on a fresh statement
-- after locking, then once more at completion to account for expiration.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_hold_login(op text, person text, sid text, issuance text, owner_id text)
RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    receipt kaname.operation_admissions%ROWTYPE;
    bound_family text;
BEGIN
    IF pg_is_in_recovery() OR current_setting('transaction_isolation') <> 'read committed' THEN
        RETURN false;
    END IF;
    LOCK TABLE ONLY kaname.operation_admissions, ONLY kaname.users, ONLY kaname.human_sessions,
        ONLY kaname.accounts, ONLY kaname.memberships, ONLY kaname.authority_account_access_state,
        ONLY kaname.token_families, ONLY kaname.access_tokens, ONLY kaname.user_token_revocations,
        ONLY kaname.session_revocations IN ROW SHARE MODE NOWAIT;
    SELECT a.* INTO receipt FROM ONLY kaname.operation_admissions a
     WHERE a.operation_id=op AND a.principal_type='user' AND a.principal_id=person
       AND a.account_id=owner_id AND a.execution_login IS NOT NULL FOR SHARE NOWAIT;
    IF NOT FOUND OR receipt.execution_login IS DISTINCT FROM
        kaname.operation_session_stamp(op,person,sid,issuance,owner_id) THEN RETURN false; END IF;
    PERFORM FROM ONLY kaname.users WHERE id=person FOR SHARE NOWAIT;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM FROM ONLY kaname.human_sessions WHERE id=sid AND user_id=person FOR SHARE NOWAIT;
    IF NOT FOUND THEN RETURN false; END IF;
    IF issuance<>'' THEN
        SELECT t.family_id INTO bound_family FROM ONLY kaname.access_tokens t WHERE t.jti=issuance;
        IF NOT FOUND THEN RETURN false; END IF;
        PERFORM FROM ONLY kaname.token_families
         WHERE id=bound_family AND session_id=sid AND user_id=person FOR SHARE NOWAIT;
        IF NOT FOUND THEN RETURN false; END IF;
        PERFORM FROM ONLY kaname.access_tokens WHERE jti=issuance AND family_id=bound_family FOR SHARE NOWAIT;
        IF NOT FOUND THEN RETURN false; END IF;
        -- RevokeWithAdmin and RevokeWithAdminTx take the exclusive side
        -- of this key even when there is no revocation row yet.
        IF NOT pg_try_advisory_xact_lock_shared(1262569311,hashtext(issuance)) THEN
            RAISE EXCEPTION 'Issuance revocation changed' USING ERRCODE='55P03';
        END IF;
    END IF;
    -- The same per-person key as _authority_minted_cutoff_key_v3. There
    -- need not be a row to lock until the very first cutoff is inserted.
    IF NOT pg_try_advisory_xact_lock_shared(1262569302,hashtext(person)) THEN
        RAISE EXCEPTION 'Login cutoff changed' USING ERRCODE='55P03';
    END IF;
    PERFORM FROM ONLY kaname.user_token_revocations WHERE user_id=person FOR SHARE NOWAIT;
    PERFORM FROM ONLY kaname.accounts WHERE id=owner_id FOR SHARE NOWAIT;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM FROM ONLY kaname.memberships WHERE account_id=owner_id AND user_id=person FOR SHARE NOWAIT;
    PERFORM FROM ONLY kaname.authority_account_access_state
     WHERE account_id=owner_id AND NOT suspended FOR SHARE NOWAIT;
    RETURN FOUND AND kaname.operation_instance_matches('iam.account',owner_id,receipt.account_generation);
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.operation_hold_login(text,text,text,text,text) FROM PUBLIC;
-- +goose StatementBegin
DO $acl$
DECLARE runtime_role text;
BEGIN
    FOR runtime_role IN
        SELECT DISTINCT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        JOIN pg_roles r ON r.oid=a.grantee
        WHERE c.oid='kaname.operations'::regclass AND r.oid<>c.relowner
          AND a.privilege_type='INSERT' AND has_table_privilege(r.oid,'kaname.operations','UPDATE')
    LOOP
        EXECUTE format('GRANT EXECUTE ON FUNCTION kaname.operation_hold_login(text,text,text,text,text) TO %I',runtime_role);
    END LOOP;
END
$acl$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION kaname.operation_hold_login(text,text,text,text,text);
DROP FUNCTION kaname.operation_session_stamp(text,text,text,text,text);
DROP FUNCTION kaname.operation_membership_stamp(text,text);
ALTER TABLE kaname.operation_admissions DROP COLUMN execution_login;
