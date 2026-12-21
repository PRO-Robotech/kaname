-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1061
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- A role's definition tier and the recipient do not identify the account
-- receiving the grant. Subject rows carry the same anchor via a composite
-- parent FK, even on a cascading delete. Only the cluster root is global.
-- +goose StatementBegin
CREATE FUNCTION kaname.account_binding_owner(kind text,target text) RETURNS text
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE result text;
BEGIN
    IF kind='account' AND target IS NOT NULL THEN
        RETURN target;
    ELSIF kind='project' THEN
        SELECT account_id INTO STRICT result FROM ONLY kaname.projects WHERE id=target;
        RETURN result;
    ELSIF kind='cluster' AND target='cluster_root' THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'Unconfirmed grant owner' USING ERRCODE='55000',CONSTRAINT='account_scope_unconfirmed';
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.account_binding_owner(text,text) FROM PUBLIC;

-- The existing statement fence precedes row locks. Check the actual effect,
-- including the source of a move, never the entire lock footprint. AFTER
-- observes the final row and leaves conflict handling and FK checks intact.
-- +goose StatementBegin
CREATE FUNCTION kaname.account_scope_requires_active() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    src text;
    dst text;
    owner_id text;
    blocked boolean;
BEGIN
    IF TG_WHEN <> 'AFTER' OR TG_LEVEL <> 'ROW' THEN
        RAISE EXCEPTION 'Invalid account scope trigger' USING ERRCODE='42501';
    END IF;
    IF TG_RELID='kaname.human_sessions'::regclass THEN
        -- operation_bind_session has already resolved the immutable scope.
        -- Do not infer this restriction from a person's home account.
        IF kaname.operation_hold_active_account(NEW.operation_account_id,NEW.operation_account_generation)
           IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'Permission denied' USING ERRCODE='42501',CONSTRAINT='account_scope_suspended';
        END IF;
        RETURN NULL;
    ELSIF TG_RELID IN ('kaname.access_bindings'::regclass,'kaname.access_binding_subjects'::regclass) THEN
        IF TG_RELID='kaname.access_bindings'::regclass AND TG_OP='UPDATE' THEN
            -- Only a proven expiry may remove a grant while suspended.
            -- No extra changes to its scope, labels or contents are allowed.
            IF OLD.status='ACTIVE' AND NEW.status='REVOKED' AND NEW.revocation_reason='EXPIRED'
               AND OLD.expires_at <= NEW.revoked_at AND NEW.revoked_at <= clock_timestamp()
               AND NEW.revoked_at=(kaname.authority_protocol_attestation()->>'decision_at')::timestamptz
               AND to_jsonb(NEW) = (to_jsonb(OLD) || jsonb_build_object(
                    'status','REVOKED','revocation_reason','EXPIRED','revoked_at',NEW.revoked_at)) THEN
                RETURN NULL;
            END IF;
        END IF;
        IF TG_OP <> 'INSERT' THEN
            src:=kaname.account_binding_owner(OLD.resource_type,OLD.resource_id);
        END IF;
        IF TG_OP <> 'DELETE' THEN
            dst:=kaname.account_binding_owner(NEW.resource_type,NEW.resource_id);
        END IF;
    ELSIF TG_RELID='kaname.memberships'::regclass THEN
        -- Checked at the same deferred boundary as the two initially
        -- deferred FKs. Bootstrap may insert the person before the account.
        -- A removed parent already has its own admission. A live pair never
        -- qualifies for the cascade exception, even on a direct DELETE.
        IF TG_OP='DELETE' AND (
                NOT EXISTS (SELECT FROM ONLY kaname.users WHERE id=OLD.user_id)
                OR NOT EXISTS (SELECT FROM ONLY kaname.accounts WHERE id=OLD.account_id)) THEN
            IF (SELECT count(*) FROM pg_catalog.pg_constraint c
                WHERE c.conrelid=TG_RELID AND c.contype='f' AND c.convalidated
                    AND c.confdeltype='c' AND
                    ((c.conname='memberships_user_fk' AND c.confrelid='kaname.users'::regclass)
                    OR (c.conname='memberships_account_fk' AND c.confrelid='kaname.accounts'::regclass)))=2 THEN
                RETURN NULL;
            END IF;
            RAISE EXCEPTION 'Unconfirmed membership parent' USING ERRCODE='55000',CONSTRAINT='account_scope_unconfirmed';
        END IF;
        IF TG_OP <> 'INSERT' THEN src:=OLD.account_id; END IF;
        IF TG_OP <> 'DELETE' THEN dst:=NEW.account_id; END IF;
    ELSIF TG_RELID='kaname.group_members'::regclass THEN
        IF TG_OP <> 'INSERT' THEN
            SELECT g.account_id INTO src FROM ONLY kaname.groups g WHERE g.id=OLD.group_id;
            IF NOT FOUND THEN
                -- An immediate FK proves a parent existed. Only a cascading
                -- delete can now lack that parent. Its own guard checks OLD
                -- and aborts the entire transaction if the account is held.
                IF TG_OP='DELETE' AND EXISTS (
                        SELECT FROM pg_catalog.pg_constraint
                        WHERE conrelid=TG_RELID AND conname='group_members_group_fk'
                          AND confrelid='kaname.groups'::regclass AND confdeltype='c'
                          AND NOT condeferrable AND convalidated)
                    AND EXISTS (
                        SELECT FROM pg_catalog.pg_trigger
                        WHERE tgrelid='kaname.groups'::regclass AND tgfoid='kaname.account_scope_requires_active()'::regprocedure
                          AND tgname=TG_NAME AND tgenabled IN ('O','A')) THEN
                    RETURN NULL;
                END IF;
                RAISE EXCEPTION 'Unconfirmed group owner' USING ERRCODE='55000',CONSTRAINT='account_scope_unconfirmed';
            END IF;
        END IF;
        IF TG_OP <> 'DELETE' THEN
            SELECT g.account_id INTO STRICT dst FROM ONLY kaname.groups g WHERE g.id=NEW.group_id;
        END IF;
    ELSIF TG_RELID IN ('kaname.projects'::regclass,'kaname.groups'::regclass,
        'kaname.service_accounts'::regclass,'kaname.grant_delegations'::regclass,'kaname.roles'::regclass) THEN
        IF TG_OP <> 'INSERT' THEN
            src:=OLD.account_id;
            IF TG_RELID='kaname.roles'::regclass THEN
                IF OLD.project_id IS NOT NULL THEN
                    SELECT p.account_id INTO STRICT src FROM ONLY kaname.projects p WHERE p.id=OLD.project_id;
                ELSIF src IS NULL AND OLD.cluster_id IS DISTINCT FROM 'cluster_root' THEN
                    RAISE EXCEPTION 'Unconfirmed role owner' USING ERRCODE='55000';
                END IF;
            END IF;
        END IF;
        IF TG_OP <> 'DELETE' THEN
            dst:=NEW.account_id;
            IF TG_RELID='kaname.roles'::regclass THEN
                IF NEW.project_id IS NOT NULL THEN
                    SELECT p.account_id INTO STRICT dst FROM ONLY kaname.projects p WHERE p.id=NEW.project_id;
                ELSIF dst IS NULL AND NEW.cluster_id IS DISTINCT FROM 'cluster_root' THEN
                    RAISE EXCEPTION 'Unconfirmed role owner' USING ERRCODE='55000';
                END IF;
            END IF;
        END IF;
    ELSE
        RAISE EXCEPTION 'Invalid account scope source' USING ERRCODE='42501';
    END IF;
    FOR owner_id IN SELECT DISTINCT k FROM unnest(ARRAY[src,dst]) k WHERE k IS NOT NULL ORDER BY k LOOP
        SELECT s.suspended INTO blocked FROM ONLY kaname.authority_account_access_state s
          WHERE s.account_id=owner_id FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Account status unavailable' USING ERRCODE='55000',CONSTRAINT='account_scope_unconfirmed';
        ELSIF blocked THEN
            RAISE EXCEPTION 'Permission denied' USING ERRCODE='42501',CONSTRAINT='account_scope_suspended';
        END IF;
    END LOOP;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.account_scope_requires_active() FROM PUBLIC;
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.projects
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OF bearer_digest
    ON kaname.human_sessions FOR EACH ROW WHEN (NEW.operation_scope='account')
    EXECUTE FUNCTION kaname.account_scope_requires_active();
-- Protect creation, removal and reassignment of membership. The state of
-- an existing membership is a projection of global identity activation.
-- Its existing trigger and signed admission must remain atomic across all
-- memberships. It can never make a suspended account visible.
CREATE CONSTRAINT TRIGGER account_scope_requires_active
    AFTER INSERT OR DELETE OR UPDATE OF id,user_id,account_id ON kaname.memberships
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.group_members
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.groups
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.service_accounts
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.grant_delegations
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.roles
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();

CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.access_bindings
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.access_binding_subjects
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();

-- +goose Down
SELECT kaname.authority_protocol_drain();
LOCK TABLE kaname.authority_account_access_state IN SHARE ROW EXCLUSIVE MODE;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname.authority_account_access_state WHERE suspended) THEN
        RAISE EXCEPTION 'Cannot remove write protection during account suspension' USING ERRCODE='55000';
    END IF;
END
$guard$;
-- +goose StatementEnd
DROP TRIGGER account_scope_requires_active ON kaname.projects;
DROP TRIGGER account_scope_requires_active ON kaname.human_sessions;
DROP TRIGGER account_scope_requires_active ON kaname.memberships;
DROP TRIGGER account_scope_requires_active ON kaname.group_members;
DROP TRIGGER account_scope_requires_active ON kaname.groups;
DROP TRIGGER account_scope_requires_active ON kaname.service_accounts;
DROP TRIGGER account_scope_requires_active ON kaname.grant_delegations;
DROP TRIGGER account_scope_requires_active ON kaname.roles;
DROP TRIGGER account_scope_requires_active ON kaname.access_bindings;
DROP TRIGGER account_scope_requires_active ON kaname.access_binding_subjects;
DROP FUNCTION kaname.account_scope_requires_active();
DROP FUNCTION kaname.account_binding_owner(text,text);
