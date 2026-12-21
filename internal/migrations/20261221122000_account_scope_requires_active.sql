-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1061
-- +goose Up
SELECT kaname.authority_protocol_drain();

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
    IF TG_RELID NOT IN ('kaname.projects'::regclass,'kaname.groups'::regclass,
        'kaname.service_accounts'::regclass,'kaname.grant_delegations'::regclass,'kaname.roles'::regclass)
        OR TG_WHEN <> 'AFTER' OR TG_LEVEL <> 'ROW' THEN
        RAISE EXCEPTION 'Invalid account scope source' USING ERRCODE='42501';
    END IF;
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
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.groups
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.service_accounts
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.grant_delegations
    FOR EACH ROW EXECUTE FUNCTION kaname.account_scope_requires_active();
CREATE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.roles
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
DROP TRIGGER account_scope_requires_active ON kaname.groups;
DROP TRIGGER account_scope_requires_active ON kaname.service_accounts;
DROP TRIGGER account_scope_requires_active ON kaname.grant_delegations;
DROP TRIGGER account_scope_requires_active ON kaname.roles;
DROP FUNCTION kaname.account_scope_requires_active();
