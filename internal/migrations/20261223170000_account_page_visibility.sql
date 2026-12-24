-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1061, PRO-Robotech/kaname#1197

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- Only an unrestricted traversal needs a cluster-wide value. Resuming an
-- account can make rows visible before its current keyset boundary.
CREATE TABLE kaname.authority_account_page_visibility (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    generation uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0)
);

-- +goose StatementBegin
DO $acl$
DECLARE grantee name;
BEGIN
    REVOKE ALL ON TABLE kaname.authority_account_page_visibility FROM PUBLIC;
    FOR grantee IN
        SELECT DISTINCT roles.rolname
        FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) acl
        JOIN pg_catalog.pg_roles roles ON roles.oid = acl.grantee
        WHERE c.oid = 'kaname.authority_account_page_visibility'::regclass
          AND roles.oid <> c.relowner
    LOOP
        EXECUTE pg_catalog.format('REVOKE ALL ON TABLE kaname.authority_account_page_visibility FROM %I', grantee);
    END LOOP;
END
$acl$;
-- +goose StatementEnd

INSERT INTO kaname.authority_account_page_visibility (singleton) VALUES (true);

-- +goose StatementBegin
CREATE FUNCTION kaname.account_page_visibility_resumed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_RELID <> 'kaname.authority_account_access_state'::regclass OR TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'Invalid account page visibility source' USING ERRCODE = '42501';
    END IF;
    UPDATE ONLY kaname.authority_account_page_visibility
       SET revision = revision + 1
     WHERE singleton;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Account page visibility is unavailable' USING ERRCODE = '55000';
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.account_page_visibility_resumed() FROM PUBLIC;

CREATE TRIGGER account_page_visibility_resumed
    AFTER UPDATE ON kaname.authority_account_access_state
    FOR EACH ROW WHEN (OLD.suspended AND NOT NEW.suspended)
    EXECUTE FUNCTION kaname.account_page_visibility_resumed();
ALTER TABLE kaname.authority_account_access_state ENABLE ALWAYS TRIGGER account_page_visibility_resumed;

-- NULL means the whole cluster. An empty array describes a traversal with no
-- candidate accounts. The ordinary readers already have SELECT on the
-- active-account projection, including readers enrolled after this migration.
-- +goose StatementBegin
CREATE FUNCTION kaname.account_page_visibility(p_accounts text[]) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    invoker name := coalesce(nullif(current_setting('role'), 'none'), session_user);
    stamp text;
    incomplete boolean;
BEGIN
    IF NOT has_table_privilege(invoker, 'kaname.active_account_ids', 'SELECT') THEN
        RAISE EXCEPTION 'Account page visibility is unavailable' USING ERRCODE = '42501';
    END IF;
    IF pg_is_in_recovery() THEN
        RAISE EXCEPTION 'Account page visibility requires the primary' USING ERRCODE = '55000';
    END IF;

    IF p_accounts IS NULL THEN
        SELECT 'cluster:' || generation::text || ':' || revision::text INTO STRICT stamp
        FROM ONLY kaname.authority_account_page_visibility
        WHERE singleton;
        RETURN stamp;
    END IF;

    -- The state starts active at revision zero and every transition toggles
    -- it and advances the revision by one. Keep the last active revision
    -- through a suspension. Rows are restricted separately on each page.
    SELECT 'accounts:' || encode(sha256(convert_to(coalesce(jsonb_agg(
               jsonb_build_array(a.id, i.generation, CASE WHEN s.suspended THEN s.revision - 1 ELSE s.revision END)
               ORDER BY a.id COLLATE "C"), '[]'::jsonb)::text, 'UTF8')), 'hex'),
           coalesce(bool_or(s.account_id IS NULL OR i.object_id IS NULL), false)
      INTO stamp, incomplete
      FROM ONLY kaname.accounts a
      LEFT JOIN ONLY kaname.authority_account_access_state s ON s.account_id = a.id
      LEFT JOIN ONLY kaname.operation_live_instances i ON i.object_type = 'iam.account' AND i.object_id = a.id
     WHERE a.id = ANY(p_accounts);
    IF incomplete THEN
        RAISE EXCEPTION 'Account page visibility is unavailable' USING ERRCODE = '55000';
    END IF;
    RETURN stamp;
END;
$$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION kaname.account_page_visibility(text[]) TO PUBLIC;

-- +goose Down
SELECT kaname.authority_protocol_drain();
DROP FUNCTION kaname.account_page_visibility(text[]);
DROP TRIGGER account_page_visibility_resumed ON kaname.authority_account_access_state;
DROP FUNCTION kaname.account_page_visibility_resumed();
DROP TABLE kaname.authority_account_page_visibility;
