-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1197

-- +goose Up
-- Current membership views expose only a restriction and its revision.
-- The old reason, operation, actor and admission ID stay private even if
-- the same human is invited to the account again under the same ID.
-- +goose StatementBegin
CREATE FUNCTION kaname.membership_access_status(owner_id text, person text, m_id text)
RETURNS TABLE(suspended boolean,revision bigint)
LANGUAGE sql STABLE STRICT SECURITY DEFINER ROWS 1 SET search_path=pg_catalog,pg_temp AS $$
    SELECT coalesce(s.suspended,false),coalesce(s.revision,0)
      FROM ONLY kaname.memberships m
      JOIN ONLY kaname_history.membership_instances i
        ON i.account_id=m.account_id AND i.user_id=m.user_id AND i.membership_id=m.id
      JOIN kaname.active_account_ids a ON a.account_id=m.account_id
      LEFT JOIN ONLY kaname_history.membership_access s
        ON s.account_id=m.account_id AND s.user_id=m.user_id
     WHERE m.account_id=owner_id AND m.user_id=person AND m.id=m_id AND m.state='ACTIVE';
$$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION kaname.membership_access_status(text,text,text) TO PUBLIC;

-- +goose Down
DROP FUNCTION kaname.membership_access_status(text,text,text);
