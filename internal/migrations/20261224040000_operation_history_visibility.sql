-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md
-- PRO-Robotech/kaname#1248, PRO-Robotech/kaname#1197

-- +goose Up
-- The history permission can be withdrawn and reissued with identical
-- coordinates. Bind a continuation to its specific grant without exposing
-- the grant row, operator or reason in API responses.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_history_visibility(kind text, target text, observer_id text)
RETURNS text LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT encode(sha256(convert_to(g.grant_id::text,'UTF8')), 'hex')
      FROM ONLY kaname_history.grants g
     WHERE kaname.operation_history_allowed(kind,target,observer_id)
       AND g.binding = kaname_history.binding(kind,target,observer_id)
       AND g.revoked_at IS NULL AND g.expires_at > statement_timestamp();
$$;
-- +goose StatementEnd
GRANT EXECUTE ON FUNCTION kaname.operation_history_visibility(text,text,text) TO PUBLIC;

-- +goose Down
DROP FUNCTION kaname.operation_history_visibility(text,text,text);
