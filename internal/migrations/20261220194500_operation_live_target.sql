-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка #1248, `docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md`.
-- OH-03, OH-08, OH-15, OH-17.

-- +goose Up
-- Resolve one point on primary. A project-scoped role or access binding
-- requires the actual project and its account. Global users and cluster
-- roles have no account, irrespective of an old users.account_id.
-- +goose StatementBegin
CREATE FUNCTION kaname.operation_live_target(kind text, target text)
RETURNS TABLE(generation uuid, account_id text, account_generation uuid,
              project_id text, project_generation uuid)
LANGUAGE sql STABLE STRICT SECURITY INVOKER AS $$
    WITH roots(account_ref, project_ref, global_object) AS (
        SELECT a.id, NULL::text, false FROM ONLY kaname.accounts a
            WHERE $1 = 'iam.account' AND a.id = $2
        UNION ALL
        SELECT p.account_id, p.id, false FROM ONLY kaname.projects p
            WHERE $1 = 'iam.project' AND p.id = $2
        UNION ALL
        SELECT s.account_id, NULL, false FROM ONLY kaname.service_accounts s
            WHERE $1 = 'iam.serviceAccount' AND s.id = $2
        UNION ALL
        SELECT g.account_id, NULL, false FROM ONLY kaname.groups g
            WHERE $1 = 'iam.group' AND g.id = $2
        UNION ALL
        SELECT NULL, NULL, true FROM ONLY kaname.users u
            WHERE $1 = 'iam.user' AND u.id = $2
        UNION ALL
        SELECT r.account_id, r.project_id, r.cluster_id IS NOT NULL FROM ONLY kaname.roles r
            WHERE $1 = 'iam.role' AND r.id = $2 AND r.live
              AND (r.cluster_id IS NULL OR r.cluster_id = 'cluster_root')
        UNION ALL
        SELECT CASE WHEN b.scope = 2 THEN b.resource_id END,
               CASE WHEN b.scope = 3 THEN b.resource_id END, b.scope = 1
          FROM ONLY kaname.access_bindings b
         WHERE $1 = 'iam.accessBinding' AND b.id = $2
           AND ((b.scope = 1 AND b.resource_type = 'cluster' AND b.resource_id = 'cluster_root')
             OR (b.scope = 2 AND b.resource_type = 'account')
             OR (b.scope = 3 AND b.resource_type = 'project'))
    )
    SELECT obj.generation, a.id, ag.generation, p.id, pg.generation
      FROM roots r
      JOIN ONLY kaname.operation_live_instances obj
        ON obj.object_type = $1 AND obj.object_id = $2
      LEFT JOIN ONLY kaname.projects p ON p.id = r.project_ref
      LEFT JOIN ONLY kaname.operation_live_instances pg
        ON pg.object_type = 'iam.project' AND pg.object_id = p.id
      LEFT JOIN ONLY kaname.accounts a ON a.id = coalesce(p.account_id, r.account_ref)
      LEFT JOIN ONLY kaname.operation_live_instances ag
        ON ag.object_type = 'iam.account' AND ag.object_id = a.id
     WHERE (r.project_ref IS NULL OR (pg.generation IS NOT NULL
              AND (r.account_ref IS NULL OR r.account_ref = p.account_id)))
       AND ((r.global_object AND r.project_ref IS NULL AND r.account_ref IS NULL)
         OR (NOT r.global_object AND ag.generation IS NOT NULL));
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION kaname.operation_live_target(text, text);
