-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A single snapshot of the registered synthetic account, role and projection.
-- Parameterize the coordinates, never an authorization header.
WITH fixture(owner_id, reader_id, account_id, project_id, role_id, rule_fp) AS (
    VALUES /* fixture */
), expected AS (
    SELECT f.*, '/* arm */'::text AS arm,
           CASE WHEN '/* arm */' = 'names' THEN ARRAY[project_id] ELSE ARRAY[]::text[] END AS names,
           CASE WHEN '/* arm */' = 'names' THEN project_id ELSE '*' END AS permission_target
    FROM fixture f
), checks AS (
    SELECT
        EXISTS (
            SELECT FROM ONLY kaname.accounts a
            JOIN ONLY kaname.authority_account_access_state st ON st.account_id = a.id
            WHERE a.id = e.account_id AND a.owner_user_id = e.owner_id
              AND a.name LIKE 'personal-cloud-%' AND NOT st.suspended
        ) AS account,
        EXISTS (
            SELECT FROM ONLY kaname.users o
            JOIN ONLY kaname.users u ON u.id = e.reader_id
            WHERE o.id = e.owner_id AND o.id <> u.id AND o.invite_status = 'ACTIVE'
              AND u.invite_status = 'ACTIVE' AND o.email_verified_at IS NOT NULL
              AND u.email_verified_at IS NOT NULL
        ) AS people,
        EXISTS (
            SELECT FROM ONLY kaname.memberships m
            WHERE m.account_id = e.account_id AND m.user_id = e.reader_id AND m.state = 'ACTIVE'
        ) AS membership,
        -- Native projects use their primary row for registration and parent.
        -- If a mirror or a stored account edge exists, it must agree.
        EXISTS (
            SELECT FROM ONLY kaname.projects p
            WHERE p.id = e.project_id AND p.account_id = e.account_id
        )
        AND NOT EXISTS (
            SELECT FROM ONLY kaname.resource_mirror m
            WHERE m.object_type = 'iam.project' AND m.object_id = e.project_id
              AND (m.parent_account_id NOT IN ('', e.account_id) OR m.parent_project_id NOT IN ('', e.project_id))
        )
        AND NOT EXISTS (
            SELECT FROM ONLY kaname.resource_parent_edge a
            WHERE a.object_type = 'project' AND a.object_id = e.project_id AND a.parent_type = 'account'
              AND (a.parent_id <> e.account_id OR a.depth <> 1)
        ) AS project,
        EXISTS (
            SELECT FROM ONLY kaname.roles r
            WHERE r.id = e.role_id AND r.account_id = e.account_id AND r.live
              AND NOT r.is_system AND r.cluster_id IS NULL AND r.project_id IS NULL AND r.owner_module IS NULL
              AND r.name ~ ('^probe_' || e.arm || '_[a-z0-9_]+$') AND length(r.name) <= 41
              AND r.rules = jsonb_build_array(
                '{"module":"iam","resources":["project"],"verbs":["get"]}'::jsonb ||
                CASE WHEN e.arm = 'names' THEN jsonb_build_object('resource_names', to_jsonb(e.names))
                     ELSE '{}'::jsonb END
              )
              AND r.permissions = jsonb_build_array('iam.project.' || e.permission_target || '.get')
              AND r.labels = '{}'::jsonb AND r.access_labels = '{}'::jsonb
        ) AS role,
        (SELECT count(*) = 1 AND bool_and(
            s.live AND s.rule_fp = e.rule_fp AND s.arm = e.arm AND s.object_types = ARRAY['iam.project']
            AND s.resource_names = e.names AND s.verbs_by_type = '{"iam.project":["get"]}'::jsonb
            AND NOT s.created_by_subject AND s.match_labels = '{}' AND s.match_access_labels = '{}'
            AND s.container_type IS NULL AND s.container_arm IS NULL AND s.container_object_type IS NULL
            AND s.container_resource_names = ARRAY[]::text[]
            AND s.container_match_labels = '{}' AND s.container_match_access_labels = '{}'
         ) FROM ONLY kaname.role_rule_selectors s WHERE s.role_id = e.role_id)
        AND (SELECT count(*) = 1 AND bool_and(v.live AND v.object_type = 'iam.project' AND v.verb = 'get')
             FROM ONLY kaname.role_verb v WHERE v.role_id = e.role_id)
        AND (SELECT count(*) = 1 AND bool_and(r.live AND r.module = 'iam' AND r.resource = 'project' AND r.verb = 'get')
             FROM ONLY kaname.role_rule_ref r WHERE r.role_id = e.role_id)
        AND NOT EXISTS (SELECT FROM ONLY kaname.role_selector_verbs_pending p WHERE p.role_id = e.role_id)
        AND NOT EXISTS (SELECT FROM ONLY kaname.role_create_binding_rule c WHERE c.role_id = e.role_id)
        AND NOT EXISTS (SELECT FROM ONLY kaname.role_bind_role_rule b WHERE b.role_id = e.role_id)
        AND NOT EXISTS (SELECT FROM ONLY kaname.authority_role_access_label_rule l WHERE l.role_id = e.role_id)
        AS projection,
        NOT EXISTS (
            SELECT FROM ONLY kaname.access_bindings b
            WHERE b.role_id = e.role_id AND b.resource_type = 'account' AND b.resource_id = e.account_id
              AND b.revoked_at IS NULL AND b.status IN ('ACTIVE', 'PENDING')
              AND (b.target->'allInScope' = 'true'::jsonb OR b.target @>
                   jsonb_build_object('resources', jsonb_build_array(
                       jsonb_build_object('type', 'iam.project', 'id', e.project_id)
                   )))
              AND ((b.subject_type = 'user' AND b.subject_id = e.reader_id)
                OR EXISTS (
                    SELECT FROM ONLY kaname.access_binding_subjects s
                    WHERE s.binding_id = b.id AND s.subject_type = 'user' AND s.subject_id = e.reader_id
                ))
        ) AS unused
    FROM expected e
), catalog AS (
    SELECT EXISTS (
        SELECT FROM ONLY kaname.catalog_module m
        JOIN ONLY kaname.catalog_resource p ON p.module = m.module AND p.resource = 'project'
        JOIN ONLY kaname.catalog_resource a ON a.module = m.module AND a.resource = 'account'
        JOIN ONLY kaname.catalog_verb v ON v.module = p.module AND v.resource = p.resource
        WHERE m.module = 'iam' AND m.live AND p.live AND a.live AND v.live
          AND (p.dotted, p.object_type, a.dotted, a.object_type) = ('iam.project', 'project', 'iam.account', 'account')
          AND v.verb = 'get' AND v.per_object
    ) AS live
)
SELECT jsonb_build_object(
    'primary', NOT pg_is_in_recovery(), 'catalog', (SELECT live FROM catalog), 'pairs', count(*),
    'account', count(*) FILTER (WHERE account), 'people', count(*) FILTER (WHERE people),
    'membership', count(*) FILTER (WHERE membership), 'project', count(*) FILTER (WHERE project),
    'role', count(*) FILTER (WHERE role), 'projection', count(*) FILTER (WHERE projection),
    'unused', count(*) FILTER (WHERE unused)
)
FROM checks;
