-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- kaname#543. Канонические идентификаторы двух системных ролей.
-- Исходная приёмка: docs/engineering/acceptance/system-roles-carry-canonical-ids.md.
-- Поставка начинается с чистой установки. Применённые миграции остаются неизменными.

-- +goose Up
-- +goose StatementBegin
DO $rekey$
DECLARE
    source_ids constant text[] := ARRAY['rol000000000sysadmin', 'rol000000000sysviewer'];
    destination_ids constant text[] := ARRAY['rol58ksy03r9xd053my3', 'rol6ht762gm6sj2cdvan'];
    role_index integer;
    source_role jsonb;
    destination_role jsonb;
BEGIN
    PERFORM kaname.authority_protocol_drain();
    IF NOT EXISTS (
        SELECT FROM kaname.authority_semantic_identity i
          JOIN kaname.authority_writer_protocol w USING (singleton)
         WHERE i.singleton AND i.phase = 'uninitialized' AND w.enforcement = 'compatibility'
    ) THEN
        RAISE EXCEPTION 'system role ID cutover requires a fresh installation' USING ERRCODE = '55000';
    END IF;

    -- Изменение первичного ключа оставляет действующие внешние ключи в силе.
    -- Ссылки вне ключей также должны отсутствовать перед первым пуском.
    LOCK TABLE kaname.audit_outbox, kaname.operations, kaname.resource_journal
        IN SHARE ROW EXCLUSIVE MODE;
    IF EXISTS (
        SELECT FROM unnest(source_ids) AS seed(id)
         WHERE EXISTS (SELECT FROM kaname.roles r WHERE strpos(r.rules::text, seed.id) > 0)
            OR EXISTS (SELECT FROM kaname.grant_delegations d WHERE d.role_ids @> ARRAY[seed.id])
            OR EXISTS (SELECT FROM kaname.access_bindings b WHERE strpos(b.target::text, seed.id) > 0)
            OR EXISTS (SELECT FROM kaname.relation_fact r WHERE strpos(r::text, seed.id) > 0)
            OR EXISTS (SELECT FROM kaname.fga_outbox o WHERE strpos(o::text, seed.id) > 0)
            OR EXISTS (SELECT FROM kaname.access_binding_emitted_tuples t WHERE strpos(t::text, seed.id) > 0)
            OR EXISTS (SELECT FROM kaname.audit_outbox a WHERE strpos(a.event_payload::text, seed.id) > 0)
            OR EXISTS (SELECT FROM kaname.operations o WHERE o.resource_id = seed.id
                         OR strpos(o.description, seed.id) > 0 OR strpos(o.error_message, seed.id) > 0)
    ) THEN
        RAISE EXCEPTION 'system role ID cutover found existing references; use a fresh installation' USING ERRCODE = '55000';
    END IF;

    FOR role_index IN 1 .. cardinality(source_ids) LOOP
        SELECT to_jsonb(r) INTO STRICT source_role FROM kaname.roles r
         WHERE r.id = source_ids[role_index] AND r.is_system AND r.live
           AND r.cluster_id IS NOT NULL AND r.account_id IS NULL AND r.project_id IS NULL;
        destination_role := source_role || jsonb_build_object('id', destination_ids[role_index]);
        INSERT INTO kaname.resource_journal (resource_kind, resource_id, project_id, scope, event_type, payload)
        VALUES ('iam_role', destination_ids[role_index],
                kaname.resource_journal_project('iam_role', destination_role),
                kaname.resource_journal_scope('iam_role', destination_role),
                'CREATED', jsonb_build_object('id', destination_ids[role_index]));

        IF role_index = 1 THEN
            UPDATE kaname.roles SET id = 'rol58ksy03r9xd053my3' WHERE id = 'rol000000000sysadmin';
        ELSE
            UPDATE kaname.roles SET id = 'rol6ht762gm6sj2cdvan' WHERE id = 'rol000000000sysviewer';
        END IF;

        INSERT INTO kaname.resource_journal (resource_kind, resource_id, project_id, scope, event_type, payload)
        VALUES ('iam_role', source_ids[role_index],
                kaname.resource_journal_project('iam_role', source_role),
                kaname.resource_journal_scope('iam_role', source_role),
                'DELETED', jsonb_build_object('id', source_ids[role_index]));
    END LOOP;
END;
$rekey$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'system role ID cutover is irreversible; use a fresh installation' USING ERRCODE = '55000';
END $$;
-- +goose StatementEnd
