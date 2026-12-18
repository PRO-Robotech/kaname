-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Приёмка: docs/engineering/acceptance/catalog-consequence-reaches-role-readers.md
-- §2.4, §2.7 и §3.1. Идентификаторы берутся из результата фактического
-- снятия. Подъём службы повторно строит проекции без вызова этой функции.

-- +goose Up

-- +goose StatementBegin
CREATE FUNCTION kaname.resource_journal_emit_role_composition(p_role_ids text[])
  RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
  v_seen jsonb;
  v_emitted jsonb;
  v_count integer;
BEGIN
  IF COALESCE(cardinality(p_role_ids), 0) = 0 THEN
    RETURN 0;
  END IF;

  -- Настройка живёт в транзакции и откатывается вместе с её точкой сохранения.
  v_seen := COALESCE(NULLIF(current_setting('kaname.role_composition_emitted', true), ''), '{}')::jsonb;
  WITH emitted AS (
    INSERT INTO kaname.resource_journal
      (resource_kind, resource_id, project_id, scope, event_type, payload)
    SELECT 'iam_role', r.id,
           kaname.resource_journal_project('iam_role', to_jsonb(r)),
           kaname.resource_journal_scope('iam_role', to_jsonb(r)),
           'UPDATED', jsonb_build_object('id', r.id)
      FROM kaname.roles r
     WHERE r.id = ANY(p_role_ids) AND NOT (v_seen ? r.id)
     ORDER BY r.id
    RETURNING resource_id
  )
  SELECT count(*)::integer, jsonb_object_agg(resource_id, true)
    INTO v_count, v_emitted FROM emitted;

  IF v_count > 0 THEN
    PERFORM set_config('kaname.role_composition_emitted', (v_seen || v_emitted)::text, true);
  END IF;
  RETURN v_count;
END;
$$;
-- +goose StatementEnd

-- +goose Down

DROP FUNCTION kaname.resource_journal_emit_role_composition(text[]);
