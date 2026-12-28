-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
-- Existing schedules, including an unfinished pass, remain valid. A legacy
-- planner leaves the previous origin in place, so always match the pass UUID.
ALTER TABLE kaname.binding_reconcile_schedule ADD COLUMN pass_origin jsonb;

-- +goose Down
ALTER TABLE kaname.binding_reconcile_schedule DROP COLUMN pass_origin;
