-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка #1248, `docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md`.
-- OH-05, OH-06, OH-09, OH-12, OH-15, OH-16.
-- Under OH-06 a deletion error can name a blocker only while the right
-- to see the same relationship is current. The deletion guard is unchanged.

-- +goose Up
-- Server-only evidence. An absent value includes old refusals and unavailable
-- reads. Only a separate, positive observation can attest an empty remainder.
ALTER TABLE kaname.operation_admissions
    ADD COLUMN deletion_hold jsonb CHECK (deletion_hold IS NULL OR
        (target_generation IS NOT NULL AND NOT proposed AND NOT mirror AND
         target_type IN ('iam.user','iam.account') AND jsonb_typeof(deletion_hold) = 'object'));

-- +goose Down
ALTER TABLE kaname.operation_admissions DROP COLUMN deletion_hold;
