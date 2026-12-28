-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
-- Nullable for outstanding leases held by consumers from the previous release.
-- The receipt is part of the IAM transaction. It survives an ambiguous COMMIT
-- and is eligible only for the exact generation that made the change.
ALTER TABLE kaname.binding_reconcile_work
    ADD COLUMN lease_generation bigint,
    ADD COLUMN applied_generation bigint,
    ADD COLUMN applied_result text,
    ADD CONSTRAINT binding_reconcile_receipt CHECK (
        (applied_generation IS NULL AND applied_result IS NULL) OR
        (applied_generation IS NOT NULL AND applied_generation BETWEEN 1 AND requested
           AND applied_result IS NOT NULL AND applied_result IN ('converged','deferred'))
    );

-- +goose Down
ALTER TABLE kaname.binding_reconcile_work
    DROP CONSTRAINT binding_reconcile_receipt,
    DROP COLUMN applied_result,
    DROP COLUMN applied_generation,
    DROP COLUMN lease_generation;
