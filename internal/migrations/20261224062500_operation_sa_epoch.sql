-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1197

-- +goose Up
-- Existing admissions cannot establish the epoch at which Enable was requested.
ALTER TABLE kaname.operation_admissions
    ADD COLUMN expected_sa_epoch jsonb,
    ADD CONSTRAINT operation_sa_epoch_shape CHECK (
        expected_sa_epoch IS NULL OR (
            target_type = 'iam.serviceAccount' AND target_generation IS NOT NULL
            AND NOT proposed AND NOT mirror
            AND regexp_replace(metadata_type, '^.*/', '') = 'kaname.cloud.iam.v1.EnableServiceAccountMetadata'
            AND CASE WHEN jsonb_typeof(expected_sa_epoch) = 'array' THEN
                jsonb_array_length(expected_sa_epoch) = 2
                AND jsonb_typeof(expected_sa_epoch->0) = 'string'
                AND jsonb_typeof(expected_sa_epoch->1) = 'number'
            ELSE false END
        )
    ) NOT VALID;

-- +goose Down
ALTER TABLE kaname.operation_admissions DROP COLUMN expected_sa_epoch;
