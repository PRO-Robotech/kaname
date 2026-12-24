-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1197

-- +goose Up
-- Existing session methods and timestamps cannot prove a fresh step-up.
ALTER TABLE kaname.human_sessions
    ADD COLUMN webauthn_verified_at timestamptz,
    ADD COLUMN lookup_secret_verified_at timestamptz;

-- +goose Down
ALTER TABLE kaname.human_sessions
    DROP COLUMN lookup_secret_verified_at,
    DROP COLUMN webauthn_verified_at;
