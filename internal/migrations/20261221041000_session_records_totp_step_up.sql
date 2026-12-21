-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1061
--
-- У прежних сессий нет доверенного времени отдельного подтверждения TOTP.
-- Уровень и список способов накопительные, last_presented_at меняет и пароль.

-- +goose Up
ALTER TABLE kaname.human_sessions
    ADD COLUMN second_factor_verified_at timestamp with time zone;

-- +goose Down
ALTER TABLE kaname.human_sessions DROP COLUMN second_factor_verified_at;
