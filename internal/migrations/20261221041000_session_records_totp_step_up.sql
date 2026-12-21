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

-- The admission and commit paths use the same test. This function never
-- exposes a verifier. Its caller supplies the decision time on the primary.
-- +goose StatementBegin
CREATE FUNCTION kaname.account_access_factor_current(person text, sid text, at_time timestamptz)
RETURNS boolean LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM ONLY kaname.human_sessions s
          JOIN ONLY kaname.users u ON u.id=s.user_id AND u.invite_status='ACTIVE'
         WHERE s.id=sid AND s.user_id=person
           AND s.ended_at IS NULL AND s.expires_at>at_time
           AND s.second_factor_verified_at>=s.authenticated_at
           AND s.second_factor_verified_at BETWEEN at_time-interval '300 seconds' AND at_time
           AND NOT EXISTS (SELECT FROM ONLY kaname.user_token_revocations r
                            WHERE r.user_id=s.user_id AND r.revoke_before>=s.authenticated_at)
           AND EXISTS (SELECT FROM ONLY kaname.user_login_methods m
                       WHERE m.user_id=person AND m.kind='totp' AND m.state='active'));
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION kaname.account_access_factor_current(text,text,timestamptz);
ALTER TABLE kaname.human_sessions DROP COLUMN second_factor_verified_at;
