-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1197

-- +goose Up
-- Only IAM-audience personal access tokens have an entry. The trusted
-- forwarder supplies the issuance ID but no human session for this grant.
-- Do not retain a bearer, its signature, or any secret from the client.
CREATE TABLE kaname.personal_token_issuances (
    jti text PRIMARY KEY CHECK (jti ~ '^tok[0-9a-hjkmnp-tv-z]{17}$'),
    user_id text NOT NULL CHECK (user_id <> ''),
    client_id text NOT NULL CHECK (client_id <> ''),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > issued_at)
);

REVOKE ALL ON TABLE kaname.personal_token_issuances FROM PUBLIC;
CREATE INDEX personal_token_issuances_expiry_idx
    ON kaname.personal_token_issuances (expires_at, jti);

-- +goose Down
DROP TABLE kaname.personal_token_issuances;
