-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-response-cleanup.md
-- +goose Up
SET LOCAL lock_timeout = '10s';

-- Bind each decision to the bytes actually stored. An older writer lists
-- only its original columns, so neither a flag alone nor modified_at proves
-- that it left a checked response unchanged. Keep the protected UPDATE
-- trigger manifest intact.
ALTER TABLE kaname.operations
    ADD COLUMN secret_response_state smallint,
    ADD COLUMN secret_response_id text,
    ADD COLUMN secret_response_type text,
    ADD COLUMN secret_response_at timestamptz,
    ADD COLUMN secret_response_hash bytea,
    ADD CONSTRAINT operations_response_review_complete CHECK (
        (secret_response_state IS NULL AND secret_response_id IS NULL
         AND secret_response_type IS NULL AND secret_response_at IS NULL AND secret_response_hash IS NULL)
        OR
        (secret_response_state IS NOT NULL AND secret_response_state IN (1, 2)
         AND secret_response_id IS NOT NULL AND secret_response_type IS NOT NULL
         AND secret_response_at IS NOT NULL AND secret_response_hash IS NOT NULL
         AND pg_catalog.octet_length(secret_response_hash) = 32)
    );
ALTER TABLE kaname.operations ALTER COLUMN secret_response_hash SET STATISTICS 0;
CREATE INDEX operations_pending_response_review ON kaname.operations (response_type, modified_at, id)
    WHERE done AND response_type IS NOT NULL AND response_data IS NOT NULL AND
        (secret_response_state IS NULL OR secret_response_state NOT IN (1, 2)
         OR secret_response_id IS DISTINCT FROM id
         OR secret_response_type IS DISTINCT FROM response_type
         OR secret_response_at IS DISTINCT FROM modified_at
         OR secret_response_hash IS DISTINCT FROM pg_catalog.sha256(response_data));

-- Old scanners continue after readiness is lost. Only a pristine installation
-- may start without positive evidence that all previous writers have exited.
-- The singleton is protected by delivery_protocol_owner. In particular, an
-- existing mail or audit lease and its generation stay valid during handoff.
ALTER TABLE kaname.delivery_protocol
    ADD COLUMN response_review_pending boolean NOT NULL DEFAULT true;
-- A fast default by itself preserves xmin. Invalidate every pre-DDL launcher
-- approval, including a pending handoff, without replacing the generation.
UPDATE ONLY kaname.delivery_protocol
SET response_review_pending = NOT (leased AND NOT pending
    AND NOT EXISTS (SELECT FROM kaname.authority_role_actor_login)
    AND NOT EXISTS (SELECT FROM kaname.operations)
    AND NOT EXISTS (SELECT FROM kaname.accounts WHERE id <> 'acc1a18042d81fb438d6')
    AND NOT EXISTS (SELECT FROM kaname.invite_mail_outbox)
    AND NOT EXISTS (SELECT FROM kaname.audit_delivery)
    AND NOT EXISTS (SELECT FROM kaname.invite_mail_delivery))
WHERE singleton;

-- +goose Down
LOCK TABLE kaname.operations, kaname.delivery_protocol IN ACCESS EXCLUSIVE MODE NOWAIT;
ALTER TABLE kaname.delivery_protocol DROP COLUMN response_review_pending;
DROP INDEX kaname.operations_pending_response_review;
ALTER TABLE kaname.operations
    DROP CONSTRAINT operations_response_review_complete,
    DROP COLUMN secret_response_state,
    DROP COLUMN secret_response_id,
    DROP COLUMN secret_response_type,
    DROP COLUMN secret_response_at,
    DROP COLUMN secret_response_hash;
