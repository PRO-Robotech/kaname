-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/workload-federation-r4.md
-- PRO-Robotech/kaname#1186, PRO-Robotech/kaname#1199

-- +goose Up

-- An earlier revision of 20261224140200 recorded only an acknowledgment time.
-- Add the missing field on databases that already applied that revision.
ALTER TABLE kaname.audit_outbox_sink_deliveries
    ADD COLUMN IF NOT EXISTS receipt_stream text NOT NULL DEFAULT '',
    DROP CONSTRAINT audit_outbox_sink_deliveries_sent_ck;

-- Legacy acknowledgments did not prove durable receipt. Replay the original
-- event IDs, preserving outbox rows, retry counts and existing pending work.
UPDATE kaname.audit_outbox_sink_deliveries
   SET status = 'pending',
       sent_at = NULL,
       next_attempt_at = LEAST(next_attempt_at, clock_timestamp())
 WHERE status = 'sent'
   AND (sent_at IS NULL OR receipt_id = '' OR receipt_stream = '' OR receipt_checksum = '');

ALTER TABLE kaname.audit_outbox_sink_deliveries
    ADD CONSTRAINT audit_outbox_sink_deliveries_sent_ck CHECK (
        (status = 'sent') = (
            sent_at IS NOT NULL
            AND receipt_id <> ''
            AND receipt_stream <> ''
            AND receipt_checksum <> ''
        )
    );

-- +goose Down

-- Keep durable receipts and the schema expected by the previous binary.
SELECT 1;
