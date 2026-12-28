// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

func TestIntegration_AuditSIEMDurableReceiptsUpgrade(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	const (
		previousVersion = 20261225180000
		receiptVersion  = 20261227190000
		sentID          = "evt_1111111111111111111111"
		pendingID       = "evt_2222222222222222222222"
		untrackedID     = "evt_3333333333333333333333"
	)
	for _, shape := range []struct {
		name   string
		legacy bool
	}{{name: "c46c5847", legacy: true}, {name: "8b15f3c2"}} {
		t.Run(shape.name, func(t *testing.T) {
			ctx := t.Context()
			dsn := pgtest.NewEmptyDB(t)
			db, err := sql.Open("pgx", dsn)
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.Close() })
			provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
				goose.WithTableName("public.goose_db_version"), goose.WithDisableGlobalRegistry(true))
			require.NoError(t, err)
			_, err = provider.UpTo(ctx, previousVersion)
			require.NoError(t, err)

			// Earlier migrations may have emitted real audit events. Those
			// unacknowledged rows must remain eligible after this upgrade.
			var previousIDs string
			require.NoError(t, db.QueryRowContext(ctx, `
SELECT coalesce(string_agg(id, ','), '') FROM kaname.audit_outbox`).Scan(&previousIDs))
			var backlog []string
			if previousIDs != "" {
				backlog = strings.Split(previousIDs, ",")
			}

			if shape.legacy {
				// c46c5847 had the same Goose version and the same table apart
				// from the stream field and the sent-state constraint.
				_, err = db.ExecContext(ctx, `ALTER TABLE kaname.audit_outbox_sink_deliveries
    DROP CONSTRAINT audit_outbox_sink_deliveries_sent_ck,
    DROP COLUMN receipt_stream,
    ADD CONSTRAINT audit_outbox_sink_deliveries_sent_ck CHECK ((status = 'sent') = (sent_at IS NOT NULL))`)
				require.NoError(t, err)
			}

			for _, id := range []string{sentID, pendingID, untrackedID} {
				_, err = db.ExecContext(ctx, `INSERT INTO kaname.audit_outbox (id, event_type, event_payload)
VALUES ($1, 'iam.workload_federation.token_exchanged', '{"purpose":"WORKLOAD"}')`, id)
				require.NoError(t, err)
			}
			checksum := strings.Repeat("a", 64)
			sentAt := time.Now().UTC().Truncate(time.Second)
			nextRetry := sentAt.Add(time.Hour)
			if shape.legacy {
				_, err = db.ExecContext(ctx, `INSERT INTO kaname.audit_outbox_sink_deliveries
    (sink_name, event_id, status, attempts, sent_at, next_attempt_at)
VALUES ('siem', $1, 'sent', 4, $2, $3)`, sentID, sentAt, nextRetry)
			} else {
				_, err = db.ExecContext(ctx, `INSERT INTO kaname.audit_outbox_sink_deliveries
    (sink_name, event_id, status, attempts, sent_at, next_attempt_at, receipt_id, receipt_stream, receipt_checksum)
VALUES ('siem', $1, 'sent', 4, $2, $3, 'prev-receipt', 'kaname-iam-audit-v1', $4)`, sentID, sentAt, nextRetry, checksum)
			}
			require.NoError(t, err)
			_, err = db.ExecContext(ctx, `INSERT INTO kaname.audit_outbox_sink_deliveries
    (sink_name, event_id, attempts, next_attempt_at, last_error)
VALUES ('siem', $1, 3, $2, 'retry scheduled')`, pendingID, nextRetry)
			require.NoError(t, err)

			_, err = provider.UpTo(ctx, receiptVersion)
			require.NoError(t, err)
			var attempts, outboxCount int
			var status, lastError, receiptID, stream, sum string
			var retryAt time.Time
			var storedAt sql.NullTime
			require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM kaname.audit_outbox
 WHERE id IN ($1, $2, $3) AND event_payload->>'purpose' = 'WORKLOAD'`, sentID, pendingID, untrackedID).Scan(&outboxCount))
			require.Equal(t, 3, outboxCount)
			require.NoError(t, db.QueryRowContext(ctx, `SELECT status, attempts, next_attempt_at, last_error
 FROM kaname.audit_outbox_sink_deliveries WHERE sink_name = 'siem' AND event_id = $1`, pendingID).
				Scan(&status, &attempts, &retryAt, &lastError))
			require.Equal(t, "pending", status)
			require.Equal(t, 3, attempts)
			require.True(t, nextRetry.Equal(retryAt))
			require.Equal(t, "retry scheduled", lastError)
			require.NoError(t, db.QueryRowContext(ctx, `SELECT status, attempts, next_attempt_at, sent_at, receipt_id, receipt_stream, receipt_checksum
 FROM kaname.audit_outbox_sink_deliveries WHERE sink_name = 'siem' AND event_id = $1`, sentID).
				Scan(&status, &attempts, &retryAt, &storedAt, &receiptID, &stream, &sum))
			require.Equal(t, 4, attempts)
			pool, err := pgxpool.New(ctx, dsn)
			require.NoError(t, err)
			t.Cleanup(pool.Close)
			store := auditdelivery.NewPGOutboxStore(pool)
			checkPending := func(want ...string) {
				t.Helper()
				due, err := store.ClaimPending(ctx, time.Time{}, len(backlog)+3, false)
				require.NoError(t, err)
				var dueIDs []string
				for _, record := range due {
					dueIDs = append(dueIDs, record.EventID)
				}
				require.ElementsMatch(t, append(want, backlog...), dueIDs)
			}
			if shape.legacy {
				require.Equal(t, "pending", status)
				require.False(t, storedAt.Valid)
				require.True(t, retryAt.Before(nextRetry))
				checkPending(sentID, untrackedID)
				_, err = db.ExecContext(ctx, `UPDATE kaname.audit_outbox_sink_deliveries
   SET status = 'sent', sent_at = $1 WHERE sink_name = 'siem' AND event_id = $2`, sentAt, sentID)
				require.ErrorContains(t, err, "audit_outbox_sink_deliveries_sent_ck")
				require.NoError(t, store.MarkDelivered(ctx, map[string]auditdelivery.DeliveryReceipt{
					sentID: {Sink: "siem", Stream: "kaname-iam-audit-v1", ReceiptID: "replayed-receipt", ChecksumSHA256: checksum, AcknowledgedAt: sentAt},
				}))
				require.NoError(t, db.QueryRowContext(ctx, `SELECT status, receipt_id, receipt_stream, receipt_checksum
 FROM kaname.audit_outbox_sink_deliveries WHERE sink_name = 'siem' AND event_id = $1`, sentID).
					Scan(&status, &receiptID, &stream, &sum))
				require.Equal(t, "sent", status)
				require.Equal(t, "replayed-receipt", receiptID)
				require.Equal(t, "kaname-iam-audit-v1", stream)
				require.Equal(t, checksum, sum)
			} else {
				require.Equal(t, "sent", status)
				require.True(t, nextRetry.Equal(retryAt))
				require.True(t, storedAt.Valid && sentAt.Equal(storedAt.Time))
				require.Equal(t, "prev-receipt", receiptID)
				require.Equal(t, "kaname-iam-audit-v1", stream)
				require.Equal(t, checksum, sum)
			}
			checkPending(untrackedID)
		})
	}
}
