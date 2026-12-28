// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package auditdelivery

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DefaultSIEMSinkName identifies the primary external SIEM consumer lane in
// kaname.audit_outbox_sink_deliveries, completely independent of the built-in
// structured log shipper that owns kaname.audit_outbox.status (ADR-0006).
const DefaultSIEMSinkName = "siem"

// PGOutboxStore implements OutboxStore (and AuthoritativeClock) against
// kaname.audit_outbox paired with per-sink receipt tracking in
// kaname.audit_outbox_sink_deliveries so built-in log emission never drops
// events from external SIEM delivery (ADR-0006, FR-IAM-24).
type PGOutboxStore struct {
	pool     *pgxpool.Pool
	sinkName string
}

// NewPGOutboxStore constructs a PostgreSQL-backed SIEM outbox delivery store
// for the default "siem" sink lane.
func NewPGOutboxStore(pool *pgxpool.Pool) *PGOutboxStore {
	return NewPGOutboxStoreForSink(pool, DefaultSIEMSinkName)
}

// NewPGOutboxStoreForSink constructs a PostgreSQL-backed delivery store for an
// explicit sink name (isolated receipt tracking per consumer).
func NewPGOutboxStoreForSink(pool *pgxpool.Pool, sinkName string) *PGOutboxStore {
	name := strings.TrimSpace(sinkName)
	if name == "" {
		name = DefaultSIEMSinkName
	}
	return &PGOutboxStore{pool: pool, sinkName: name}
}

// Now returns the authoritative current PostgreSQL clock_timestamp() in UTC so
// due-time comparisons and backoff timestamps never suffer host-vs-container
// clock skew.
func (s *PGOutboxStore) Now(ctx context.Context) (time.Time, error) {
	var dbNow time.Time
	if err := s.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&dbNow); err != nil {
		return time.Time{}, fmt.Errorf("read database clock_timestamp: %w", err)
	}
	return dbNow.UTC(), nil
}

// ClaimPending selects committed audit_outbox rows not yet acknowledged for
// s.sinkName, independent of kaname.audit_outbox.status. Brand-new rows without
// a sink delivery entry are immediately eligible; retried rows become eligible
// once d.next_attempt_at <= dueTime (using PostgreSQL clock_timestamp() when
// now is zero).
func (s *PGOutboxStore) ClaimPending(ctx context.Context, now time.Time, limit int, emergencyOnly bool) ([]Record, error) {
	if limit <= 0 {
		limit = 100
	}
	var rows pgx.Rows
	var err error
	if now.IsZero() {
		q := `
SELECT a.id, a.event_type, COALESCE(a.tenant_account_id, ''), a.event_payload,
       COALESCE(d.attempts, 0), a.created_at, COALESCE(d.next_attempt_at, a.created_at)
  FROM kaname.audit_outbox a
  LEFT JOIN kaname.audit_outbox_sink_deliveries d
    ON d.sink_name = $1 AND d.event_id = a.id
 WHERE (d.event_id IS NULL OR (d.status = 'pending' AND d.next_attempt_at <= clock_timestamp()))`
		if emergencyOnly {
			q += emergencyEventFilterSQL
		}
		q += `
 ORDER BY a.created_at ASC, a.id ASC
 LIMIT $2`
		rows, err = s.pool.Query(ctx, q, s.sinkName, limit)
	} else {
		q := `
SELECT a.id, a.event_type, COALESCE(a.tenant_account_id, ''), a.event_payload,
       COALESCE(d.attempts, 0), a.created_at, COALESCE(d.next_attempt_at, a.created_at)
  FROM kaname.audit_outbox a
  LEFT JOIN kaname.audit_outbox_sink_deliveries d
    ON d.sink_name = $1 AND d.event_id = a.id
 WHERE (d.event_id IS NULL OR (d.status = 'pending' AND d.next_attempt_at <= $2))`
		if emergencyOnly {
			q += emergencyEventFilterSQL
		}
		q += `
 ORDER BY a.created_at ASC, a.id ASC
 LIMIT $3`
		rows, err = s.pool.Query(ctx, q, s.sinkName, now.UTC(), limit)
	}
	if err != nil {
		return nil, fmt.Errorf("claim pending audit_outbox for sink %q: %w", s.sinkName, err)
	}
	defer rows.Close()

	var out []Record
	for rows.Next() {
		var r Record
		var payloadRaw []byte
		if err := rows.Scan(&r.EventID, &r.EventType, &r.TenantAccountID, &payloadRaw, &r.Attempts, &r.CreatedAt, &r.NextAttemptAt); err != nil {
			return nil, fmt.Errorf("scan audit_outbox row: %w", err)
		}
		if len(payloadRaw) > 0 {
			if err := json.Unmarshal(payloadRaw, &r.Payload); err != nil {
				return nil, fmt.Errorf("decode audit_outbox payload %s: %w", r.EventID, err)
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

const emergencyEventFilterSQL = `
   AND a.event_type = ANY(ARRAY[
       'iam.workload_federation.binding_revoked',
       'iam.workload_federation.key_revoked',
       'iam.workload_federation.issuer_disabled',
       'iam.workload_federation.issuer_retired',
       'iam.workload_federation.iori_enrollment_revoked',
       'iam.sa_key.revoked',
       'iam.session.revoked',
       'iam.service_account.disabled'
   ])`

// MarkDelivered records explicitly receipt-acknowledged event_ids as sent for
// s.sinkName in kaname.audit_outbox_sink_deliveries with durable receipt_id,
// receipt_stream, receipt_checksum, and sent_at without mutating
// kaname.audit_outbox.status (ADR-0006, ADR-0009, kaname#1199).
func (s *PGOutboxStore) MarkDelivered(ctx context.Context, acked map[string]DeliveryReceipt) error {
	for id, rcpt := range acked {
		if err := rcpt.Validate(); err != nil {
			return fmt.Errorf("validate receipt (%s, %s): %w", s.sinkName, id, err)
		}
		ackTime := rcpt.AcknowledgedAt.UTC()
		if _, err := s.pool.Exec(ctx, `
INSERT INTO kaname.audit_outbox_sink_deliveries
    (sink_name, event_id, status, attempts, next_attempt_at, sent_at, receipt_id, receipt_stream, receipt_checksum, last_error)
VALUES ($1, $2, 'sent', 1, $3, $3, $4, $5, $6, NULL)
ON CONFLICT (sink_name, event_id) DO UPDATE
   SET status = 'sent',
       sent_at = EXCLUDED.sent_at,
       receipt_id = EXCLUDED.receipt_id,
       receipt_stream = EXCLUDED.receipt_stream,
       receipt_checksum = EXCLUDED.receipt_checksum,
       last_error = NULL
 WHERE kaname.audit_outbox_sink_deliveries.status = 'pending'`,
			s.sinkName, id, ackTime, rcpt.ReceiptID, rcpt.Stream, rcpt.ChecksumSHA256); err != nil {
			return fmt.Errorf("mark audit_outbox_sink_deliveries delivered (%s, %s): %w", s.sinkName, id, err)
		}
	}
	return nil
}

// MarkRetry records a failed delivery attempt and schedules next_attempt_at in
// kaname.audit_outbox_sink_deliveries without touching kaname.audit_outbox.
func (s *PGOutboxStore) MarkRetry(ctx context.Context, eventID string, nextAttempt time.Time, lastError string) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO kaname.audit_outbox_sink_deliveries
    (sink_name, event_id, status, attempts, next_attempt_at, sent_at, last_error)
VALUES ($1, $2, 'pending', 1, $3, NULL, $4)
ON CONFLICT (sink_name, event_id) DO UPDATE
   SET attempts = kaname.audit_outbox_sink_deliveries.attempts + 1,
       next_attempt_at = EXCLUDED.next_attempt_at,
       last_error = EXCLUDED.last_error
 WHERE kaname.audit_outbox_sink_deliveries.status = 'pending'`, s.sinkName, eventID, nextAttempt.UTC(), lastError)
	if err != nil {
		return fmt.Errorf("mark audit_outbox_sink_deliveries retry (%s, %s): %w", s.sinkName, eventID, err)
	}
	return nil
}

// PendingCount returns the number of committed audit_outbox rows not yet
// acknowledged as sent for s.sinkName.
func (s *PGOutboxStore) PendingCount(ctx context.Context) (int64, error) {
	var cnt int64
	if err := s.pool.QueryRow(ctx, `
SELECT count(*)
  FROM kaname.audit_outbox a
  LEFT JOIN kaname.audit_outbox_sink_deliveries d
    ON d.sink_name = $1 AND d.event_id = a.id
 WHERE d.event_id IS NULL OR d.status = 'pending'`, s.sinkName).Scan(&cnt); err != nil {
		return 0, fmt.Errorf("count pending audit_outbox for sink %q: %w", s.sinkName, err)
	}
	return cnt, nil
}

// EnsureSIEMBudget enables the primary lane's durable admission limit once.
// On restart (including during an outage) preserve the operator's sizing and
// the debt already shared by all producers. Additional sinks have no say in
// primary admission.
func (s *PGOutboxStore) EnsureSIEMBudget(ctx context.Context) (depth, reserve int64, err error) {
	if s.sinkName != DefaultSIEMSinkName {
		return 0, 0, fmt.Errorf("only the primary SIEM sink can initialize admission")
	}
	const readBudget = `SELECT max_depth, emergency_reserve FROM kaname.workload_siem_budget WHERE singleton`
	err = s.pool.QueryRow(ctx, readBudget).Scan(&depth, &reserve)
	if err != pgx.ErrNoRows {
		return depth, reserve, err
	}
	// A one-time snapshot, excluding writers and receipts until the triggers
	// can see the activation row. Never scan audit history on an ordinary write.
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, `LOCK TABLE kaname.audit_outbox, kaname.audit_outbox_sink_deliveries IN SHARE ROW EXCLUSIVE MODE`); e != nil {
			return e
		}
		// A concurrent replica may already have initialized the budget
		// while we waited. Avoid a second history scan under the lock.
		if e := tx.QueryRow(ctx, readBudget).Scan(&depth, &reserve); e != pgx.ErrNoRows {
			return e
		}
		if _, e := tx.Exec(ctx, `
INSERT INTO kaname.workload_siem_budget (max_depth, emergency_reserve, pending)
SELECT $1, $2, count(*)
  FROM kaname.audit_outbox a
 WHERE NOT EXISTS (
   SELECT FROM kaname.audit_outbox_sink_deliveries d
    WHERE d.event_id = a.id AND d.sink_name = 'siem' AND d.status = 'sent'
 )
ON CONFLICT (singleton) DO NOTHING`, defaultMaxDepth, defaultMaxDepth/10); e != nil {
			return e
		}
		return tx.QueryRow(ctx, readBudget).Scan(&depth, &reserve)
	})
	return depth, reserve, err
}
