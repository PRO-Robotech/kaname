// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package auditdelivery

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// PGOutboxStore implements OutboxStore directly against kaname.audit_outbox.
type PGOutboxStore struct {
	pool *pgxpool.Pool
}

// NewPGOutboxStore constructs a PostgreSQL-backed audit_outbox delivery store.
func NewPGOutboxStore(pool *pgxpool.Pool) *PGOutboxStore {
	return &PGOutboxStore{pool: pool}
}

// ClaimPending selects due pending audit_outbox rows ordered chronologically.
func (s *PGOutboxStore) ClaimPending(ctx context.Context, now time.Time, limit int, emergencyOnly bool) ([]Record, error) {
	if limit <= 0 {
		limit = 100
	}
	q := `
SELECT id, event_type, COALESCE(tenant_account_id, ''), event_payload, attempts, created_at, next_attempt_at
  FROM kaname.audit_outbox
 WHERE status = 'pending'
   AND next_attempt_at <= $1`
	if emergencyOnly {
		q += `
   AND event_type = ANY(ARRAY[
       'iam.workload_federation.binding_revoked',
       'iam.workload_federation.key_revoked',
       'iam.workload_federation.issuer_disabled',
       'iam.sa_key.revoked',
       'iam.session.revoked',
       'iam.service_account.disabled'
   ])`
	}
	q += `
 ORDER BY created_at ASC, id ASC
 LIMIT $2`

	rows, err := s.pool.Query(ctx, q, now.UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("claim pending audit_outbox: %w", err)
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

// MarkDelivered marks explicitly receipt-acknowledged event_ids as sent.
func (s *PGOutboxStore) MarkDelivered(ctx context.Context, acked map[string]time.Time) error {
	for id, ts := range acked {
		if _, err := s.pool.Exec(ctx, `
UPDATE kaname.audit_outbox
   SET status = 'sent',
       sent_at = $2,
       last_error = NULL
 WHERE id = $1 AND status = 'pending'`, id, ts.UTC()); err != nil {
			return fmt.Errorf("mark audit_outbox delivered %s: %w", id, err)
		}
	}
	return nil
}

// MarkRetry increments attempts and schedules next_attempt_at with a sanitized error.
func (s *PGOutboxStore) MarkRetry(ctx context.Context, eventID string, nextAttempt time.Time, lastError string) error {
	_, err := s.pool.Exec(ctx, `
UPDATE kaname.audit_outbox
   SET attempts = attempts + 1,
       next_attempt_at = $2,
       last_error = $3
 WHERE id = $1 AND status = 'pending'`, eventID, nextAttempt.UTC(), lastError)
	if err != nil {
		return fmt.Errorf("mark audit_outbox retry %s: %w", eventID, err)
	}
	return nil
}

// PendingCount returns the current number of pending rows in kaname.audit_outbox.
func (s *PGOutboxStore) PendingCount(ctx context.Context) (int64, error) {
	var cnt int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM kaname.audit_outbox WHERE status = 'pending'`).Scan(&cnt); err != nil {
		return 0, fmt.Errorf("count pending audit_outbox: %w", err)
	}
	return cnt, nil
}
