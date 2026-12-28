// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package auditdelivery ships independent, immutable audit facts. The receiver
// must coalesce replays by Record.ID, including acceptance followed by a lost
// reply. PostgreSQL can fence acknowledgements, not an external append.
package auditdelivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/corelib/audit"
	"github.com/PRO-Robotech/kaname/internal/deliverygate"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrClaimLost      = errors.New("audit: claim is no longer current")
	errClaimContended = errors.New("audit: claim candidate already leased")
)

const (
	maxClaimSelections   = 4
	claimContentionDelay = 25 * time.Millisecond
)

type Worker struct {
	pool *pgxpool.Pool
	sink audit.Sink
	log  *slog.Logger
}

func New(pool *pgxpool.Pool, sink audit.Sink, logger *slog.Logger) (*Worker, error) {
	if pool == nil || sink == nil || logger == nil {
		return nil, errors.New("audit delivery requires a pool, sink and logger")
	}
	return &Worker{pool: pool, sink: sink, log: logger.With("sink", sink.Name(), "table", "kaname.audit_outbox")}, nil
}

func (w *Worker) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		moved, err := w.DeliverOne(ctx)
		delay := 5 * time.Second
		switch {
		case errors.Is(err, errClaimContended):
			delay = claimContentionDelay
		case err != nil && ctx.Err() == nil:
			// Do not log event payloads, SQL parameters or raw sink errors.
			w.log.Warn("audit delivery interrupted", "claim_lost", errors.Is(err, ErrClaimLost))
		case moved && err == nil:
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
	return nil
}

type attempt struct {
	record            audit.Record
	fields            []byte
	attempts          int32
	due               time.Time
	lastError         *string
	generation, token string
}

// DeliverOne returns true after a durable success or a scheduled retry. An
// unknown COMMIT result is resolved by the next claim from the primary. No
// error from finish causes a direct retry against the sink.
func (w *Worker) DeliverOne(ctx context.Context) (bool, error) {
	delivery, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	a, err := w.claim(delivery)
	if err != nil || a == nil {
		return false, err
	}
	if err := delivery.Err(); err != nil {
		return false, err
	}
	decoder := json.NewDecoder(bytes.NewReader(a.fields))
	decoder.UseNumber()
	sendErr := decoder.Decode(&a.record.Fields)
	if sendErr == nil {
		sendErr = w.sink.Ship(delivery, a.record)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	ack, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	if err := w.finish(ack, a, sendErr == nil); err != nil {
		return false, err
	}
	if sendErr != nil {
		w.log.Warn("audit receiver did not confirm delivery", "attempt", int64(a.attempts)+1)
	}
	return true, nil
}

func (w *Worker) claim(ctx context.Context) (*attempt, error) {
	for range maxClaimSelections {
		a, err := w.claimCandidate(ctx)
		switch {
		case err == nil:
			return a, nil
		case errors.Is(err, pgx.ErrNoRows):
			return nil, nil
		case errors.Is(err, errClaimContended):
			// A peer can commit its lease between the selection snapshot and
			// the row lock. Re-select after releasing every lock on that event.
			continue
		default:
			return nil, fmt.Errorf("claim audit delivery: %w", err)
		}
	}
	return nil, errClaimContended
}

// Lock claim admission → protocol → event → attempt. Selecting the event and reserving the
// attempt together keeps the source lock brief when the lease is already live.
// See commutativeDrainExempt in internal/check/drain_order_declared_test.go
// for the ordering contract of this append-only stream.
func (w *Worker) claimCandidate(ctx context.Context) (*attempt, error) {
	var a attempt
	err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
		admitted, err := deliverygate.TryClaim(ctx, tx)
		if err != nil {
			return err
		}
		if !admitted {
			return pgx.ErrNoRows
		}
		if err := tx.QueryRow(ctx, `WITH protocol AS MATERIALIZED (
            SELECT generation FROM kaname.delivery_protocol WHERE singleton AND leased FOR SHARE
        ) SELECT kaname.mark_delivery_fence_generation_v1(generation, 'audit') FROM protocol`).Scan(&a.generation); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `
			WITH candidate AS MATERIALIZED (
				SELECT a.id,a.event_type,a.created_at,a.attempts,a.next_attempt_at,a.last_error,
					to_jsonb(a)-ARRAY['id','event_type','created_at','status','attempts','next_attempt_at','sent_at','last_error'] AS fields
				FROM kaname.audit_outbox a
				WHERE a.sent_at IS NULL AND a.status='pending' AND a.next_attempt_at<=statement_timestamp()
				  AND NOT EXISTS (SELECT FROM kaname.audit_delivery d
					  WHERE d.event_id=a.id AND d.lease_until>statement_timestamp())
				ORDER BY a.created_at,a.id LIMIT 1 FOR UPDATE OF a SKIP LOCKED
			), claimed AS (
				INSERT INTO kaname.audit_delivery AS d(event_id,generation,lease_token,lease_until)
				SELECT id,$1,gen_random_uuid(),clock_timestamp()+interval '30 seconds' FROM candidate
				ON CONFLICT(event_id) DO UPDATE SET generation=excluded.generation,
					lease_token=excluded.lease_token,lease_until=excluded.lease_until
				WHERE d.lease_until<=clock_timestamp()
				RETURNING event_id,lease_token::text
			)
			SELECT c.id,c.event_type,c.created_at,c.attempts,c.next_attempt_at,c.last_error,c.fields,coalesce(d.lease_token,'')
			FROM candidate c LEFT JOIN claimed d ON d.event_id=c.id`, a.generation).
			Scan(&a.record.ID, &a.record.EventType, &a.record.CreatedAt, &a.attempts, &a.due, &a.lastError, &a.fields, &a.token)
		if err != nil {
			return err
		}
		if a.token == "" {
			return errClaimContended
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &a, nil
}

const (
	maxAckRetries      = 3
	ackContentionDelay = 25 * time.Millisecond
)

// A maintenance pause stops new claims but allows an in-flight ACK to drain
// in the same generation. Neither a new release nor an expired attempt may
// alter the transport state, even if the previous sender reports success.
func (w *Worker) finish(ctx context.Context, a *attempt, accepted bool) error {
	for retries := 0; ; retries++ {
		retry, err := w.finishAttempt(ctx, a, accepted)
		if !retry || retries == maxAckRetries {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(ackContentionDelay):
		}
	}
}

func (w *Worker) finishAttempt(ctx context.Context, a *attempt, accepted bool) (bool, error) {
	var sourceContended bool
	err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `WITH protocol AS MATERIALIZED (
            SELECT generation FROM kaname.delivery_protocol WHERE singleton AND generation=$1 AND NOT pending FOR SHARE
        ) SELECT kaname.mark_delivery_fence_generation_v1(generation, 'audit') FROM protocol`, a.generation)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrClaimLost
		}
		tag, err = tx.Exec(ctx, `SELECT 1 FROM kaname.audit_outbox a
            WHERE a.id=$1 AND a.event_type=$2 AND a.created_at=$3 AND a.status='pending'
              AND a.attempts=$4 AND a.next_attempt_at=$5 AND a.last_error IS NOT DISTINCT FROM $6
              AND to_jsonb(a)-ARRAY['id','event_type','created_at','status','attempts','next_attempt_at','sent_at','last_error']=$7::jsonb
            FOR UPDATE NOWAIT`, a.record.ID, a.record.EventType, a.record.CreatedAt, a.attempts, a.due, a.lastError, a.fields)
		if err != nil {
			var lockErr *pgconn.PgError
			if errors.As(err, &lockErr) && lockErr.Code == "55P03" {
				// BeginFunc ignores the rollback error when its callback fails.
				// Confirm rollback before allowing another ACK transaction.
				if rollbackErr := tx.Rollback(ctx); rollbackErr != nil {
					return fmt.Errorf("roll back contended audit acknowledgement: %w", rollbackErr)
				}
				sourceContended = true
			}
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrClaimLost
		}
		tag, err = tx.Exec(ctx, `SELECT 1 FROM kaname.audit_delivery
            WHERE event_id=$1 AND generation=$2 AND lease_token=$3 FOR UPDATE NOWAIT`,
			a.record.ID, a.generation, a.token)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrClaimLost
		}
		if accepted {
			tag, err = tx.Exec(ctx, `UPDATE kaname.audit_outbox SET status='sent', attempts=attempts+1,
                    sent_at=clock_timestamp(),last_error=NULL WHERE id=$1`, a.record.ID)
		} else {
			delay := min(300, 1<<min(a.attempts, 9))
			tag, err = tx.Exec(ctx, `UPDATE kaname.audit_outbox SET attempts=attempts+1,
                    next_attempt_at=clock_timestamp()+make_interval(secs=>$2),
                    last_error='audit delivery not confirmed' WHERE id=$1`, a.record.ID, delay)
		}
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrClaimLost
		}
		// Check the database clock last, even after source triggers and any
		// waits. A stale result rolls back the source change atomically.
		tag, err = tx.Exec(ctx, `DELETE FROM kaname.audit_delivery
            WHERE event_id=$1 AND generation=$2 AND lease_token=$3 AND lease_until>clock_timestamp()`,
			a.record.ID, a.generation, a.token)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrClaimLost
		}
		return nil
	})
	return sourceContended, err
}
