// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/kaname/internal/deliverygate"
	"github.com/jackc/pgx/v5"
)

var errTransferDeliveryInFlight = errors.New("resolve outstanding audit and invitation deliveries on the source before sealing")

const transferDeliveryIdleSQL = `SELECT NOT EXISTS (SELECT FROM ONLY kaname.audit_delivery)
		AND NOT EXISTS (SELECT FROM ONLY kaname.invite_mail_delivery WHERE lease_token IS NOT NULL)`

// A normal maintenance pause still permits a transport acknowledgement.
// Seal only after the previous generation has no attempt left to acknowledge,
// including expired attempts that the next owner must resolve. A waiting
// retry without a lease is durable work, not an outstanding acknowledgement.
// The caller holds delivery_protocol exclusively. Claim and finish take it
// first and the new protocol state is visible before this lock is released.
func verifyTransferDeliveryIdle(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY kaname.audit_delivery,
		ONLY kaname.invite_mail_delivery IN SHARE MODE NOWAIT`); err != nil {
		return fmt.Errorf("lock outstanding transport attempts: %w", err)
	}
	var idle bool
	if err := tx.QueryRow(ctx, transferDeliveryIdleSQL).Scan(&idle); err != nil {
		return fmt.Errorf("verify outstanding transport attempts: %w", err)
	}
	if !idle {
		return errTransferDeliveryInFlight
	}
	return nil
}

// sealAfterDeliveryDrain runs once on the same reviewed connection. A wait
// with the ordinary transfer locks held would block the very ACKs we need.
// Keep the claim gate through the final locked queue check and the real COMMIT.
func (r operationLiveTransferRequest) sealAfterDeliveryDrain(ctx context.Context, conn *pgx.Conn, expected []int64, reviewed operationTransferState) error {
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return fmt.Errorf("begin transfer delivery drain: %w", err)
	}
	defer cleanupOperationTransfer(ctx, tx)
	if err := drainOperationDeliveries(ctx, tx); err != nil {
		return refuseTransferDrain(ctx, tx, err)
	}
	state, receipt, err := loadOperationTransfer(ctx, tx, expected, r.binding, r.seal, false, false, transferLive)
	if err != nil {
		return err
	}
	// The reviewed endpoint includes the pinned address and postmaster start.
	if state.scope != reviewed.scope || state.live != reviewed.live {
		return errOperationTransferState
	}
	if err := validateOperationLiveSource(state, receipt, r.seal); err != nil {
		return err
	}
	if err := requireOperationLiveSynchronous(ctx, tx); err != nil {
		return err
	}
	if _, err := operationTransferReview("live/source", r.seal, state, nil, r.review, false); err != nil {
		return err
	}
	if receipt != nil {
		// A concurrent identical seal is already durable. The caller reads
		// its WAL boundary in the usual subsequent transaction.
		return tx.Rollback(ctx)
	}
	err = sealOperationTransferWithMode(ctx, tx, state, r.seal, true)
	if errors.Is(err, errTransferDeliveryInFlight) {
		// A legacy worker could have started a claim since the last poll.
		return refuseTransferDrain(ctx, tx, err)
	}
	return err
}

// Confirm release of both claim locks before reporting a clean refusal.
// A missing rollback reply is a distinct failure, never a retryable drain.
func refuseTransferDrain(ctx context.Context, tx pgx.Tx, cause error) error {
	if err := tx.Rollback(ctx); err != nil {
		return fmt.Errorf("release transfer delivery drain after %v: %w", cause, err)
	}
	return cause
}

func drainOperationDeliveries(ctx context.Context, tx pgx.Tx) error {
	const budget = 2 * time.Second
	wait, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	// The server limits a final poll to 300ms. Leave room to receive
	// its reply, but do not hang on a stalled transport until command expiry.
	probe, stop := context.WithTimeout(ctx, budget+500*time.Millisecond)
	defer stop()
	return awaitTransferIdle(probe, wait, tx)
}

// The local deadline bounds admission to seal. It must not interrupt pgx
// mid-statement and leave the backend releasing its transaction asynchronously.
// lockOperationTransfer installs the next phase's timeouts after admission.
func awaitTransferIdle(ctx, wait context.Context, tx pgx.Tx) error {
	window := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if until, ok := ctx.Deadline(); ok && time.Until(until) <= 0 {
			return context.DeadlineExceeded
		}
		if wait.Err() != nil {
			return errTransferDeliveryInFlight
		}
		// The timer goroutine may not have been scheduled yet.
		if until, ok := wait.Deadline(); ok && time.Until(until) <= 0 {
			return errTransferDeliveryInFlight
		}
		return nil
	}
	if err := window(); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,public,pg_temp;
		SET LOCAL synchronous_commit='on'; SET LOCAL lock_timeout='250ms';
		SET LOCAL statement_timeout='300ms'`); err != nil {
		return fmt.Errorf("configure transfer delivery drain: %w", err)
	}
	if err := window(); err != nil {
		return err
	}
	if err := checkOperationTransferOwner(ctx, tx, false, false); err != nil {
		return err
	}
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	held := false
	for {
		if err := window(); err != nil {
			return err
		}
		if !held {
			var err error
			held, err = deliverygate.TryDrain(ctx, tx)
			if err != nil {
				return fmt.Errorf("pause new transfer claims: %w", err)
			}
		}
		if held {
			if err := window(); err != nil {
				return err
			}
			// READ COMMITTED gives every poll a fresh view. Expired leases
			// still count until a worker actually resolves the attempt.
			var idle bool
			if err := tx.QueryRow(ctx, transferDeliveryIdleSQL).Scan(&idle); err != nil {
				return fmt.Errorf("observe outstanding transfer claims: %w", err)
			}
			if idle {
				return window()
			}
		}
		select {
		case <-wait.Done():
			return window()
		case <-tick.C:
		}
	}
}
