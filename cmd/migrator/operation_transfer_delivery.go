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
		return err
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
	return sealOperationTransferWithMode(ctx, tx, state, r.seal, true)
}

func drainOperationDeliveries(ctx context.Context, tx pgx.Tx) error {
	wait, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err := awaitTransferIdle(wait, tx)
	// The same local budget can expire during a query or between polls.
	// Never translate the caller's cancellation or an independent SQL error.
	if errors.Is(err, context.DeadlineExceeded) && wait.Err() == context.DeadlineExceeded && ctx.Err() == nil {
		return errTransferDeliveryInFlight
	}
	return err
}

func awaitTransferIdle(wait context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(wait, `SET LOCAL search_path=pg_catalog,public,pg_temp;
		SET LOCAL synchronous_commit='on'; SET LOCAL lock_timeout='250ms'`); err != nil {
		return fmt.Errorf("configure transfer delivery drain: %w", err)
	}
	if err := checkOperationTransferOwner(wait, tx, false, false); err != nil {
		return err
	}
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	held := false
	for {
		if err := wait.Err(); err != nil {
			return err
		}
		if !held {
			var err error
			held, err = deliverygate.TryDrain(wait, tx)
			if err != nil {
				return fmt.Errorf("pause new transfer claims: %w", err)
			}
		}
		if held {
			// READ COMMITTED gives every poll a fresh view. Expired leases
			// still count until a worker actually resolves the attempt.
			var idle bool
			if err := tx.QueryRow(wait, transferDeliveryIdleSQL).Scan(&idle); err != nil {
				return fmt.Errorf("observe outstanding transfer claims: %w", err)
			}
			if idle {
				return nil
			}
		}
		select {
		case <-wait.Done():
			return wait.Err()
		case <-tick.C:
		}
	}
}
