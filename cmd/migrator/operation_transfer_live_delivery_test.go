// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/audit"
	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	"github.com/PRO-Robotech/kaname/internal/deliverygate"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func liveTransferMayClaim(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	ok, err := deliverygate.TryClaim(ctx, tx)
	return ok, errors.Join(err, tx.Rollback(ctx))
}

func checkLiveTransferClaimGateReleased(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	open, err := liveTransferMayClaim(ctx, pool)
	require.NoError(t, err)
	require.True(t, open, "the owner transaction must release its claim gate")
}

// The receiver defers its positive reply until the real seal command stops
// new claims. Waiting for the ACK while holding delivery_protocol would
// deadlock this handoff. No test code can acknowledge or clear the attempt.
type liveTransferAuditReceiver struct {
	pool    *pgxpool.Pool
	entered chan string
}

func (liveTransferAuditReceiver) Name() string { return "live-transfer-receiver" }

func (s liveTransferAuditReceiver) Ship(ctx context.Context, event audit.Record) error {
	s.entered <- event.ID
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
			open, err := liveTransferMayClaim(ctx, s.pool)
			if err != nil || !open {
				return err
			}
		}
	}
}

func holdLiveTransferAudit(t *testing.T, ctx context.Context, source *pgx.Conn, pool *pgxpool.Pool) func() {
	t.Helper()
	managedUpTestExec(t, source, `INSERT INTO kaname.audit_outbox(id,event_type,event_payload)
		VALUES ('evt_00000000000000000000001289','iam.user.updated','{}')`)
	sink := liveTransferAuditReceiver{pool: pool, entered: make(chan string, 1)}
	worker, err := auditdelivery.New(pool, sink, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	attempt, cancel := context.WithTimeout(ctx, 12*time.Second)
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() {
		moved, err := worker.DeliverOne(attempt)
		if !moved && err == nil {
			err = errors.New("audit worker found no claimable item")
		}
		done <- err
	}()
	var event string
	select {
	case event = <-sink.entered:
	case err := <-done:
		t.Fatalf("audit worker stopped before reaching receiver: %v", err)
	case <-attempt.Done():
		t.Fatal("audit did not reach its receiver")
	}
	return func() {
		t.Helper()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-attempt.Done():
			t.Fatal("audit ACK did not complete before seal")
		}
		var acknowledged bool
		require.NoError(t, source.QueryRow(ctx, `SELECT sent_at IS NOT NULL AND status='sent' AND attempts=1
			AND NOT EXISTS (SELECT FROM kaname.audit_delivery WHERE event_id=$1)
			FROM kaname.audit_outbox WHERE id=$1`, event).Scan(&acknowledged))
		require.True(t, acknowledged, "the actual delivery must commit before sealing")
		checkLiveTransferClaimGateReleased(t, ctx, pool)
	}
}
