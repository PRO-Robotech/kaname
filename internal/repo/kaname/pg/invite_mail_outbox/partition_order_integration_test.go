// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package invite_mail_outbox_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/PRO-Robotech/kaname/internal/testsupport/iamtemplate"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	os.Exit(pgtest.Run(m, pgtest.Config{Name: "iam", Migrate: iamtemplate.Migrate}))
}

type recipientEmitter func(context.Context, pgx.Tx, string, string) error

const syntheticAccount = "account"

func emitInvitation(ctx context.Context, tx pgx.Tx, user, address string) error {
	return invite_mail_outbox.EmitTx(ctx, tx, user, syntheticAccount, address, "")
}

func emitRecovery(ctx context.Context, tx pgx.Tx, user, address string) error {
	return invite_mail_outbox.EmitRecoveryTx(ctx, tx, user, syntheticAccount, address, "synthetic-code", time.Minute)
}

func TestInviteMailEmitOrdersAllKindsBeforeAllocatingID(t *testing.T) {
	pool := recipientOrderPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	const user = "user-first"
	holder, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback(ctx) }()
	require.NoError(t, emitInvitation(ctx, holder, user, "old@example.invalid"))
	var firstID int64
	require.NoError(t, holder.QueryRow(ctx, `SELECT id FROM kaname.invite_mail_outbox WHERE resource_id=$1`, user).Scan(&firstID))

	kinds := []struct {
		event string
		emit  recipientEmitter
	}{
		{invite_mail_outbox.EventSend, emitInvitation},
		{invite_mail_outbox.EventRecoverySend, emitRecovery},
		{invite_mail_outbox.EventVerificationSend, func(ctx context.Context, tx pgx.Tx, user, address string) error {
			return invite_mail_outbox.EmitVerificationTx(ctx, tx, user, syntheticAccount, address, "synthetic-code", time.Minute)
		}},
		{invite_mail_outbox.EventEmailChangeSend, func(ctx context.Context, tx pgx.Tx, user, address string) error {
			return invite_mail_outbox.EmitEmailChangeTx(ctx, tx, user, syntheticAccount, address, "synthetic-code", time.Minute)
		}},
		{invite_mail_outbox.EventEmailChangedSend, func(ctx context.Context, tx pgx.Tx, user, address string) error {
			return invite_mail_outbox.EmitEmailChangedTx(ctx, tx, user, syntheticAccount, address, time.Now())
		}},
	}
	var pending []<-chan error
	var wantedEvents []string
	for _, kind := range kinds {
		pid, done := startRecipientEmit(t, ctx, pool, kind.emit, user, "new@example.invalid")
		waitForRecipientLock(t, ctx, pool, pid, kind.event)
		pending = append(pending, done)
		wantedEvents = append(wantedEvents, kind.event)
	}
	var lastID int64
	require.NoError(t, pool.QueryRow(ctx, `SELECT last_value FROM kaname.invite_mail_outbox_id_seq`).Scan(&lastID))
	require.Equal(t, firstID, lastID, "a blocked producer must wait before the INSERT default advances the sequence")

	// Compare against a committed user in an independent partition while
	// all five kinds above still wait for the first user's transaction.
	neighborCtx, stopNeighbor := context.WithTimeout(ctx, 2*time.Second)
	defer stopNeighbor()
	const neighbor = "user-independent"
	require.NoError(t, pgx.BeginFunc(neighborCtx, pool, func(tx pgx.Tx) error {
		return emitRecovery(neighborCtx, tx, neighbor, "new@example.invalid")
	}))
	_, err = pool.Exec(ctx, `UPDATE kaname.delivery_protocol SET leased=true,pending=false WHERE singleton`)
	require.NoError(t, err)
	queue := invite_mail_outbox.NewDeliveryQueue(pool, 3)
	next, err := queue.Claim(ctx, 30*time.Second, "sender.example.invalid")
	require.NoError(t, err)
	require.NotNil(t, next)
	var partition string
	require.NoError(t, pool.QueryRow(ctx, `SELECT resource_id FROM kaname.invite_mail_outbox WHERE id=$1`, next.ID).Scan(&partition))
	require.Equal(t, neighbor, partition)
	require.NoError(t, queue.Finish(ctx, *next, invite_mail_outbox.DeliveryAccepted, 0))
	next, err = queue.Claim(ctx, 30*time.Second, "sender.example.invalid")
	require.NoError(t, err)
	require.Nil(t, next)

	require.NoError(t, holder.Commit(ctx))
	for _, done := range pending {
		require.NoError(t, <-done)
	}
	next, err = queue.Claim(ctx, 30*time.Second, "sender.example.invalid")
	require.NoError(t, err)
	require.NotNil(t, next)
	require.Equal(t, firstID, next.ID)
	waiting, err := queue.Claim(ctx, 30*time.Second, "sender.example.invalid")
	require.NoError(t, err)
	require.Nil(t, waiting, "a second attempt cannot pass this recipient's leased head")
	require.NoError(t, queue.Finish(ctx, *next, invite_mail_outbox.DeliveryAccepted, 0))

	var events []string
	lastID = firstID
	for range kinds {
		next, err := queue.Claim(ctx, 30*time.Second, "sender.example.invalid")
		require.NoError(t, err)
		require.NotNil(t, next)
		require.Greater(t, next.ID, lastID)
		lastID = next.ID
		events = append(events, next.EventType)
		require.NoError(t, queue.Finish(ctx, *next, invite_mail_outbox.DeliveryAccepted, 0))
	}
	require.ElementsMatch(t, wantedEvents, events)
}

func TestInviteMailEmitCancellationAndRollbackReleaseRecipient(t *testing.T) {
	pool := recipientOrderPool(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	const user, address = "user-cancelled", "recipient@example.invalid"
	holder, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback(ctx) }()
	require.NoError(t, emitInvitation(ctx, holder, user, address))

	waiter, stopWaiter := context.WithCancel(ctx)
	defer stopWaiter()
	pid, abandoned := startRecipientEmit(t, waiter, pool, emitInvitation, user, address)
	waitForRecipientLock(t, ctx, pool, pid, "cancelled invitation")
	lastPID, survivor := startRecipientEmit(t, ctx, pool, emitRecovery, user, address)
	waitForRecipientLock(t, ctx, pool, lastPID, "recovery following cancellation")
	stopWaiter()
	require.ErrorIs(t, <-abandoned, context.Canceled)
	var visible int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.invite_mail_outbox WHERE resource_id=$1`, user).Scan(&visible))
	require.Zero(t, visible)

	require.NoError(t, holder.Rollback(ctx))
	require.NoError(t, <-survivor)
	var events []string
	require.NoError(t, pool.QueryRow(ctx, `SELECT array_agg(event_type ORDER BY id) FROM kaname.invite_mail_outbox WHERE resource_id=$1`, user).Scan(&events))
	require.Equal(t, []string{invite_mail_outbox.EventRecoverySend}, events)
}

func recipientOrderPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig(pgtest.NewDB(t))
	require.NoError(t, err)
	config.MaxConns = 10
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool
}

func startRecipientEmit(t *testing.T, ctx context.Context, pool *pgxpool.Pool, emit recipientEmitter, user, address string) (uint32, <-chan error) {
	t.Helper()
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	pid := tx.Conn().PgConn().PID()
	done := make(chan error, 1)
	go func() {
		err := emit(ctx, tx, user, address)
		if err == nil {
			err = tx.Commit(ctx)
		} else {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer cancel()
			_ = tx.Rollback(cleanup)
		}
		done <- err
	}()
	return pid, done
}

func waitForRecipientLock(t *testing.T, ctx context.Context, pool *pgxpool.Pool, pid uint32, event string) {
	t.Helper()
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity
			WHERE pid=$1 AND wait_event_type='Lock' AND wait_event='advisory')`, int32(pid)).Scan(&waiting)
		return err == nil && waiting
	}, 3*time.Second, 10*time.Millisecond, "%s did not wait at the recipient lock", event)
}
