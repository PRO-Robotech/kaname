// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/audit"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestLeasedAuditClaimContinuesAfterStaleSnapshot(t *testing.T) {
	r := auditFixture(t)
	first, busy, next := auditEvent(t, r, 411), auditEvent(t, r, 412), auditEvent(t, r, 413)
	late, latePID := deliverySnapshotSeat(t, r, "audit_outbox")
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	oldSnapshot := holdDeliverySnapshot(t, ctx, r.admin, 1)
	defer attestationLocksetRollback(oldSnapshot)
	newSnapshot := holdDeliverySnapshot(t, ctx, r.admin, 2)
	defer attestationLocksetRollback(newSnapshot)
	holder, err := r.admin.Begin(ctx)
	require.NoError(t, err)
	defer attestationLocksetRollback(holder)
	_, err = holder.Exec(ctx, `SELECT 1 FROM kaname.audit_outbox WHERE id=$1 FOR UPDATE`, busy)
	require.NoError(t, err)

	received := make(chan string, 1)
	done := deliverAsync(ctx, auditWorker(t, late, func(_ context.Context, ev audit.Record) error {
		received <- ev.ID
		return nil
	}))
	waitDeliverySnapshot(t, ctx, r.admin, latePID, oldSnapshot)
	winner := auditWorker(t, r, func(_ context.Context, ev audit.Record) error {
		require.Equal(t, first, ev.ID)
		// The first claim has committed while the contender still has a
		// selection snapshot in which the lease does not exist.
		require.NoError(t, oldSnapshot.Commit(ctx))
		var early *auditAttemptResult
		require.Eventually(t, func() bool {
			select {
			case result := <-done:
				early = &result
				return true
			default:
				return deliverySnapshotBlocked(ctx, r.admin, latePID, newSnapshot)
			}
		}, 3*time.Second, 10*time.Millisecond)
		require.Nil(t, early, "claim stopped before reaching the next eligible event")
		return nil
	})
	moved, err := winner.DeliverOne(ctx)
	require.NoError(t, err, "the winning delivery must be able to acknowledge while the contender selects again")
	require.True(t, moved)
	auditSentCounts(t, r, []string{first}, 1)
	require.NoError(t, newSnapshot.Commit(ctx))
	select {
	case result := <-done:
		require.NoError(t, result.err)
		require.True(t, result.moved)
	case <-ctx.Done():
		t.Fatal("the contender did not complete")
	}
	require.Len(t, received, 1)
	require.Equal(t, next, <-received, "an unrelated lock between the two events must be skipped")
	auditSentCounts(t, r, []string{next}, 1)
	auditSentCounts(t, r, []string{busy}, 0)
	require.NoError(t, holder.Rollback(ctx))
	moved, err = auditWorker(t, r, func(_ context.Context, ev audit.Record) error {
		require.Equal(t, busy, ev.ID)
		return nil
	}).DeliverOne(ctx)
	require.NoError(t, err)
	require.True(t, moved)
	auditSentCounts(t, r, []string{busy}, 1)
}

func TestLeasedInviteMailClaimContinuesAfterStaleSnapshot(t *testing.T) {
	r := auditFixture(t)
	first := seedDeliverySnapshotMail(t, r, "stale-snapshot-recipient")
	successor := seedDeliverySnapshotMail(t, r, "stale-snapshot-recipient")
	neighbor := seedDeliverySnapshotMail(t, r, "stale-snapshot-neighbor")
	late, latePID := deliverySnapshotSeat(t, r, "invite_mail_outbox")
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	oldSnapshot := holdDeliverySnapshot(t, ctx, r.admin, 1)
	defer attestationLocksetRollback(oldSnapshot)
	const domain = "sender.example.invalid"
	winnerQueue := invite_mail_outbox.NewDeliveryQueue(r.runtime, 3)
	lateQueue := invite_mail_outbox.NewDeliveryQueue(late.runtime, 3)
	type result struct {
		claim *invite_mail_outbox.DeliveryClaim
		err   error
	}
	done := make(chan result, 1)
	go func() {
		claim, err := lateQueue.Claim(ctx, 30*time.Second, domain)
		done <- result{claim, err}
	}()
	waitDeliverySnapshot(t, ctx, r.admin, latePID, oldSnapshot)
	winner, err := winnerQueue.Claim(ctx, 30*time.Second, domain)
	require.NoError(t, err)
	require.NotNil(t, winner)
	require.Equal(t, first, winner.ID)
	require.NoError(t, oldSnapshot.Commit(ctx))
	select {
	case response := <-done:
		require.NoError(t, response.err)
		require.NotNil(t, response.claim, "a lease won by a peer does not exhaust the queue")
		require.Equal(t, neighbor, response.claim.ID, "an independent recipient must progress before the leased head's successor")
		require.NoError(t, lateQueue.Finish(ctx, *response.claim, invite_mail_outbox.DeliveryAccepted, 0))
	case <-ctx.Done():
		t.Fatal("no claim returned after the snapshot barrier was released")
	}
	var token, stamp string
	var attempts int
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT d.lease_token::text,d.message_key::text,m.attempt_count
		FROM kaname.invite_mail_delivery d JOIN kaname.invite_mail_outbox m ON m.id=d.mail_id WHERE m.id=$1`, first).
		Scan(&token, &stamp, &attempts))
	require.Equal(t, winner.Token, token)
	require.Equal(t, winner.MessageKey, stamp)
	require.Equal(t, 1, attempts)
	claim, err := lateQueue.Claim(ctx, 30*time.Second, domain)
	require.NoError(t, err)
	require.Nil(t, claim, "the old lease still owns its recipient's FIFO head")
	require.NoError(t, winnerQueue.Finish(ctx, *winner, invite_mail_outbox.DeliveryAccepted, 0))
	claim, err = lateQueue.Claim(ctx, 30*time.Second, domain)
	require.NoError(t, err)
	require.NotNil(t, claim)
	require.Equal(t, successor, claim.ID)
	require.NoError(t, lateQueue.Finish(ctx, *claim, invite_mail_outbox.DeliveryAccepted, 0))
}

func seedDeliverySnapshotMail(t *testing.T, r protocolRig, recipient string) int64 {
	t.Helper()
	var id int64
	require.NoError(t, r.admin.QueryRow(r.ctx, `INSERT INTO kaname.invite_mail_outbox(event_type,resource_id,payload)
		VALUES('mail.invite.send',$1,jsonb_build_object('to','probe@example.invalid','user_id',$1::text,'account_id',$2::text))
		RETURNING id`, recipient, r.a).Scan(&id))
	return id
}

// The policy only pauses the selected real runtime LOGIN, once per statement,
// after PostgreSQL has taken its statement snapshot and before locking a source
// row. The sequence counts selections even when an attempt transaction rolls back.
func deliverySnapshotSeat(t *testing.T, r protocolRig, table string) (protocolRig, int32) {
	t.Helper()
	_, err := r.admin.Exec(r.ctx, `
		CREATE SEQUENCE kaname.test_delivery_snapshot_queries;
		CREATE FUNCTION kaname.test_delivery_snapshot_wait() RETURNS boolean LANGUAGE plpgsql AS $body$
		BEGIN
			IF current_setting('application_name')='test-delivery-snapshot'
				AND current_setting('test.delivery_snapshot',true) IS DISTINCT FROM statement_timestamp()::text THEN
				PERFORM set_config('test.delivery_snapshot',statement_timestamp()::text,false);
				PERFORM pg_advisory_xact_lock(1282,nextval('kaname.test_delivery_snapshot_queries')::integer);
			END IF;
			RETURN true;
		END $body$;`)
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `GRANT USAGE ON SEQUENCE kaname.test_delivery_snapshot_queries TO `+pgx.Identifier{r.role}.Sanitize())
	require.NoError(t, err)
	qualified := pgx.Identifier{"kaname", table}.Sanitize()
	_, err = r.admin.Exec(r.ctx, `ALTER TABLE `+qualified+` ENABLE ROW LEVEL SECURITY;
		CREATE POLICY test_delivery_snapshot ON `+qualified+` USING (kaname.test_delivery_snapshot_wait()) WITH CHECK (true)`)
	require.NoError(t, err)
	cfg := r.runtime.Config()
	cfg.MaxConns = 1
	cfg.ConnConfig.RuntimeParams["application_name"] = "test-delivery-snapshot"
	r.runtime, err = pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(r.runtime.Close)
	var pid int32
	var login, role string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT pg_backend_pid(),session_user,current_user`).Scan(&pid, &login, &role))
	require.Equal(t, r.role, login)
	require.Equal(t, r.role, role)
	return r, pid
}

func holdDeliverySnapshot(t *testing.T, ctx context.Context, pool *pgxpool.Pool, step int32) pgx.Tx {
	t.Helper()
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(1282,$1)`, step)
	if err != nil {
		attestationLocksetRollback(tx)
		require.NoError(t, err)
	}
	return tx
}

func waitDeliverySnapshot(t *testing.T, ctx context.Context, pool *pgxpool.Pool, pid int32, holder pgx.Tx) {
	t.Helper()
	require.Eventually(t, func() bool {
		return deliverySnapshotBlocked(ctx, pool, pid, holder)
	}, 3*time.Second, 10*time.Millisecond, "the contender did not take its statement snapshot at the barrier")
}

func deliverySnapshotBlocked(ctx context.Context, pool *pgxpool.Pool, pid int32, holder pgx.Tx) bool {
	var blocked bool
	err := pool.QueryRow(ctx, `SELECT $2=ANY(pg_blocking_pids($1))`, pid, int32(holder.Conn().PgConn().PID())).Scan(&blocked)
	return err == nil && blocked
}
