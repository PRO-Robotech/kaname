// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/audit"
	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

type auditReceiver func(context.Context, audit.Record) error

func (f auditReceiver) Name() string                                        { return "audit-receiver" }
func (f auditReceiver) Ship(ctx context.Context, record audit.Record) error { return f(ctx, record) }

func auditWorker(t *testing.T, r protocolRig, fn auditReceiver) *auditdelivery.Worker {
	t.Helper()
	worker, err := auditdelivery.New(r.runtime, fn, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	return worker
}

func auditFixture(t *testing.T) protocolRig {
	t.Helper()
	r := writerProtocolRig(t)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	// Preserve unrelated bootstrap records but take them out of the due set.
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.audit_outbox SET next_attempt_at=now()+interval '1 day' WHERE sent_at IS NULL`)
	require.NoError(t, err)
	var active bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT leased AND NOT pending FROM kaname.delivery_protocol WHERE singleton`).Scan(&active))
	require.True(t, active, "a fresh installation should not need legacy handoff")
	return r
}

func auditEvent(t *testing.T, r protocolRig, n int) string {
	t.Helper()
	id := fmt.Sprintf("evt_%024d", n)
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload)
        VALUES($1,'iam.user.updated',$2,'{"revision":9007199254740993}')`, id, r.a)
	require.NoError(t, err)
	return id
}

func verifyAuditRecord(t *testing.T, r protocolRig, event audit.Record) {
	t.Helper()
	require.Equal(t, "iam.user.updated", event.EventType)
	require.False(t, event.CreatedAt.IsZero())
	require.Equal(t, map[string]any{"tenant_account_id": r.a, "event_payload": map[string]any{
		"revision": json.Number("9007199254740993"),
	}}, event.Fields)
}

type auditAttemptResult struct {
	moved bool
	err   error
}

func deliverAsync(ctx context.Context, w *auditdelivery.Worker) <-chan auditAttemptResult {
	done := make(chan auditAttemptResult, 1)
	go func() { moved, err := w.DeliverOne(ctx); done <- auditAttemptResult{moved, err} }()
	return done
}

func auditSentCounts(t *testing.T, r protocolRig, ids []string, expected int) {
	t.Helper()
	var sent, attempts, leases int
	require.NoError(t, r.admin.QueryRow(r.ctx, `
        SELECT count(*) FILTER (WHERE status='sent' AND sent_at IS NOT NULL AND last_error IS NULL),
            coalesce(sum(attempts),0),count(d.event_id)
        FROM kaname.audit_outbox a LEFT JOIN kaname.audit_delivery d ON d.event_id=a.id
        WHERE a.id=ANY($1)`, ids).Scan(&sent, &attempts, &leases))
	require.Equal(t, expected, sent)
	require.Equal(t, expected, attempts)
	require.Zero(t, leases)
}

func TestLeasedAuditReleasesPoolAndDistributesEvents(t *testing.T) {
	r := auditFixture(t)
	ids := []string{}
	for i := 1; i <= 4; i++ {
		ids = append(ids, auditEvent(t, r, i))
	}
	entered := make(chan audit.Record, 3)
	release := make(chan struct{})
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	pool := []protocolRig{}
	results := []<-chan auditAttemptResult{}
	for range 3 {
		seat := identityLifecycleSingle(t, r)
		pool = append(pool, seat)
		results = append(results, deliverAsync(ctx, auditWorker(t, seat, func(ctx context.Context, ev audit.Record) error {
			entered <- ev
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})))
	}
	var seen []string
	for range 3 {
		select {
		case ev := <-entered:
			verifyAuditRecord(t, r, ev)
			seen = append(seen, ev.ID)
		case <-ctx.Done():
			for _, ch := range results {
				select {
				case res := <-ch:
					t.Logf("early result: %v", res.err)
				default:
				}
			}
			t.Fatal("not all three workers reached the receiver")
		}
	}
	require.ElementsMatch(t, ids[:3], seen)
	for _, seat := range pool {
		require.Zero(t, seat.runtime.Stat().AcquiredConns())
		_, err := seat.runtime.Exec(ctx, `SELECT 1`)
		require.NoError(t, err)
	}
	// Unrelated progress and a maintenance pause must both complete while all
	// first three handlers are blocked outside PostgreSQL.
	fourth := auditWorker(t, r, func(_ context.Context, ev audit.Record) error {
		require.Equal(t, ids[3], ev.ID)
		return nil
	})
	moved, err := fourth.DeliverOne(ctx)
	require.NoError(t, err)
	require.True(t, moved)
	_, err = r.admin.Exec(ctx, `UPDATE kaname.delivery_protocol SET leased=false`)
	require.NoError(t, err)
	fifth := auditEvent(t, r, 5)
	moved, err = fourth.DeliverOne(ctx)
	require.NoError(t, err)
	require.False(t, moved)
	close(release)
	for _, res := range results {
		report := <-res
		require.NoError(t, report.err)
		require.True(t, report.moved)
	}
	auditSentCounts(t, r, ids, 4)
	auditSentCounts(t, r, []string{fifth}, 0)
	_, err = r.admin.Exec(ctx, `UPDATE kaname.delivery_protocol SET leased=true`)
	require.NoError(t, err)
	ctxRun, stop := context.WithCancel(ctx)
	defer stop()
	worker := auditWorker(t, r, func(_ context.Context, ev audit.Record) error {
		if ev.ID != fifth {
			return errors.New("unexpected event after delivery resumed")
		}
		return nil
	})
	runDone := make(chan error, 1)
	go func() { runDone <- worker.Run(ctxRun) }()
	require.Eventually(t, func() bool {
		var sent bool
		err := r.admin.QueryRow(ctx, `SELECT status='sent' FROM kaname.audit_outbox WHERE id=$1`, fifth).Scan(&sent)
		return err == nil && sent
	}, 3*time.Second, 20*time.Millisecond)
	stop()
	require.NoError(t, <-runDone)
	auditSentCounts(t, r, append(ids, fifth), 5)
}

func TestLeasedAuditRejectsStaleResultsAndReplaysByEventID(t *testing.T) {
	r := auditFixture(t)
	for index, scenario := range []string{"stale-success", "stale-failure", "expired", "generation", "token", "cancelled", "lost-reply"} {
		t.Run(scenario, func(t *testing.T) {
			id := auditEvent(t, r, 100+index)
			accepted := map[string]audit.Record{}
			calls := 0
			receive := func(ev audit.Record) {
				verifyAuditRecord(t, r, ev)
				require.Equal(t, id, ev.ID)
				if prior, ok := accepted[id]; ok {
					require.Equal(t, prior, ev)
				}
				accepted[id] = ev
				calls++
			}
			second := auditWorker(t, identityLifecycleSingle(t, r), func(_ context.Context, ev audit.Record) error {
				receive(ev)
				return nil
			})
			expire := func() {
				tag, err := r.admin.Exec(r.ctx, `UPDATE kaname.audit_delivery SET lease_until=clock_timestamp()-interval '1 second' WHERE event_id=$1`, id)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			}
			ctx, cancel := context.WithCancel(r.ctx)
			defer cancel()
			first := auditWorker(t, identityLifecycleSingle(t, r), func(_ context.Context, ev audit.Record) error {
				receive(ev)
				moved, err := second.DeliverOne(r.ctx)
				require.NoError(t, err)
				require.False(t, moved)
				switch scenario {
				case "token":
					_, err = r.admin.Exec(r.ctx, `UPDATE kaname.audit_delivery SET lease_token=gen_random_uuid() WHERE event_id=$1`, id)
					require.NoError(t, err)
				case "generation":
					_, err = r.admin.Exec(r.ctx, `UPDATE kaname.delivery_protocol SET generation=gen_random_uuid()`)
					require.NoError(t, err)
				case "cancelled":
					cancel()
				case "lost-reply":
					return errors.New("sensitive transport failure")
				default:
					expire()
					if scenario != "expired" {
						moved, err = second.DeliverOne(r.ctx)
						require.NoError(t, err)
						require.True(t, moved)
						if scenario == "stale-failure" {
							return errors.New("late refusal")
						}
					}
				}
				return nil
			})
			moved, err := first.DeliverOne(ctx)
			switch scenario {
			case "cancelled":
				require.ErrorIs(t, err, context.Canceled)
				require.False(t, moved)
			case "lost-reply":
				require.NoError(t, err)
				require.True(t, moved)
				tag, err := r.admin.Exec(r.ctx, `UPDATE kaname.audit_outbox SET next_attempt_at=clock_timestamp()
                  WHERE id=$1 AND status='pending' AND attempts=1 AND last_error='audit delivery not confirmed'`, id)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			default:
				require.ErrorIs(t, err, auditdelivery.ErrClaimLost)
				require.False(t, moved)
			}
			if scenario == "cancelled" || scenario == "generation" || scenario == "token" {
				expire()
			}
			if calls == 1 {
				moved, err = second.DeliverOne(r.ctx)
				require.NoError(t, err)
				require.True(t, moved)
			}
			require.Len(t, accepted, 1)
			require.Equal(t, 2, calls)
			moved, err = second.DeliverOne(r.ctx)
			require.NoError(t, err)
			require.False(t, moved)
			if scenario == "lost-reply" {
				var valid bool
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT status='sent' AND attempts=2 AND last_error IS NULL
                     AND NOT EXISTS (SELECT FROM kaname.audit_delivery WHERE event_id=$1)
                     FROM kaname.audit_outbox WHERE id=$1`, id).Scan(&valid))
				require.True(t, valid)
			} else {
				auditSentCounts(t, r, []string{id}, 1)
			}
		})
	}
}

func TestLeasedAuditRetryIsolationAndAtomicRollback(t *testing.T) {
	r := auditFixture(t)
	poison, healthy := auditEvent(t, r, 201), auditEvent(t, r, 202)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer attestationLocksetRollback(tx)
	markDeliveryFenceGeneration(t, r.ctx, tx)
	_, err = tx.Exec(r.ctx, `UPDATE kaname.audit_outbox SET attempts=17 WHERE id=$1`, poison)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	worker := auditWorker(t, r, func(_ context.Context, ev audit.Record) error {
		if ev.ID == poison {
			return errors.New("sensitive transport detail")
		}
		require.Equal(t, healthy, ev.ID)
		return nil
	})
	for range 2 {
		moved, err := worker.DeliverOne(r.ctx)
		require.NoError(t, err)
		require.True(t, moved)
	}
	auditSentCounts(t, r, []string{healthy}, 1)
	var queued bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT status='pending' AND attempts=18
        AND next_attempt_at BETWEEN now()+interval '290 seconds' AND now()+interval '300 seconds'
        AND last_error='audit delivery not confirmed' FROM kaname.audit_outbox WHERE id=$1`, poison).Scan(&queued))
	require.True(t, queued)
	aborted := auditEvent(t, r, 203)
	_, err = r.admin.Exec(r.ctx, `
        CREATE FUNCTION kaname.probe_late_audit_rollback() RETURNS trigger LANGUAGE plpgsql AS $body$
        BEGIN RAISE EXCEPTION 'deliberate late audit abort' USING ERRCODE='P1001'; END
        $body$;
        CREATE TRIGGER late_audit_abort BEFORE DELETE ON kaname.audit_delivery FOR EACH ROW
        EXECUTE FUNCTION kaname.probe_late_audit_rollback();`)
	require.NoError(t, err)
	ack := auditWorker(t, r, func(_ context.Context, ev audit.Record) error {
		require.Equal(t, aborted, ev.ID)
		return nil
	})
	moved, err := ack.DeliverOne(r.ctx)
	require.False(t, moved)
	var pgerr *pgconn.PgError
	require.ErrorAs(t, err, &pgerr)
	require.Equal(t, "P1001", pgerr.Code)
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT a.status='pending' AND attempts=0 AND a.sent_at IS NULL AND d.event_id IS NOT NULL
        FROM kaname.audit_outbox a LEFT JOIN kaname.audit_delivery d ON d.event_id=a.id WHERE a.id=$1`, aborted).Scan(&queued))
	require.True(t, queued)
	_, err = r.admin.Exec(r.ctx, `DROP TRIGGER late_audit_abort ON kaname.audit_delivery;
        UPDATE kaname.audit_delivery SET lease_until=now()-interval '1 second'`)
	require.NoError(t, err)
	moved, err = ack.DeliverOne(r.ctx)
	require.NoError(t, err)
	require.True(t, moved)
	auditSentCounts(t, r, []string{aborted}, 1)
}

func TestLeasedAuditRollbackProtectsOutstandingAttempts(t *testing.T) {
	t.Run("historic-mail-220000", testHistoricalMailDeliveryRollback)
	t.Run("historic-audit-230000", testHistoricalAuditDeliveryRollback)
	t.Run("current-fence", testCurrentAuditDeliveryRollback)
}

func testCurrentAuditDeliveryRollback(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_delivery_fence.sql")
	pre := migrationStage{source: stage.source, version: previous}
	r := writerProtocolRig(t, pre)
	roleActorFiniteLogin(t, r)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	provider := historicalMigrationProvider(t, r, pre)
	restoreStagedMigrationAtCleanup(t, provider, stage.version)
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.audit_outbox SET next_attempt_at=now()+interval '1 day' WHERE sent_at IS NULL`)
	require.NoError(t, err)
	id := auditEvent(t, r, 301)
	deliveries := 0
	worker := auditWorker(t, r, func(_ context.Context, ev audit.Record) error {
		verifyAuditRecord(t, r, ev)
		require.Equal(t, id, ev.ID)
		deliveries++
		_, err := provider.Down(r.ctx)
		require.ErrorContains(t, err, "resolve outstanding audit attempts before rollback")
		return nil
	})
	moved, err := worker.DeliverOne(r.ctx)
	requireAccessDefinitionSQLState(t, err, "42883") // current workers require the fence before shipping
	require.False(t, moved)
	require.Zero(t, deliveries)
	_, err = provider.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	moved, err = worker.DeliverOne(r.ctx)
	require.NoError(t, err)
	require.True(t, moved)
	require.Equal(t, 1, deliveries)
	auditSentCounts(t, r, []string{id}, 1)
	before := deliveryProtocolRead(t, r.ctx, r.admin)
	require.True(t, before.leased)
	for _, order := range [][2]string{{"audit_outbox", "invite_mail_outbox"}, {"invite_mail_outbox", "audit_outbox"}} {
		t.Run("busy-"+order[0], func(t *testing.T) {
			tx, err := r.admin.Begin(r.ctx)
			require.NoError(t, err)
			defer tx.Rollback(context.Background())
			_, err = tx.Exec(r.ctx, "LOCK TABLE kaname."+order[0]+" IN ROW EXCLUSIVE MODE")
			require.NoError(t, err)
			_, err = provider.Down(r.ctx)
			requireAccessDefinitionSQLState(t, err, "55P03")
			_, err = tx.Exec(r.ctx, "LOCK TABLE kaname."+order[1]+" IN ROW EXCLUSIVE MODE NOWAIT")
			require.NoError(t, err, "rollback must leave the writer free to append its second effect")
			require.NoError(t, tx.Commit(r.ctx))
			require.Equal(t, before, deliveryProtocolRead(t, r.ctx, r.admin))
		})
	}
	var mail int64
	require.NoError(t, r.admin.QueryRow(r.ctx, `INSERT INTO kaname.invite_mail_outbox(event_type,resource_id,payload)
        VALUES('mail.invite.send','rollback-probe',
          '{"to":"rollback-probe@example.invalid","user_id":"rollback-probe","account_id":"account"}') RETURNING id`).Scan(&mail))
	queue := invite_mail_outbox.NewDeliveryQueue(r.runtime, 3)
	claim, err := queue.Claim(r.ctx, 30*time.Second, "sender.example.invalid")
	require.NoError(t, err)
	require.NotNil(t, claim)
	require.Equal(t, mail, claim.ID)
	_, err = provider.DownTo(r.ctx, 20261226215000)
	require.ErrorContains(t, err, "resolve pending mail delivery stamps before rollback")
	require.Equal(t, before, deliveryProtocolRead(t, r.ctx, r.admin))
	auditSentCounts(t, r, []string{id}, 1)
	require.NoError(t, queue.Finish(r.ctx, *claim, invite_mail_outbox.DeliveryAccepted, 0))
	_, err = provider.Down(r.ctx)
	require.NoError(t, err)
	paused := deliveryProtocolRead(t, r.ctx, r.admin)
	require.False(t, paused.pending)
	require.False(t, paused.leased)
	require.NotEqual(t, before.generation, paused.generation)
	_, err = provider.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	var restored testDeliveryProtocolState
	require.Error(t, restored.scan(r.admin.QueryRow(r.ctx, testDeliveryProtocolActivate, before.generation)))
	require.Error(t, restored.scan(r.admin.QueryRow(r.ctx, testDeliveryProtocolActivate, paused.generation)))
	require.Equal(t, paused, deliveryProtocolRead(t, r.ctx, r.admin))
	// A migration owner must explicitly request another handoff.
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.delivery_protocol SET pending=true WHERE singleton`)
	require.NoError(t, err)
	require.NoError(t, restored.scan(r.admin.QueryRow(r.ctx, testDeliveryProtocolActivate, paused.generation)))
	require.True(t, restored.leased)
	moved, err = worker.DeliverOne(r.ctx)
	require.NoError(t, err)
	require.False(t, moved)
	require.Equal(t, 1, deliveries)
	auditSentCounts(t, r, []string{id}, 1)
}
