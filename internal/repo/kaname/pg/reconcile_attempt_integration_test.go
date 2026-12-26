// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

func TestReconcileAttemptsRecoverWithoutNotify(t *testing.T) {
	r := writerProtocolRig(t)
	group := stageSeedGroups(t, r, r.a, 1, "blue")[0]
	binding := stageBinding(t, r, r.a, true)
	var event int64
	require.NoError(t, r.admin.QueryRow(r.ctx, `INSERT INTO kaname.resource_reconcile_outbox
	    (object_type,object_id,event_type) VALUES ('iam.group',$1,'mirror.upsert') RETURNING id`, group).Scan(&event))
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	participant, err := kanamepg.NewGroupMembershipParticipant(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	objects, err := participant.NewGroupObjectReconciler(nil)
	require.NoError(t, err)
	engine := bindingStageEngine(t, r, nil)
	require.NoError(t, engine.WithGroupObjectReconciler(objects))
	adapter := kanamepg.NewReconcileAdapter(r.runtime, rolePolicyCatalog(t, r))
	// No LISTEN connection and no full census. Only the poll fallback can
	// acknowledge this event on an idle worker.
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	done := make(chan error, 1)
	worker := seed.NewReconcileWorker(engine, adapter, seed.ReconcileWorkerConfig{
		Work: kanamepg.NewBindingWorkQueue(r.runtime, "poller"), InitialSweepViaConvergence: true,
		DrainInterval: 20 * time.Millisecond, SweepInterval: time.Hour,
	})
	go func() { done <- worker.Run(ctx) }()
	t.Cleanup(func() { cancel(); assertWorkerStopped(t, done) })
	require.Eventually(t, func() bool {
		var sent bool
		return r.admin.QueryRow(ctx, `SELECT sent_at IS NOT NULL AND attempt_count=0 AND
		    NOT EXISTS(SELECT FROM kaname.resource_reconcile_attempt WHERE event_id=$1)
		    FROM kaname.resource_reconcile_outbox WHERE id=$1`, event).Scan(&sent) == nil && sent
	}, 10*time.Second, 25*time.Millisecond)
	require.Equal(t, 1, stageCount(t, r, binding))
}

func TestReconcileAttemptEmptyObjectReceipt(t *testing.T) {
	f := newResourcePublicFixtureWithRegistrationGrant(t, 1)
	r := f.r
	ctx := r.ctx
	const id = "empty-resource-attempt"
	_, err := r.admin.Exec(ctx, `UPDATE kaname.resource_reconcile_outbox SET sent_at=clock_timestamp() WHERE sent_at IS NULL`)
	require.NoError(t, err)
	insert := func() int64 {
		t.Helper()
		var event int64
		require.NoError(t, r.admin.QueryRow(ctx, `INSERT INTO kaname.resource_reconcile_outbox
			(object_type,object_id,event_type) VALUES ('vpc.network',$1,'mirror.upsert') RETURNING id`, id).Scan(&event))
		return event
	}
	first := insert()
	a := kanamepg.NewBindingWorkQueue(r.runtime, "before")
	b := kanamepg.NewBindingWorkQueue(r.runtime, "after")
	claim, err := a.ClaimReconcileAttempt(ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, first, claim.Event.ID)
	expire := func() {
		t.Helper()
		_, err := r.admin.Exec(ctx, `UPDATE kaname.resource_reconcile_attempt SET lease_until=clock_timestamp()-interval '1 second' WHERE event_id=$1`, first)
		require.NoError(t, err)
	}
	expire()
	owner, err := b.ClaimReconcileAttempt(ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, first, owner.Event.ID)
	apply := func(c seed.ReconcileAttempt) error {
		return f.engine.ReconcileObject(seed.WithReconcileAttempt(ctx, c), c.Event.ObjectType, c.Event.ObjectID)
	}
	require.ErrorIs(t, apply(claim), seed.ErrReconcileAttemptLost)
	require.NoError(t, apply(owner))
	// The earlier receipt and its eventual ACK must not cover the next
	// notification, even for the very same absent coordinate.
	next := insert()
	expire()
	recovered, err := a.ClaimReconcileAttempt(ctx, time.Minute)
	require.NoError(t, err)
	require.True(t, recovered.ObjectApplied)
	require.Equal(t, first, recovered.Event.ID)
	_, err = a.FinishReconcileAttempt(ctx, recovered, nil, false)
	require.NoError(t, err)
	var pending bool
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT sent_at IS NULL FROM kaname.resource_reconcile_outbox WHERE id=$1`, next).Scan(&pending))
	require.True(t, pending)
	adapter := kanamepg.NewReconcileAdapter(r.runtime, rolePolicyCatalog(t, r))
	worker := seed.NewReconcileWorker(f.engine, adapter, seed.ReconcileWorkerConfig{
		Work: b, InitialSweepViaConvergence: true, DrainInterval: 20 * time.Millisecond, SweepInterval: time.Hour,
	})
	run, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- worker.Run(run) }()
	t.Cleanup(func() { cancel(); assertWorkerStopped(t, done) })
	require.Eventually(t, func() bool {
		var sent bool
		return r.admin.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(sent_at IS NOT NULL AND attempt_count=0)
			AND NOT EXISTS(SELECT FROM kaname.resource_reconcile_attempt WHERE event_id IN ($1,$2))
			FROM kaname.resource_reconcile_outbox WHERE id IN ($1,$2)`, first, next).Scan(&sent) == nil && sent
	}, 10*time.Second, 25*time.Millisecond)
}

func TestReconcileAttemptsShareAndRecover(t *testing.T) {
	r := writerProtocolRig(t)
	ctx := r.ctx
	group := stageSeedGroups(t, r, r.a, 1, "blue")[0]
	binding := stageBinding(t, r, r.a, true)
	// Keep only notifications produced for this test in the isolated fixture.
	_, err := r.admin.Exec(ctx, `UPDATE kaname.resource_reconcile_outbox SET sent_at=now() WHERE sent_at IS NULL`)
	require.NoError(t, err)
	var firstID int64
	require.NoError(t, r.admin.QueryRow(ctx, `INSERT INTO kaname.resource_reconcile_outbox (object_type,object_id,event_type)
        VALUES ('iam.group',$1,'mirror.upsert') RETURNING id`, group).Scan(&firstID))
	secondID := putReconcileEvent(t, ctx, r.admin, "busy", nil, 0)
	thirdID := putReconcileEvent(t, ctx, r.admin, "poison", nil, reconcile_outbox.MaxAttempts-1)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(ctx, r.bundle))
	p, err := kanamepg.NewGroupMembershipParticipant(ctx, r.repo, r.bundle)
	require.NoError(t, err)
	engine, adapter := groupLifecycleEngine(t, r, p)
	a := kanamepg.NewBindingWorkQueue(r.runtime, "first")
	b := kanamepg.NewBindingWorkQueue(r.runtime, "second")
	c := kanamepg.NewBindingWorkQueue(r.runtime, "third")
	claim := func(q *kanamepg.BindingWorkQueue) seed.ReconcileAttempt {
		t.Helper()
		x, err := q.ClaimReconcileAttempt(ctx, time.Minute)
		require.NoError(t, err)
		return x
	}
	first, second, third := claim(a), claim(b), claim(c)
	require.Equal(t, firstID, first.Event.ID)
	require.Equal(t, secondID, second.Event.ID)
	require.Equal(t, thirdID, third.Event.ID)
	require.Empty(t, claim(b).Token)
	legacy, err := adapter.ClaimReconcileEvents(ctx, 64)
	require.NoError(t, err)
	require.Empty(t, legacy)
	require.ErrorContains(t, adapter.MarkReconcileEventSent(ctx, firstID), "55P03")
	require.ErrorContains(t, adapter.DeferReconcileEvent(ctx, firstID), "55P03")
	owned, err := a.RenewReconcileAttempt(ctx, first, time.Minute)
	require.NoError(t, err)
	require.True(t, owned)
	// Deferral leaves attempts intact. Poisoning a different event cannot
	// prevent takeover of the first event.
	attempts, err := b.FinishReconcileAttempt(ctx, second, errors.New("pending"), true)
	require.NoError(t, err)
	require.Zero(t, attempts)
	attempts, err = c.FinishReconcileAttempt(ctx, third, errors.New("permanent"), false)
	require.NoError(t, err)
	require.Equal(t, reconcile_outbox.MaxAttempts, attempts)
	expire := func() {
		t.Helper()
		_, err := r.admin.Exec(ctx, `UPDATE kaname.resource_reconcile_attempt SET lease_until=clock_timestamp()-interval '1 second' WHERE event_id=$1`, firstID)
		require.NoError(t, err)
	}
	expire()
	replacement := claim(b)
	require.Equal(t, first.Event, replacement.Event)
	require.NotEqual(t, first.Token, replacement.Token)
	require.False(t, replacement.ObjectApplied)
	owned, err = a.RenewReconcileAttempt(ctx, first, time.Minute)
	require.NoError(t, err)
	require.False(t, owned)
	for _, finish := range []struct {
		err        error
		deferEvent bool
	}{{nil, false}, {errors.New("late"), false}, {errors.New("late"), true}} {
		_, err = a.FinishReconcileAttempt(ctx, first, finish.err, finish.deferEvent)
		require.ErrorIs(t, err, seed.ErrReconcileAttemptLost)
	}
	apply := func(a seed.ReconcileAttempt) error {
		return engine.ReconcileObject(seed.WithReconcileAttempt(ctx, a), a.Event.ObjectType, a.Event.ObjectID)
	}
	require.ErrorIs(t, apply(first), seed.ErrReconcileAttemptLost)
	require.Zero(t, stageCount(t, r, binding))
	require.NoError(t, apply(replacement))
	require.Equal(t, 1, stageCount(t, r, binding))
	// Lost connection after apply and before ACK. Reuse the exact receipt.
	expire()
	recovered := claim(c)
	require.Equal(t, first.Event, recovered.Event)
	require.True(t, recovered.ObjectApplied)
	require.ErrorIs(t, apply(replacement), seed.ErrReconcileAttemptLost)
	attempts, err = c.FinishReconcileAttempt(ctx, recovered, errors.New("lost COMMIT reply"), false)
	require.NoError(t, err)
	require.Zero(t, attempts)
	var delivered, pending, poison int
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT
        count(*) FILTER(WHERE id=$1 AND sent_at IS NOT NULL AND attempt_count=0),
        count(*) FILTER(WHERE id=$2 AND sent_at IS NULL AND attempt_count=0),
        count(*) FILTER(WHERE id=$3 AND sent_at IS NULL AND attempt_count=$4)
        FROM kaname.resource_reconcile_outbox`, firstID, secondID, thirdID, reconcile_outbox.MaxAttempts).Scan(&delivered, &pending, &poison))
	require.Equal(t, []int{1, 1, 1}, []int{delivered, pending, poison})
	require.Equal(t, 1, stageCount(t, r, binding))
}

func TestExpiryAttemptsShareAndFenceWithdrawal(t *testing.T) {
	for _, mode := range []string{"staged", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			r := writerProtocolRig(t)
			ctx := r.ctx
			x, y := stageBinding(t, r, r.a, true), stageBinding(t, r, r.b, true)
			for _, binding := range []domain.AccessBindingID{x, y} {
				(&ledgerProbe{pool: r.admin, bid: binding}).expireInPast(t)
			}
			var engine interface {
				ExpireBinding(context.Context, domain.AccessBindingID) error
			}
			if mode == "staged" {
				require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(ctx, r.bundle))
				engine = bindingStageEngine(t, r, nil)
			} else {
				engine, _ = newReconciler(r.runtime)
			}
			a := kanamepg.NewBindingWorkQueue(r.runtime, "first")
			b := kanamepg.NewBindingWorkQueue(r.runtime, "second")
			claim := func(q *kanamepg.BindingWorkQueue) seed.ReconcileAttempt {
				t.Helper()
				result, err := q.ClaimExpiryAttempt(ctx, time.Minute)
				require.NoError(t, err)
				return result
			}
			first, second := claim(a), claim(b)
			require.ElementsMatch(t, []domain.AccessBindingID{x, y}, []domain.AccessBindingID{first.Expiry, second.Expiry})
			require.Empty(t, claim(b).Token)
			_, err := r.admin.Exec(ctx, `UPDATE kaname.binding_expiry_attempt SET lease_until=clock_timestamp()-interval '1 second' WHERE binding_id=$1`, first.Expiry)
			require.NoError(t, err)
			replacement := claim(b)
			require.Equal(t, first.Expiry, replacement.Expiry)
			require.NotEqual(t, first.Token, replacement.Token)
			apply := func(a seed.ReconcileAttempt) error {
				return engine.ExpireBinding(seed.WithReconcileAttempt(ctx, a), a.Expiry)
			}
			require.ErrorIs(t, apply(first), seed.ErrReconcileAttemptLost)
			require.Equal(t, "ACTIVE", bindingStatus(t, ctx, r.admin, first.Expiry))
			require.Empty(t, revokedAuditRows(t, ctx, r.admin, first.Expiry))
			_, err = a.FinishReconcileAttempt(ctx, first, errors.New("late"), false)
			require.ErrorIs(t, err, seed.ErrReconcileAttemptLost)
			for _, job := range []seed.ReconcileAttempt{second, replacement} {
				require.NoError(t, apply(job))
				count, err := b.FinishReconcileAttempt(ctx, job, errors.New("lost COMMIT reply"), false)
				require.NoError(t, err)
				require.Zero(t, count)
				require.Equal(t, "REVOKED", bindingStatus(t, ctx, r.admin, job.Expiry))
				require.Len(t, revokedAuditRows(t, ctx, r.admin, job.Expiry), 1)
			}
			require.Empty(t, claim(a).Token)
		})
	}
}

func TestReconcileAttemptsMigrationRoundTrip(t *testing.T) {
	const version = 20261226090000
	ctx, admin, _ := authorityTestDB(t, migrationStage{source: migrations.FS, version: version})
	db := stdlib.OpenDB(*admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, migrations.FS)
	id := putReconcileEvent(t, ctx, admin, "unfinished", nil, 1)
	q := kanamepg.NewBindingWorkQueue(admin, "first")
	first, err := q.ClaimReconcileAttempt(ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, id, first.Event.ID)
	down, err := provider.Down(ctx)
	require.NoError(t, err)
	require.EqualValues(t, version, down.Source.Version)
	events, err := reconcile_outbox.ClaimBatch(ctx, admin, 10)
	require.NoError(t, err)
	require.Contains(t, events, first.Event)
	up, err := provider.UpByOne(ctx)
	require.NoError(t, err)
	require.EqualValues(t, version, up.Source.Version)
	next, err := q.ClaimReconcileAttempt(ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, first.Event, next.Event)
	require.NotEqual(t, first.Token, next.Token)
	_, err = q.FinishReconcileAttempt(ctx, first, nil, false)
	require.ErrorIs(t, err, seed.ErrReconcileAttemptLost)
}
