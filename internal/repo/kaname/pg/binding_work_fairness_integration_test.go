// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type bindingCooldownFixture struct {
	protocolRig
	hot, cold   domain.AccessBindingID
	first, peer *kanamepg.BindingWorkQueue
}

func newBindingCooldownFixture(t *testing.T) bindingCooldownFixture {
	t.Helper()
	r := writerProtocolRig(t)
	// P8 should enumerate just these two bindings in the disposable database.
	_, err := r.admin.Exec(r.ctx, `DELETE FROM kaname.access_bindings`)
	require.NoError(t, err)
	for _, account := range []string{r.a, r.b} {
		stageSeedGroups(t, r, account, 1, "binding-cooldown")
	}
	hot := stageBinding(t, r, r.a, false)
	cold := stageBinding(t, r, r.b, false)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	return bindingCooldownFixture{
		protocolRig: r, hot: hot, cold: cold,
		first: kanamepg.NewBindingWorkQueue(r.runtime, "cooldown-first"),
		peer:  kanamepg.NewBindingWorkQueue(r.runtime, "cooldown-peer"),
	}
}

func (f bindingCooldownFixture) claim(t *testing.T, q *kanamepg.BindingWorkQueue, lease time.Duration) seed.BindingClaim {
	t.Helper()
	claim, err := q.ClaimBinding(f.ctx, lease)
	require.NoError(t, err)
	return claim
}

func (f bindingCooldownFixture) cooldown(t *testing.T) time.Time {
	t.Helper()
	var at time.Time
	require.NoError(t, f.runtime.QueryRow(f.ctx, `SELECT available_at FROM kaname.binding_reconcile_work WHERE binding_id=$1`, f.hot).Scan(&at))
	return at
}

func (f bindingCooldownFixture) claimColdDuringCooldown(t *testing.T, hotReadyAt time.Time) seed.BindingClaim {
	t.Helper()
	claim := f.claim(t, f.peer, 15*time.Second)
	require.Equal(t, f.cold, claim.ID, "the neighbor must claim before the cooling binding")
	var claimedAt time.Time
	require.NoError(t, f.runtime.QueryRow(f.ctx, `SELECT claimed_at FROM kaname.binding_reconcile_work
		WHERE binding_id=$1 AND lease_token=$2::uuid`, claim.ID, claim.Token).Scan(&claimedAt))
	require.True(t, claimedAt.Before(hotReadyAt))
	t.Logf("cold generation %d claimed %s before the hot key was due", claim.Generation, hotReadyAt.Sub(claimedAt))
	return claim
}

func (f bindingCooldownFixture) waitUntil(t *testing.T, at time.Time) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var due bool
		err := f.runtime.QueryRow(f.ctx, `SELECT clock_timestamp()>=$1`, at).Scan(&due)
		if assert.NoError(c, err) {
			assert.True(c, due)
		}
	}, 5*time.Second, 20*time.Millisecond)
}

func (f bindingCooldownFixture) assertEvents(t *testing.T, events, generations []int64, reconciled []bool) {
	t.Helper()
	var gotEvents, gotGenerations []int64
	var gotReconciled []bool
	require.NoError(t, f.runtime.QueryRow(f.ctx, `SELECT array_agg(event_id ORDER BY generation),
		array_agg(generation ORDER BY generation),array_agg(reconciled ORDER BY generation)
		FROM kaname.binding_reconcile_event WHERE binding_id=$1`, f.hot).
		Scan(&gotEvents, &gotGenerations, &gotReconciled))
	require.Equal(t, events, gotEvents)
	require.Equal(t, generations, gotGenerations)
	require.Equal(t, reconciled, gotReconciled)
}

func TestBindingWorkEventPreservesFailureCooldown(t *testing.T) {
	f := newBindingCooldownFixture(t)
	require.NoError(t, f.first.RequestBinding(f.ctx, f.hot, 80))
	job := f.claim(t, f.first, 15*time.Second)
	require.Equal(t, f.hot, job.ID)
	require.EqualValues(t, 1, job.Generation)

	// An actual staged attempt reaches its deadline while a new event arrives.
	barrier := stageBarrier(t, verificationEntry)
	engine := bindingStageEngine(t, f.protocolRig, barrier)
	job.Observation = &seed.BindingObservation{}
	attempt, cancel := context.WithTimeout(seed.WithBindingClaim(f.ctx, job), 2*time.Second)
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- engine.SweepBinding(attempt, f.hot) }()
	select {
	case <-barrier.reached:
	case err := <-finished:
		t.Fatalf("binding attempt returned before the apply barrier: %v", err)
	case <-attempt.Done():
		t.Fatal(attempt.Err())
	}
	for _, event := range []int64{80, 60, 80, 60} {
		require.NoError(t, f.peer.RequestBinding(f.ctx, f.hot, event))
	}
	select {
	case err := <-finished:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	verificationAssertUnapplied(t, f.protocolRig, job)
	ack, err := f.first.AcknowledgeBinding(attempt, job, seed.BindingConvergeOutcomeFailed)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Empty(t, ack)
	ack, err = f.first.AcknowledgeBinding(f.ctx, job, seed.BindingConvergeOutcomeFailed)
	require.NoError(t, err)
	require.Equal(t, seed.BindingConvergeOutcomeFailed, ack)
	var reason string
	require.NoError(t, f.runtime.QueryRow(f.ctx, `SELECT attempts->0->>'failure'
		FROM kaname.binding_reconcile_observation WHERE binding_id=$1 AND generation=$2 AND outcome='failed'`,
		f.hot, job.Generation).Scan(&reason))
	require.Equal(t, "deadline", reason)
	f.assertEvents(t, []int64{80, 60}, []int64{1, 2}, []bool{false, false})

	readyAt := f.cooldown(t)
	for _, event := range []int64{60, 40, 80, 40} {
		require.NoError(t, f.first.RequestBinding(f.ctx, f.hot, event))
	}
	require.NoError(t, f.first.RequestBinding(f.ctx, f.cold, 10))
	assert.Equal(t, readyAt, f.cooldown(t), "coalescing a new event must preserve the failed binding's due time")
	coldJob := f.claimColdDuringCooldown(t, readyAt)
	stable := bindingStageEngine(t, f.protocolRig, nil)
	require.NoError(t, stable.SweepBinding(seed.WithBindingClaim(f.ctx, coldJob), f.cold))
	verificationFinishClaim(t, f.protocolRig, f.peer, coldJob)
	f.assertEvents(t, []int64{80, 60, 40}, []int64{1, 2, 3}, []bool{false, false, false})

	f.waitUntil(t, readyAt)
	// Arriving after the cooldown must not move an already eligible key back.
	require.NoError(t, f.first.RequestBinding(f.ctx, f.hot, 20))
	require.Equal(t, readyAt, f.cooldown(t))
	ready := f.claim(t, f.peer, 15*time.Second)
	require.Equal(t, f.hot, ready.ID)
	require.EqualValues(t, 4, ready.Generation)
	require.NotEqual(t, job.Token, ready.Token)
	require.NoError(t, stable.SweepBinding(seed.WithBindingClaim(f.ctx, ready), f.hot))
	verificationFinishClaim(t, f.protocolRig, f.peer, ready)
	f.assertEvents(t, []int64{80, 60, 40, 20}, []int64{1, 2, 3, 4}, []bool{true, true, true, true})
	require.Empty(t, f.claim(t, f.first, 15*time.Second).ID)
}

func TestBindingWorkPassPreservesFailureCooldown(t *testing.T) {
	f := newBindingCooldownFixture(t)
	require.NoError(t, f.first.RequestBinding(f.ctx, f.hot, 90))
	failed := f.claim(t, f.first, 15*time.Second)
	require.Equal(t, f.hot, failed.ID)
	require.Empty(t, failed.Pass)
	ack, err := f.first.AcknowledgeBinding(f.ctx, failed, seed.BindingConvergeOutcomeFailed)
	require.NoError(t, err)
	require.Equal(t, seed.BindingConvergeOutcomeFailed, ack)
	readyAt := f.cooldown(t)

	pass, err := f.first.StartBindingPass(f.ctx, "startup", time.Hour)
	require.NoError(t, err)
	require.Equal(t, 2, pass.Size)
	assert.Equal(t, readyAt, f.cooldown(t), "P8 must take inventory without making a failed binding immediately due")
	cold := f.claimColdDuringCooldown(t, readyAt)
	require.Equal(t, pass.ID, cold.Pass)
	engine := bindingStageEngine(t, f.protocolRig, nil)
	require.NoError(t, engine.ConvergeBinding(seed.WithBindingClaim(f.ctx, cold), f.cold))
	verificationFinishClaim(t, f.protocolRig, f.peer, cold)
	_, done, err := f.peer.ReadBindingPass(f.ctx, pass)
	require.NoError(t, err)
	require.False(t, done)

	f.waitUntil(t, readyAt)
	hot := f.claim(t, f.first, time.Second)
	require.Equal(t, f.hot, hot.ID)
	require.Equal(t, pass.ID, hot.Pass)
	require.Equal(t, failed.Generation+1, hot.Generation)
	require.NoError(t, f.peer.RequestBinding(f.ctx, f.hot, 70))
	var expires time.Time
	require.NoError(t, f.runtime.QueryRow(f.ctx, `SELECT lease_until FROM kaname.binding_reconcile_work
		WHERE binding_id=$1 AND lease_token=$2::uuid AND lease_until>clock_timestamp()`, f.hot, hot.Token).Scan(&expires))
	f.waitUntil(t, expires)
	resumed := f.claim(t, f.peer, 15*time.Second)
	require.Equal(t, f.hot, resumed.ID)
	require.Equal(t, hot.Generation, resumed.Generation)
	require.Equal(t, hot.Pass, resumed.Pass)
	require.NotEqual(t, hot.Token, resumed.Token)
	require.Empty(t, resumed.Applied)
	for _, outcome := range []string{seed.BindingConvergeOutcomeFailed, seed.BindingConvergeOutcomeConverged} {
		ack, err := f.first.AcknowledgeBinding(f.ctx, hot, outcome)
		require.NoError(t, err)
		require.Empty(t, ack, "the expired owner may neither fail nor complete the reclaimed generation")
	}
	renewed, err := f.first.RenewBinding(f.ctx, hot, 15*time.Second)
	require.NoError(t, err)
	require.False(t, renewed)

	require.NoError(t, engine.ConvergeBinding(seed.WithBindingClaim(f.ctx, resumed), f.hot))
	verificationFinishClaim(t, f.protocolRig, f.peer, resumed)
	f.assertEvents(t, []int64{90, 70}, []int64{failed.Generation, resumed.Generation + 1}, []bool{true, false})
	result, done, err := f.first.ReadBindingPass(f.ctx, pass)
	require.NoError(t, err)
	require.True(t, done)
	require.True(t, result.Executed)
	require.Equal(t, 2, result.BindingsExamined)
	require.Equal(t, 2, result.BindingsReconciled)
	require.Zero(t, result.BindingsFailed)
	require.Zero(t, result.BindingsDeferred)
	var planned, observed, witnessed int64
	require.NoError(t, f.runtime.QueryRow(f.ctx, `SELECT c.generation,c.observed_generation,r.witnessed
		FROM kaname.binding_reconcile_census c JOIN kaname.binding_reconcile_report r USING (pass_id)
		WHERE c.pass_id=$1 AND c.binding_id=$2 AND c.result='converged'`, pass.ID, f.hot).Scan(&planned, &observed, &witnessed))
	require.Equal(t, hot.Generation, planned)
	require.Equal(t, resumed.Generation, observed)
	require.EqualValues(t, 2, witnessed)

	newer := f.claim(t, f.first, 15*time.Second)
	require.Equal(t, f.hot, newer.ID)
	require.Equal(t, resumed.Generation+1, newer.Generation)
	require.Empty(t, newer.Pass)
	require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(f.ctx, newer), f.hot))
	verificationFinishClaim(t, f.protocolRig, f.first, newer)
	f.assertEvents(t, []int64{90, 70}, []int64{failed.Generation, newer.Generation}, []bool{true, true})
	result.Executed = false
	replayed, done, err := f.peer.ReadBindingPass(f.ctx, pass)
	require.NoError(t, err)
	require.True(t, done)
	require.Equal(t, result, replayed)
}
