// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
	"github.com/stretchr/testify/require"
)

func TestBindingCreationWaitsForBothPasses(t *testing.T) {
	r := writerProtocolRig(t)
	id := stageBinding(t, r, r.a, true)
	tx, err := r.runtime.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	event, err := reconcile_outbox.EmitTxWithID(r.ctx, tx, reconcile_outbox.EventUpsert, "iam.accessBinding", string(id))
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	q := kanamepg.NewBindingWorkQueue(r.runtime, "consumer")
	sent := func(expect bool) {
		t.Helper()
		got, err := r.repo.BindingCreationReconcileSent(r.ctx, id, event)
		require.NoError(t, err)
		require.Equal(t, expect, got)
	}
	sent(false)
	adapter := kanamepg.NewReconcileAdapter(r.runtime, rolePolicyCatalog(t, r))
	require.NoError(t, adapter.MarkReconcileEventSent(r.ctx, event))
	sent(false) // A pre-ledger consumer may have acknowledged just the object.
	require.NoError(t, q.RequestBinding(r.ctx, id, event))
	sent(false)
	job, err := q.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, id, job.ID)
	sent(false)
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(seed.WithBindingClaim(r.ctx, job), id))
	sent(false)
	ok, err := q.FinishBinding(r.ctx, job, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ok)
	sent(true)
}

func TestBindingWorkActiveActive(t *testing.T) {
	r := writerProtocolRig(t)
	ctx := r.ctx
	workers := []*kanamepg.BindingWorkQueue{}
	for _, name := range []string{"one", "two", "three"} {
		workers = append(workers, kanamepg.NewBindingWorkQueue(r.runtime, name))
	}
	a, b, c := workers[0], workers[1], workers[2]
	claim := func(q *kanamepg.BindingWorkQueue) seed.BindingClaim {
		t.Helper()
		got, err := q.ClaimBinding(ctx, time.Minute)
		require.NoError(t, err)
		return got
	}
	finish := func(q *kanamepg.BindingWorkQueue, job seed.BindingClaim, expect bool) {
		t.Helper()
		ok, err := q.FinishBinding(ctx, job, seed.BindingConvergeOutcomeConverged)
		require.NoError(t, err)
		require.Equal(t, expect, ok)
	}
	require.NoError(t, a.RequestBinding(ctx, "a", 5))
	first := claim(a)
	require.Equal(t, domain.AccessBindingID("a"), first.ID)
	require.NoError(t, b.RequestBinding(ctx, "a", 5))
	require.NoError(t, c.RequestBinding(ctx, "a", 3)) // committed out of order
	require.NoError(t, a.RequestBinding(ctx, "a", 5)) // delayed replay after a different event
	require.Empty(t, claim(c).ID)
	finish(a, first, true)
	next := claim(b)
	require.Equal(t, first.ID, next.ID)
	require.Equal(t, first.Generation+1, next.Generation)
	require.NotEqual(t, first.Token, next.Token)
	finish(a, first, false)
	renewed, err := b.RenewBinding(ctx, next, time.Minute)
	require.NoError(t, err)
	require.True(t, renewed)
	_, err = r.admin.Exec(ctx, "UPDATE kaname.binding_reconcile_work SET lease_until=clock_timestamp()-interval '1 second' WHERE binding_id='a'")
	require.NoError(t, err)
	renewed, err = b.RenewBinding(ctx, next, time.Minute)
	require.NoError(t, err)
	require.False(t, renewed)
	takeover := claim(c)
	require.Equal(t, next.Generation, takeover.Generation)
	require.NotEqual(t, next.Token, takeover.Token)
	finish(b, next, false)
	finish(c, takeover, true)
	finish(c, takeover, false)
	require.Empty(t, claim(a).ID)

	for _, id := range []domain.AccessBindingID{"x", "y", "z"} {
		require.NoError(t, a.RequestBinding(ctx, id, 6))
	}
	var wg sync.WaitGroup
	var jobs [3]seed.BindingClaim
	var errs [3]error
	for i, q := range workers {
		wg.Add(1)
		go func() { defer wg.Done(); jobs[i], errs[i] = q.ClaimBinding(ctx, time.Minute) }()
	}
	wg.Wait()
	require.ElementsMatch(t, []domain.AccessBindingID{"x", "y", "z"}, []domain.AccessBindingID{jobs[0].ID, jobs[1].ID, jobs[2].ID})
	for i, q := range workers {
		require.NoError(t, errs[i])
		finish(q, jobs[i], true)
	}
	require.Empty(t, claim(a).ID)
	// A pre-pass claim completing late must not count towards P8.
	id := stageBinding(t, r, r.a, true)
	require.NoError(t, a.RequestBinding(ctx, id, 7))
	old := claim(a)
	pass, err := b.StartBindingPass(ctx, "startup", time.Minute)
	require.NoError(t, err)
	require.NotEmpty(t, pass.ID)
	require.Positive(t, pass.Size)
	joined, err := c.StartBindingPass(ctx, "periodic", time.Minute)
	require.NoError(t, err)
	require.Equal(t, pass.ID, joined.ID)
	_, err = r.admin.Exec(ctx, "UPDATE kaname.binding_reconcile_work SET lease_until=clock_timestamp()-interval '1 second' WHERE binding_id=$1", id)
	require.NoError(t, err)
	// Take over a pre-pass generation after a new census has been scheduled.
	// Force its position only, leaving the production generation logic intact.
	_, err = r.admin.Exec(ctx, "UPDATE kaname.binding_reconcile_work SET available_at=statement_timestamp()-interval '1 hour' WHERE binding_id=$1", id)
	require.NoError(t, err)
	reclaimed := claim(b)
	require.Equal(t, old.ID, reclaimed.ID)
	require.Equal(t, old.Generation, reclaimed.Generation)
	require.Empty(t, reclaimed.Pass)
	finish(a, old, false)
	finish(b, reclaimed, true)
	_, done, err := c.ReadBindingPass(ctx, pass)
	require.NoError(t, err)
	require.False(t, done)
	for i := range pass.Size {
		q := workers[i%3]
		job := claim(q)
		require.Equal(t, pass.ID, job.Pass)
		finish(q, job, true)
	}
	census, done, err := c.ReadBindingPass(ctx, pass)
	require.NoError(t, err)
	require.True(t, done)
	require.True(t, census.Executed)
	require.Equal(t, pass.Size, census.BindingsReconciled)
	// Replacement after the publisher committed but lost its response.
	// It has no knowledge of the previous in-memory pass identifier.
	recent, err := b.StartBindingPass(ctx, "periodic", time.Hour)
	require.NoError(t, err)
	require.Equal(t, pass.ID, recent.ID)
	duplicate, done, err := b.ReadBindingPass(ctx, recent)
	require.NoError(t, err)
	require.True(t, done)
	require.False(t, duplicate.Executed)
	require.Equal(t, pass.Size, duplicate.BindingsReconciled)
	require.NoError(t, a.ScheduleSelectors(ctx, 30*time.Second))
	require.NoError(t, c.ScheduleSelectors(ctx, 30*time.Second))
	require.NotEmpty(t, claim(b).ID)
	subsequent, err := a.StartBindingPass(ctx, "startup", time.Minute)
	require.NoError(t, err)
	require.NotEqual(t, pass.ID, subsequent.ID)
	replayed, done, err := b.ReadBindingPass(ctx, pass)
	require.NoError(t, err)
	require.True(t, done)
	require.Equal(t, duplicate, replayed, "a lost report is recoverable after queue rows have been reused")
	var witnessed int
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*) FROM kaname.binding_reconcile_census c
		JOIN kaname.binding_reconcile_completion a ON a.binding_id=c.binding_id AND a.generation=c.observed_generation
		WHERE c.pass_id=$1 AND c.generation<=a.generation AND c.result=a.outcome`, pass.ID).Scan(&witnessed))
	require.Equal(t, pass.Size, witnessed)
	_, err = r.admin.Exec(ctx, `UPDATE kaname.binding_reconcile_report SET witnessed=witnessed-1 WHERE pass_id=$1`, pass.ID)
	require.NoError(t, err)
	_, done, err = b.ReadBindingPass(ctx, pass)
	require.ErrorContains(t, err, "report inconsistent")
	require.False(t, done)
}

func TestBindingCompletionCoversOnlyCommittedRange(t *testing.T) {
	r := writerProtocolRig(t)
	q := kanamepg.NewBindingWorkQueue(r.runtime, "consumer")
	ctx := r.ctx
	for _, event := range []int64{8, 6, 8, 7} {
		require.NoError(t, q.RequestBinding(ctx, "coalesced", event))
	}
	claim, err := q.ClaimBinding(ctx, time.Minute)
	require.NoError(t, err)
	require.EqualValues(t, 3, claim.Generation)
	require.NoError(t, q.RequestBinding(ctx, claim.ID, 9))
	ok, err := q.FinishBinding(ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ok)
	next, err := q.ClaimBinding(ctx, time.Minute)
	require.NoError(t, err)
	require.EqualValues(t, 4, next.Generation)
	ok, err = q.FinishBinding(ctx, next, seed.BindingConvergeOutcomeDeferred)
	require.NoError(t, err)
	require.True(t, ok)
	var successful []int64
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT array_agg(g ORDER BY g)
	    FROM kaname.binding_reconcile_completion a,
	         LATERAL generate_series(a.first_generation,a.generation) g
	    WHERE a.binding_id='coalesced' AND a.outcome='converged'`).Scan(&successful))
	require.Equal(t, []int64{1, 2, 3}, successful)
	var outstanding []int64
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT array_agg(event_id) FROM kaname.binding_reconcile_event
	    WHERE binding_id='coalesced' AND NOT reconciled`).Scan(&outstanding))
	require.Equal(t, []int64{9}, outstanding)
	// The carrier no longer exists. P8's ACTIVE inventory cannot discover
	// it, but the remaining delivery must still get a terminal no-op.
	require.NoError(t, q.ScheduleSelectors(ctx, time.Minute))
	var terminal seed.BindingClaim
	for {
		current, err := q.ClaimBinding(ctx, time.Minute)
		require.NoError(t, err)
		require.NotEmpty(t, current.ID)
		if current.ID == claim.ID {
			terminal = current
			break
		}
	}
	require.Equal(t, next.Generation+1, terminal.Generation)
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(seed.WithBindingClaim(ctx, terminal), terminal.ID))
	ok, err = q.FinishBinding(ctx, terminal, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ok)
	var allDone bool
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*)=4 AND bool_and(reconciled)
		FROM kaname.binding_reconcile_event WHERE binding_id='coalesced'`).Scan(&allDone))
	require.True(t, allDone)
}
