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
	"github.com/stretchr/testify/require"
)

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
	finish(a, old, true)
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
	duplicate, done, err := b.ReadBindingPass(ctx, pass)
	require.NoError(t, err)
	require.True(t, done)
	require.False(t, duplicate.Executed)
	require.NoError(t, a.ScheduleSelectors(ctx, 30*time.Second))
	require.NoError(t, c.ScheduleSelectors(ctx, 30*time.Second))
	require.NotEmpty(t, claim(b).ID)
}
