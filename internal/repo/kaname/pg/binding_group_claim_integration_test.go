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
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestBindingGroupClaimOrder(t *testing.T) {
	r := writerProtocolRig(t)
	stageSeedGroups(t, r, r.a, 1, "blue")
	stageSeedGroups(t, r, r.b, 1, "blue")
	first := stageBinding(t, r, r.a, true)
	earlier := stageBinding(t, r, r.b, true)
	local := stageBinding(t, r, r.a, false)
	late := stageBinding(t, r, r.b, false)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	peer := kanamepg.NewBindingWorkQueue(r.runtime, "peer")
	engine := bindingStageEngine(t, r, nil)
	submit := func(id domain.AccessBindingID, event int64) {
		t.Helper()
		require.NoError(t, peer.RequestBinding(r.ctx, id, event))
	}
	take := func(want domain.AccessBindingID) seed.BindingClaim {
		t.Helper()
		ctx, cancel := context.WithTimeout(r.ctx, 2*time.Second)
		defer cancel()
		claim, err := peer.ClaimBinding(ctx, time.Minute)
		require.NoError(t, err)
		require.Equal(t, want, claim.ID)
		return claim
	}
	apply := func(c seed.BindingClaim) {
		t.Helper()
		require.NoError(t, engine.ConvergeBinding(seed.WithBindingClaim(r.ctx, c), c.ID))
	}
	expire := func(c seed.BindingClaim) {
		t.Helper()
		tag, err := r.admin.Exec(r.ctx, `UPDATE kaname.binding_reconcile_work
		  SET lease_until=clock_timestamp()-interval '1 second'
		  WHERE binding_id=$1 AND lease_token=$2::uuid`, c.ID, c.Token)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}

	// A new generation of completed work joins at its own ready time.
	// A peer skipping the locked head still races the first lease handoff.
	submit(earlier, 11)
	old := take(earlier)
	apply(old)
	verificationFinishClaim(t, r, peer, old)
	submit(first, 12)
	barrier := stageBarrier(t, "lease_token=gen_random_uuid()")
	cfg := r.runtime.Config()
	cfg.ConnConfig.Tracer = barrier
	pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	t.Cleanup(barrier.releaseStage)
	other := kanamepg.NewBindingWorkQueue(pool, "other")
	type result struct {
		claim seed.BindingClaim
		err   error
	}
	done := make(chan result, 1)
	go func() {
		c, err := other.ClaimBinding(r.ctx, time.Minute)
		done <- result{c, err}
	}()
	select {
	case <-barrier.reached:
	case res := <-done:
		t.Fatalf("claim did not reach admission barrier: %v", res.err)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	submit(earlier, 13)
	var reordered bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT c.available_at<a.available_at
	    FROM kaname.binding_reconcile_work c,kaname.binding_reconcile_work a
	    WHERE c.binding_id=$1 AND a.binding_id=$2`, earlier, first).Scan(&reordered))
	require.False(t, reordered, "a new generation must not reuse a completed job's place in line")
	// Also reproduce an older timestamp becoming visible during handoff
	// (a delayed COMMIT, or an enqueue by a previous release).
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.binding_reconcile_work c SET available_at=a.available_at-interval '1 second'
	    FROM kaname.binding_reconcile_work a WHERE c.binding_id=$1 AND a.binding_id=$2`, earlier, first)
	require.NoError(t, err)
	take("")
	barrier.releaseStage()
	var selected result
	select {
	case selected = <-done:
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	require.NoError(t, selected.err)
	require.Equal(t, first, selected.claim.ID)

	// The active census precedes even the older ready time. A tombstone,
	// which needs no group ledger, must make progress while it is held.
	submit(local, 14)
	submit("deleted-binding", 15)
	deleted := take("deleted-binding")
	ok, err := peer.FinishBinding(r.ctx, deleted, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ok)
	take("")
	apply(selected.claim)
	resubmitted := take(earlier)
	require.Greater(t, resubmitted.Generation, old.Generation)
	verificationFinishClaim(t, r, other, selected.claim)
	take("")
	apply(resubmitted)
	localClaim := take(local)
	verificationFinishClaim(t, r, peer, resubmitted)

	// A waiting wide selector takes its turn before a later local arrival.
	// Expiry before apply requires another owner of the same generation.
	submit(first, 16)
	submit(late, 17)
	take("")
	apply(localClaim)
	lost := take(first)
	verificationFinishClaim(t, r, peer, localClaim)
	take("")
	expire(lost)
	reclaimed := take(first)
	require.NotEqual(t, lost.Token, reclaimed.Token)
	require.Equal(t, lost.Generation, reclaimed.Generation)
	apply(reclaimed)
	// Without ACK the next item may run and the committed generation is
	// replayed as a receipt, without occupying a second census slot.
	last := take(late)
	expire(reclaimed)
	replayed := take(first)
	require.Equal(t, seed.BindingConvergeOutcomeConverged, replayed.Applied)
	require.Equal(t, reclaimed.Generation, replayed.Generation)
	verificationFinishClaim(t, r, peer, replayed)
	apply(last)
	verificationFinishClaim(t, r, peer, last)
	take("")

	// The busy row has no lease. An uncommitted request must not stop
	// unrelated accounts, or a wide snapshot behind a pinned local row.
	pin := func(id domain.AccessBindingID) pgx.Tx {
		t.Helper()
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		tag, err := tx.Exec(r.ctx, `SELECT FROM kaname.binding_reconcile_work WHERE binding_id=$1 FOR UPDATE`, id)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		return tx
	}
	submit(earlier, 21)
	submit(local, 22)
	submit(late, 23)
	blocked := pin(earlier)
	a := take(local)
	b := take(late)
	require.NoError(t, blocked.Rollback(r.ctx))
	take("")
	for _, c := range []seed.BindingClaim{a, b} {
		apply(c)
		verificationFinishClaim(t, r, peer, c)
	}
	census := take(earlier)
	apply(census)
	verificationFinishClaim(t, r, peer, census)
	take("")

	submit(local, 24)
	submit(first, 25)
	blocked = pin(local)
	census = take(first)
	require.NoError(t, blocked.Rollback(r.ctx))
	take("")
	apply(census)
	verificationFinishClaim(t, r, peer, census)
	a = take(local)
	apply(a)
	verificationFinishClaim(t, r, peer, a)
	take("")
}
