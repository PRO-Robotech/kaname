// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestBindingStartupSharesRecentCensus(t *testing.T) {
	stage, _ := historicalMigrationStage(t, "_binding_pass_origin.sql")
	r := writerProtocolRig(t, stage)
	stageBinding(t, r, r.a, true)
	provider := historicalMigrationProvider(t, r, stage)
	queue := func(n int, rev string) *kanamepg.BindingWorkQueue {
		return kanamepg.NewBindingWorkQueue(r.runtime, fmt.Sprintf("pod-%d", n)).ForRelease(rev)
	}
	start := func(q *kanamepg.BindingWorkQueue) seed.BindingPass {
		t.Helper()
		p, err := q.StartBindingPass(r.ctx, "startup", time.Minute)
		require.NoError(t, err)
		require.Positive(t, p.Size)
		return p
	}
	finish := func(q *kanamepg.BindingWorkQueue, p seed.BindingPass) {
		t.Helper()
		for range p.Size {
			job, err := q.ClaimBinding(r.ctx, time.Minute)
			require.NoError(t, err)
			require.Equal(t, p.ID, job.Pass)
			ack, err := q.FinishBinding(r.ctx, job, seed.BindingConvergeOutcomeConverged)
			require.NoError(t, err)
			require.True(t, ack)
		}
		result, done, err := q.ReadBindingPass(r.ctx, p)
		require.NoError(t, err)
		require.True(t, done)
		require.True(t, result.Executed)
		require.Equal(t, p.Size, result.BindingsReconciled)
	}
	a := queue(1, "release-a")
	p := start(a)
	require.Equal(t, p.ID, start(queue(2, "release-a")).ID)
	finish(a, p)
	// A rolling scale-out starts peers one at a time, potentially after the
	// first replica has already published the entire pass.
	for i := 2; i <= 5; i++ {
		peer := queue(i, "release-a")
		joined := start(peer)
		require.Equal(t, p.ID, joined.ID)
		result, done, err := peer.ReadBindingPass(r.ctx, joined)
		require.NoError(t, err)
		require.True(t, done)
		require.False(t, result.Executed)
		require.Equal(t, p.Size, result.BindingsReconciled)
		claim, err := peer.ClaimBinding(r.ctx, time.Minute)
		require.NoError(t, err)
		require.Empty(t, claim.ID)
	}
	b := queue(6, "release-b")
	next := start(b)
	require.NotEqual(t, p.ID, next.ID)
	finish(b, next)
	require.Equal(t, next.ID, start(b).ID)
	// A restored server cannot reuse the source database's latest report.
	for _, fault := range []string{
		"pass_origin=jsonb_set(pass_origin,'{3}','0'::jsonb)",
		"pass_origin=jsonb_set(pass_origin,'{2}','0'::jsonb)",
		"pass_origin=jsonb_set(pass_origin,'{0}','null'::jsonb)",
		"started_at=clock_timestamp()-interval '2 minutes'",
	} {
		_, err := r.admin.Exec(r.ctx, "UPDATE kaname.binding_reconcile_schedule SET "+fault+" WHERE kind='converge'")
		require.NoError(t, err)
		replacement := start(b)
		require.NotEqual(t, next.ID, replacement.ID, fault)
		finish(b, replacement)
		next = replacement
	}
	_, err := r.admin.Exec(r.ctx, "UPDATE kaname.binding_reconcile_report SET witnessed=witnessed-1 WHERE pass_id=$1", next.ID)
	require.NoError(t, err)
	repair := start(b)
	require.NotEqual(t, next.ID, repair.ID)
	down, err := provider.Down(r.ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, down.Source.Version)
	require.Equal(t, repair.ID, start(b).ID)
	finish(b, repair)
	legacy := start(b)
	require.NotEqual(t, repair.ID, legacy.ID)
	up, err := provider.UpByOne(r.ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, up.Source.Version)
	require.Equal(t, legacy.ID, start(b).ID)
	finish(b, legacy)
	current := start(b)
	require.NotEqual(t, legacy.ID, current.ID)
	finish(b, current)
	require.Equal(t, current.ID, start(b).ID)
}
