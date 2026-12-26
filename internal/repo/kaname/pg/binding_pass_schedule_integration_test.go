// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestBindingPassScheduleReusesPrimaryDeadlineAcrossReplicas(t *testing.T) {
	const interval = 5 * time.Minute
	r := writerProtocolRig(t)
	ctx := r.ctx
	stageBinding(t, r, r.a, true)
	queue := func(pod string) *kanamepg.BindingWorkQueue {
		return kanamepg.NewBindingWorkQueue(r.runtime, pod).ForRelease("same-image")
	}
	old := queue("old-pod")
	delay, err := old.BindingPassDelay(ctx, interval)
	require.NoError(t, err)
	require.Zero(t, delay)

	first, err := old.StartBindingPass(ctx, "startup", interval)
	require.NoError(t, err)
	require.Positive(t, first.Size)
	delay, err = old.BindingPassDelay(ctx, interval)
	require.NoError(t, err)
	require.Zero(t, delay, "observers can join an unfinished pass immediately")
	finishBindingSchedulePass(t, ctx, old, first)
	result, done, err := old.ReadBindingPass(ctx, first)
	require.NoError(t, err)
	require.True(t, done)
	require.True(t, result.Executed)
	require.NotEmpty(t, result.BindingFingerprint)

	setAge := func(age time.Duration) time.Time {
		t.Helper()
		var due time.Time
		require.NoError(t, r.admin.QueryRow(ctx, `UPDATE kaname.binding_reconcile_schedule
			SET started_at=clock_timestamp()-$1::interval WHERE kind='converge'
			RETURNING started_at+$2::interval`, age, interval).Scan(&due))
		return due
	}
	setAge(280 * time.Second)
	replacements := []*kanamepg.BindingWorkQueue{queue("replacement-a"), queue("replacement-b")}
	runners := make([]*seed.BackfillRunner, 0, len(replacements))
	for _, peer := range replacements {
		runner := seed.NewBackfillRunner(nil, nil, seed.BackfillConfig{Work: peer, Interval: interval})
		startup, err := runner.RunOnce(ctx)
		require.NoError(t, err)
		require.False(t, startup.Executed)
		require.Equal(t, result.BindingFingerprint, startup.BindingFingerprint)
		runners = append(runners, runner)
	}

	// Move the previous start close to its deadline without sleeping for the
	// entire production interval. The deadline is still relative to the pass
	// reused by both replacement pods, and neither pod starts a fresh timer.
	due := setAge(interval - time.Second)
	runCtx, stop := context.WithCancel(ctx)
	var schedulers sync.WaitGroup
	defer func() {
		stop()
		schedulers.Wait()
	}()
	for _, runner := range runners {
		schedulers.Go(func() { runner.RunEvery(runCtx, interval) })
	}
	var next seed.BindingPass
	require.Eventually(t, func() bool {
		err := r.runtime.QueryRow(ctx, `SELECT pass_id::text,started_at,trigger_name,size
			FROM kaname.binding_reconcile_schedule WHERE kind='converge'`).
			Scan(&next.ID, &next.Started, &next.Trigger, &next.Size)
		return err == nil && next.ID != first.ID
	}, 8*time.Second, 20*time.Millisecond)
	require.Equal(t, "periodic", next.Trigger)
	require.Equal(t, first.Size, next.Size)
	require.False(t, next.Started.Before(due.Add(-250*time.Millisecond)))

	finishBindingSchedulePass(t, ctx, replacements[0], next)
	var reports int
	require.Eventually(t, func() bool {
		err := r.runtime.QueryRow(ctx, `SELECT count(*) FROM kaname.binding_reconcile_report
			WHERE pass_id=$1 AND expected=$2 AND examined=$2 AND witnessed=$2 AND fingerprint=$3`,
			next.ID, next.Size, result.BindingFingerprint).Scan(&reports)
		return err == nil && reports == 1
	}, 5*time.Second, 20*time.Millisecond)
	stop()
	schedulers.Wait()
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*) FROM kaname.binding_reconcile_report`).Scan(&reports))
	require.Equal(t, 2, reports)
	replayed, done, err := replacements[1].ReadBindingPass(ctx, next)
	require.NoError(t, err)
	require.True(t, done)
	require.False(t, replayed.Executed)
	require.Equal(t, result.BindingFingerprint, replayed.BindingFingerprint)
}

func TestBindingPassScheduleReadDoesNotWaitForPlanner(t *testing.T) {
	const interval = 5 * time.Minute
	r := writerProtocolRig(t)
	q := kanamepg.NewBindingWorkQueue(r.runtime, "reader")
	pass, err := q.StartBindingPass(r.ctx, "startup", interval)
	require.NoError(t, err)
	finishBindingSchedulePass(t, r.ctx, q, pass)
	_, done, err := q.ReadBindingPass(r.ctx, pass)
	require.NoError(t, err)
	require.True(t, done)
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.binding_reconcile_schedule
		SET started_at=clock_timestamp()-interval '2 minutes' WHERE kind='converge'`)
	require.NoError(t, err)
	held, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer held.Rollback(r.ctx)
	_, err = held.Exec(r.ctx, `SELECT FROM kaname.binding_reconcile_schedule WHERE kind='converge' FOR UPDATE`)
	require.NoError(t, err)
	readCtx, stop := context.WithTimeout(r.ctx, 2*time.Second)
	defer stop()
	delay, err := q.BindingPassDelay(readCtx, interval)
	require.NoError(t, err)
	require.Greater(t, delay, 2*time.Minute+55*time.Second)
	require.LessOrEqual(t, delay, 3*time.Minute)
	require.NoError(t, held.Rollback(r.ctx))

	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.binding_reconcile_schedule
		SET started_at=clock_timestamp()+interval '1 hour' WHERE kind='converge'`)
	require.NoError(t, err)
	delay, err = q.BindingPassDelay(r.ctx, interval)
	require.NoError(t, err)
	require.Equal(t, interval, delay, "clock movement cannot make one wait larger than the cadence")

	_, err = r.admin.Exec(r.ctx, `DELETE FROM kaname.binding_reconcile_schedule WHERE kind='converge'`)
	require.NoError(t, err)
	delay, err = q.BindingPassDelay(r.ctx, interval)
	require.ErrorIs(t, err, pgx.ErrNoRows)
	require.Zero(t, delay)
}

func finishBindingSchedulePass(t *testing.T, ctx context.Context, q *kanamepg.BindingWorkQueue, pass seed.BindingPass) {
	t.Helper()
	for range pass.Size {
		job, err := q.ClaimBinding(ctx, time.Minute)
		require.NoError(t, err)
		require.Equal(t, pass.ID, job.Pass)
		ack, err := q.FinishBinding(ctx, job, seed.BindingConvergeOutcomeConverged)
		require.NoError(t, err)
		require.True(t, ack)
	}
}
