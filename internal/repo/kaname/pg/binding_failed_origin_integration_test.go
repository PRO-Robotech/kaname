// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

// Park both startup callers after they have joined the original plan. All
// schedule, publication and acknowledgement operations still go through PG.
type failedOriginObserver struct {
	*kanamepg.BindingWorkQueue
	previous string
	started  chan seed.BindingPass
	proceed  <-chan struct{}
}

func (o failedOriginObserver) StartBindingPass(ctx context.Context, trigger string, interval time.Duration) (seed.BindingPass, error) {
	pass, err := o.BindingWorkQueue.StartBindingPass(ctx, trigger, interval)
	if err != nil {
		return pass, err
	}
	select {
	case o.started <- pass:
	case <-ctx.Done():
		return pass, ctx.Err()
	}
	if pass.ID == o.previous {
		select {
		case <-o.proceed:
		case <-ctx.Done():
			return pass, ctx.Err()
		}
	}
	return pass, nil
}

func TestBindingFailedOriginHandoff(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	const interval = time.Minute
	f := newBindingCooldownFixture(t)
	ctx, cancel := context.WithTimeout(f.ctx, 25*time.Second)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	var version int
	require.NoError(t, f.admin.QueryRow(ctx, "SELECT current_setting('server_version_num')::int / 10000").Scan(&version))
	require.Equal(t, 16, version)

	old := f.first.ForRelease("previous")
	previous, err := old.StartBindingPass(ctx, "startup", interval)
	require.NoError(t, err)
	require.Equal(t, 2, previous.Size)

	type startupResult struct {
		report seed.BackfillResult
		err    error
	}
	type observer struct {
		failedOriginObserver
		log  bytes.Buffer
		done chan startupResult
	}
	proceed := make(chan struct{})
	startObserver := func(worker, release string) *observer {
		peer := &observer{
			failedOriginObserver: failedOriginObserver{
				BindingWorkQueue: kanamepg.NewBindingWorkQueue(f.runtime, worker).ForRelease(release),
				previous:         previous.ID,
				started:          make(chan seed.BindingPass, 2),
				proceed:          proceed,
			},
			done: make(chan startupResult, 1),
		}
		runner := seed.NewBackfillRunner(nil, nil, seed.BackfillConfig{
			Work: peer, Interval: interval, Logger: slog.New(slog.NewJSONHandler(&peer.log, nil)),
		})
		workers.Go(func() {
			report, err := runner.RunOnce(ctx)
			peer.done <- startupResult{report, err}
		})
		return peer
	}
	peers := []*observer{startObserver("observer-a", "current"), startObserver("observer-b", "current")}
	sameRelease := startObserver("observer-same-release", "previous")
	awaitPass := func(peer *observer) seed.BindingPass {
		t.Helper()
		select {
		case pass := <-peer.started:
			return pass
		case result := <-peer.done:
			t.Fatalf("startup returned before planning: %v", result.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return seed.BindingPass{}
	}
	for _, peer := range peers {
		require.Equal(t, previous, awaitPass(peer))
	}
	require.Equal(t, previous, awaitPass(sameRelease))

	engine := bindingStageEngine(t, f.protocolRig, nil)
	fail := func(claim seed.BindingClaim) {
		t.Helper()
		claim.Observation = &seed.BindingObservation{Attempts: []seed.BindingAttemptTiming{{Path: "accounts", Failure: "deadline"}}}
		outcome, err := old.AcknowledgeBinding(ctx, claim, seed.BindingConvergeOutcomeFailed)
		require.NoError(t, err)
		require.Equal(t, seed.BindingConvergeOutcomeFailed, outcome)
	}
	succeed := func(queue *kanamepg.BindingWorkQueue, claim seed.BindingClaim) {
		t.Helper()
		require.NoError(t, engine.ConvergeBinding(seed.WithBindingClaim(ctx, claim), claim.ID))
		verificationFinishClaim(t, f.protocolRig, queue, claim)
	}
	var failed seed.BindingClaim
	for range previous.Size {
		claim := f.claim(t, old, time.Minute)
		require.Equal(t, previous.ID, claim.Pass)
		if claim.ID == f.hot {
			failed = claim
			fail(claim)
		} else {
			require.Equal(t, f.cold, claim.ID)
			succeed(old, claim)
		}
	}
	require.NotZero(t, failed.Generation)
	makeReady := func() {
		t.Helper()
		tag, err := f.admin.Exec(ctx, `UPDATE ONLY kaname.binding_reconcile_work
			SET available_at=statement_timestamp() WHERE binding_id=$1`, f.hot)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	makeReady()
	lastFailure := f.claim(t, old, time.Minute)
	require.Equal(t, f.hot, lastFailure.ID)
	require.Equal(t, previous.ID, lastFailure.Pass)
	require.Equal(t, failed.Generation, lastFailure.Generation)
	fail(lastFailure)

	// Keep the real backoff observable across both startup planners without
	// racing its two-second deadline against the test runner.
	var cooldown time.Time
	require.NoError(t, f.admin.QueryRow(ctx, `UPDATE ONLY kaname.binding_reconcile_work
		SET available_at=available_at+interval '1 minute'
		WHERE binding_id=$1 AND failures=2 AND available_at>clock_timestamp()
		RETURNING available_at`, f.hot).Scan(&cooldown))

	report, done, err := old.ReadBindingPass(ctx, previous)
	require.NoError(t, err)
	require.True(t, done && report.Executed)
	require.Equal(t, 1, report.BindingsFailed)
	require.Equal(t, 1, report.BindingsReconciled)
	require.Equal(t, []domain.AccessBindingID{f.hot}, report.FailedBindings)
	require.Empty(t, report.StartupOrigin)
	var oldReportVersion string
	require.NoError(t, f.runtime.QueryRow(ctx, `SELECT xmin::text FROM ONLY kaname.binding_reconcile_report
		WHERE pass_id=$1 AND failed=1`, previous.ID).Scan(&oldReportVersion))

	awaitResult := func(peer *observer) startupResult {
		t.Helper()
		select {
		case result := <-peer.done:
			require.ErrorContains(t, result.err, "backfill: 1 of 2 bindings not converged")
			require.False(t, result.report.PreviousOrigin)
			return result
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return startupResult{}
	}
	checkObservedFailure := func(peer *observer, message string) *json.Decoder {
		t.Helper()
		decoder := json.NewDecoder(bytes.NewReader(peer.log.Bytes()))
		var observed struct {
			Examined int    `json:"bindings_examined"`
			Failed   int    `json:"bindings_failed"`
			Message  string `json:"msg"`
		}
		require.NoError(t, decoder.Decode(&observed))
		require.Equal(t, message, observed.Message)
		require.Equal(t, 2, observed.Examined)
		require.Equal(t, 1, observed.Failed)
		require.NotContains(t, peer.log.String(), string(f.hot))
		require.Equal(t, 1, bytes.Count(peer.log.Bytes(), []byte(observed.Message)))
		return decoder
	}

	close(proceed)
	current := awaitPass(peers[0])
	require.NotEqual(t, previous.ID, current.ID)
	require.Equal(t, "startup", current.Trigger)
	require.Equal(t, previous.Size, current.Size)
	require.Equal(t, current, awaitPass(peers[1]))

	// When the publisher disappears, a peer of its release still reports the
	// confirmed failure without scheduling another pass or claiming startup.
	sameReport := awaitResult(sameRelease).report
	require.False(t, sameReport.Executed)
	require.Empty(t, sameReport.StartupOrigin)
	require.Equal(t, report.FailedBindings, sameReport.FailedBindings)
	require.Empty(t, sameRelease.started)
	sameEvents := checkObservedFailure(sameRelease, "в подтверждённом проходе по выдачам есть отказы")
	require.False(t, sameEvents.More())

	var preserved bool
	require.NoError(t, f.runtime.QueryRow(ctx, `SELECT pass_id=$2 AND requested=$3::bigint+1 AND completed<$3
		AND lease_token IS NULL AND failures=2 AND available_at=$4
		FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$1`,
		f.hot, current.ID, failed.Generation, cooldown).Scan(&preserved))
	require.True(t, preserved)
	nextQueue := peers[0].BindingWorkQueue
	cold := f.claim(t, nextQueue, time.Minute)
	require.Equal(t, f.cold, cold.ID)
	require.Equal(t, current.ID, cold.Pass)
	succeed(nextQueue, cold)
	require.Empty(t, f.claim(t, nextQueue, time.Minute).ID, "the failed key is still cooling")
	makeReady()
	hot := f.claim(t, nextQueue, time.Minute)
	require.Equal(t, f.hot, hot.ID)
	require.Equal(t, current.ID, hot.Pass)
	require.Equal(t, failed.Generation+1, hot.Generation)
	succeed(nextQueue, hot)

	var fingerprint, origin string
	publishers := 0
	for _, peer := range peers {
		result := awaitResult(peer).report
		require.Equal(t, 2, result.BindingsReconciled)
		require.Zero(t, result.BindingsFailed)
		require.Len(t, result.StartupOrigin, 64)
		if result.Executed {
			publishers++
		}
		if origin == "" {
			fingerprint, origin = result.BindingFingerprint, result.StartupOrigin
		}
		require.Equal(t, fingerprint, result.BindingFingerprint)
		require.Equal(t, origin, result.StartupOrigin)
		require.Empty(t, peer.started, "each observer starts or joins exactly one successor")
		checkObservedFailure(peer, "в унаследованном проходе по выдачам есть отказы")
	}
	require.Equal(t, 1, publishers)
	checkBindingStartupSnapshot(t, f.protocolRig, current, fingerprint, origin)

	var reports, oldFailures, newCompletions int
	var unchanged bool
	require.NoError(t, f.runtime.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM ONLY kaname.binding_reconcile_report),
		(SELECT count(*) FROM ONLY kaname.binding_reconcile_observation
		 WHERE binding_id=$1 AND generation=$2 AND outcome='failed'),
		(SELECT count(*) FROM ONLY kaname.binding_reconcile_census c
		 JOIN ONLY kaname.binding_reconcile_completion a
		   ON (a.binding_id,a.generation)=(c.binding_id,c.observed_generation)
		 WHERE c.pass_id=$3 AND c.result='converged' AND a.outcome='converged'),
		(SELECT xmin::text=$5 AND failed=1 FROM ONLY kaname.binding_reconcile_report WHERE pass_id=$4)`,
		f.hot, failed.Generation, current.ID, previous.ID, oldReportVersion).
		Scan(&reports, &oldFailures, &newCompletions, &unchanged))
	require.Equal(t, 2, reports)
	require.Equal(t, 2, oldFailures)
	require.Equal(t, current.Size, newCompletions)
	require.True(t, unchanged, "observers must not republish the previous report")
	require.Empty(t, f.claim(t, nextQueue, time.Minute).ID)
}
