// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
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
	joined := start(queue(2, "release-a"))
	require.Equal(t, p.ID, joined.ID)
	otherBuild := queue(3, "release-b")
	require.Equal(t, p.ID, start(otherBuild).ID)
	finish(a, p)
	// An active pass could finish between planning and polling. It can be
	// read on a different release, but cannot attest that release's startup.
	shared := func(q *kanamepg.BindingWorkQueue, pass seed.BindingPass, want bool) {
		t.Helper()
		res, done, err := q.ReadBindingPass(r.ctx, pass)
		require.NoError(t, err)
		require.True(t, done)
		require.False(t, res.Executed)
		require.Equal(t, want, res.StartupOrigin != "")
	}
	shared(a, joined, true)
	shared(otherBuild, joined, false)
	shared(queue(4, ""), joined, false)
	wrong := joined
	wrong.Started = wrong.Started.Add(time.Microsecond)
	shared(a, wrong, false)
	wrong = joined
	wrong.Trigger = "periodic"
	shared(a, wrong, false)

	// Exercise the actual startup path of a replacement pod. The original
	// publisher is gone and the schedule is already complete.
	var log bytes.Buffer
	runner := seed.NewBackfillRunner(nil, nil, seed.BackfillConfig{
		Work: queue(5, "release-a"), Interval: time.Minute, Logger: slog.New(slog.NewJSONHandler(&log, nil)),
	})
	res, err := runner.RunOnce(r.ctx)
	require.NoError(t, err)
	require.False(t, res.Executed)
	require.Len(t, res.StartupOrigin, 64)
	require.Zero(t, res.Chunks)
	var receipt struct {
		Origin      string    `json:"startup_origin"`
		Observer    string    `json:"observer_trigger"`
		Message     string    `json:"msg"`
		Pass        string    `json:"pass_id"`
		Started     time.Time `json:"started_at"`
		Fingerprint string    `json:"bindings_fingerprint"`
		Examined    int       `json:"bindings_examined"`
	}
	require.NoError(t, json.Unmarshal(log.Bytes(), &receipt))
	require.Equal(t, "подтверждён общий стартовый проход по выдачам", receipt.Message)
	require.Equal(t, "startup", receipt.Observer)
	require.Equal(t, res.StartupOrigin, receipt.Origin)
	require.Equal(t, p.ID, receipt.Pass)
	require.True(t, p.Started.Equal(receipt.Started))
	require.NotEmpty(t, res.BindingFingerprint)
	require.Equal(t, res.BindingFingerprint, receipt.Fingerprint)
	require.Equal(t, p.Size, receipt.Examined)
	checkBindingStartupSnapshot(t, r, p, receipt.Fingerprint, receipt.Origin)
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
		require.Equal(t, receipt.Origin, result.StartupOrigin)
		require.Equal(t, p.Size, result.BindingsReconciled)
		claim, err := peer.ClaimBinding(r.ctx, time.Minute)
		require.NoError(t, err)
		require.Empty(t, claim.ID)
	}
	b := queue(6, "release-b")
	next := start(b)
	require.NotEqual(t, p.ID, next.ID)
	// The successor replaced the schedule. The original observer still
	// has its exact receipt and an observer from a different build does not.
	shared(a, joined, true)
	prior, done, err := b.ReadBindingPass(r.ctx, joined)
	require.NoError(t, err)
	require.True(t, done)
	require.True(t, prior.PreviousOrigin)
	require.False(t, prior.Executed)
	require.Empty(t, prior.StartupOrigin)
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
		shared(b, next, false)
		replacement := start(b)
		require.NotEqual(t, next.ID, replacement.ID, fault)
		finish(b, replacement)
		next = replacement
	}
	_, err = r.admin.Exec(r.ctx, "UPDATE kaname.binding_reconcile_report SET witnessed=witnessed-1 WHERE pass_id=$1", next.ID)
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
	checkPreviousStartupHandoff(t, r)
}

// The Kind verifier reads the original startup census after Newman has
// changed the population. An internally consistent log alone is insufficient.
func checkBindingStartupSnapshot(t *testing.T, r protocolRig, pass seed.BindingPass, fingerprint, origin string) {
	t.Helper()
	query, err := os.ReadFile("../../../../.github/scripts/stand-binding-snapshot.sql")
	require.NoError(t, err)
	type startup struct {
		ID          string    `json:"pass_id"`
		Started     time.Time `json:"started_at"`
		Finished    time.Time `json:"finished_at"`
		Trigger     string    `json:"trigger"`
		Size        int       `json:"size"`
		Fingerprint string    `json:"fingerprint"`
		Origin      string    `json:"origin"`
	}
	read := func(mutation string) []startup {
		t.Helper()
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer func() { require.NoError(t, tx.Rollback(r.ctx)) }()
		if mutation != "" {
			tag, err := tx.Exec(r.ctx, mutation, pass.ID)
			require.NoError(t, err)
			require.Positive(t, tag.RowsAffected())
		}
		var snapshot struct {
			Reports []startup `json:"startup_reports"`
		}
		require.NoError(t, tx.QueryRow(r.ctx, string(query)).Scan(&snapshot))
		return snapshot.Reports
	}
	reports := read("")
	require.Len(t, reports, 1)
	report := reports[0]
	require.Equal(t, pass.ID, report.ID)
	require.Equal(t, "startup", report.Trigger)
	require.True(t, pass.Started.Equal(report.Started))
	require.True(t, report.Finished.After(report.Started))
	require.Equal(t, pass.Size, report.Size)
	require.Equal(t, fingerprint, report.Fingerprint)
	require.Equal(t, origin, report.Origin)
	for _, change := range []string{
		"UPDATE kaname.binding_reconcile_report SET trigger_name='periodic' WHERE pass_id=$1",
		"UPDATE kaname.binding_reconcile_report SET witnessed=witnessed-1 WHERE pass_id=$1",
		"UPDATE kaname.binding_reconcile_report SET fingerprint=repeat('f',64) WHERE pass_id=$1",
		"UPDATE kaname.binding_reconcile_census SET observed_generation=observed_generation+1 WHERE pass_id=$1",
		"UPDATE kaname.binding_reconcile_census SET result='deferred' WHERE pass_id=$1",
		"DELETE FROM kaname.binding_reconcile_census WHERE pass_id=$1",
		`DELETE FROM kaname.binding_reconcile_completion a USING kaname.binding_reconcile_census c
		  WHERE c.pass_id=$1 AND a.binding_id=c.binding_id AND a.generation=c.observed_generation`,
		// An identical ACK rewritten outside the census transaction is not evidence.
		`UPDATE kaname.binding_reconcile_completion a SET recoveries=a.recoveries
		  FROM kaname.binding_reconcile_census c
		  WHERE c.pass_id=$1 AND a.binding_id=c.binding_id AND a.generation=c.observed_generation`,
		// Keep both rows in one transaction, but finish before the worker claimed the item.
		`WITH early AS (
		    UPDATE kaname.binding_reconcile_census c SET finished_at=r.started_at
		    FROM kaname.binding_reconcile_report r WHERE c.pass_id=$1 AND r.pass_id=c.pass_id
		    RETURNING c.binding_id,c.observed_generation
		  )
		  UPDATE kaname.binding_reconcile_completion a SET recoveries=a.recoveries FROM early
		  WHERE a.binding_id=early.binding_id AND a.generation=early.observed_generation`,
		`UPDATE kaname.binding_reconcile_completion a SET completed_at='infinity'
		  FROM kaname.binding_reconcile_census c
		  WHERE c.pass_id=$1 AND a.binding_id=c.binding_id AND a.generation=c.observed_generation`,
	} {
		require.Empty(t, read(change), change)
	}
}

// Complete the planned work before the observer's first read. This allows
// the replacement to win the publication CAS without timing a goroutine.
type startupCompleter struct {
	*kanamepg.BindingWorkQueue
	t      *testing.T
	passes []seed.BindingPass
}

func (w *startupCompleter) StartBindingPass(ctx context.Context, trigger string, interval time.Duration) (seed.BindingPass, error) {
	w.t.Helper()
	p, err := w.BindingWorkQueue.StartBindingPass(ctx, trigger, interval)
	if err != nil {
		return p, err
	}
	w.passes = append(w.passes, p)
	require.LessOrEqual(w.t, len(w.passes), 2)
	finishBindingSchedulePass(w.t, ctx, w.BindingWorkQueue, p)
	return p, nil
}

func checkPreviousStartupHandoff(t *testing.T, r protocolRig) {
	t.Helper()
	old := kanamepg.NewBindingWorkQueue(r.runtime, "original").ForRelease("release-old")
	previous, err := old.StartBindingPass(r.ctx, "startup", time.Minute)
	require.NoError(t, err)
	require.Positive(t, previous.Size)
	w := &startupCompleter{BindingWorkQueue: kanamepg.NewBindingWorkQueue(r.runtime, "replacement").ForRelease("release-new"), t: t}
	var log bytes.Buffer
	runner := seed.NewBackfillRunner(nil, nil, seed.BackfillConfig{Work: w, Interval: time.Minute, Logger: slog.New(slog.NewJSONHandler(&log, nil))})
	res, err := runner.RunOnce(r.ctx)
	require.NoError(t, err)
	require.True(t, res.Executed)
	require.False(t, res.PreviousOrigin)
	require.Len(t, res.StartupOrigin, 64)
	require.Len(t, w.passes, 2)
	require.Equal(t, previous.ID, w.passes[0].ID)
	require.NotEqual(t, previous.ID, w.passes[1].ID)
	events := json.NewDecoder(&log)
	for i, p := range w.passes {
		var event struct {
			Pass     string `json:"pass_id"`
			Observer string `json:"observer_trigger"`
			Origin   string `json:"startup_origin"`
		}
		require.NoError(t, events.Decode(&event))
		require.Equal(t, p.ID, event.Pass)
		require.Equal(t, "startup", event.Observer)
		if i == 0 {
			require.Empty(t, event.Origin)
		} else {
			require.Equal(t, res.StartupOrigin, event.Origin)
		}
	}
	require.False(t, events.More())
	var reports int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname.binding_reconcile_report
		WHERE pass_id IN ($1, $2) AND examined=expected AND expected=converged AND witnessed=expected`,
		previous.ID, w.passes[1].ID).Scan(&reports))
	require.Equal(t, 2, reports)
}
