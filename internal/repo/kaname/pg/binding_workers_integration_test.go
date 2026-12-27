// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type bindingWorkerAttempt struct {
	pod string
	id  domain.AccessBindingID
	err error
}

type bindingWorkerGate struct {
	*reconcile.Reconciler
	pod     string
	targets map[domain.AccessBindingID]bool
	entered chan<- bindingWorkerAttempt
	release <-chan struct{}
}

func (e *bindingWorkerGate) ConvergeBinding(ctx context.Context, id domain.AccessBindingID) error {
	err := e.Reconciler.ConvergeBinding(ctx, id)
	if !e.targets[id] {
		return err
	}
	// Stop after the real writer has committed and before the worker acknowledges
	// its claim. A replay of this work must not emit another copy of the grant.
	e.entered <- bindingWorkerAttempt{pod: e.pod, id: id, err: err}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-e.release:
		return err
	}
}

type runningBindingWorker struct {
	work   *kanamepg.BindingWorkQueue
	engine *reconcile.Reconciler
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

func startBindingWorker(t *testing.T, r protocolRig, gate *bindingWorkerGate) *runningBindingWorker {
	t.Helper()
	ctx, cancel := context.WithCancel(r.ctx)
	running := &runningBindingWorker{
		work: kanamepg.NewBindingWorkQueue(r.runtime, gate.pod), engine: gate.Reconciler,
		ctx: ctx, cancel: cancel, done: make(chan struct{}),
	}
	adapter := kanamepg.NewReconcileAdapter(r.runtime, rolePolicyCatalog(t, r))
	worker := seed.NewReconcileWorker(gate, adapter, seed.ReconcileWorkerConfig{
		Work: running.work, BindingTimeout: time.Minute, InitialSweepViaConvergence: true,
		SweepInterval: time.Hour, DrainInterval: time.Hour, Logger: slog.Default(),
	})
	go func() {
		running.err = worker.Run(ctx)
		close(running.done)
	}()
	t.Cleanup(func() {
		cancel()
		running.awaitStop(t)
	})
	return running
}

func (r *runningBindingWorker) awaitStop(t *testing.T) {
	t.Helper()
	select {
	case <-r.done:
		require.NoError(t, r.err)
	case <-time.After(5 * time.Second):
		t.Error("binding worker did not stop after cancellation")
	}
}

type bindingWorkerReceipt struct {
	pod, holder, pass, result                string
	requested, completed, successes, retries int64
}

func readBindingWorkerReceipt(r protocolRig, id domain.AccessBindingID) (bindingWorkerReceipt, error) {
	var row bindingWorkerReceipt
	err := r.runtime.QueryRow(r.ctx, `SELECT coalesce(last_worker,''),coalesce(holder,''),coalesce(pass_id::text,''),
           coalesce(pass_result,''),requested,completed,successes,recoveries
           FROM kaname.binding_reconcile_work WHERE binding_id=$1`, id).
		Scan(&row.pod, &row.holder, &row.pass, &row.result, &row.requested, &row.completed, &row.successes, &row.retries)
	return row, err
}

func bindingWorkerJournal(t *testing.T, r protocolRig, uid string) []int64 {
	t.Helper()
	var ids []int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT coalesce(array_agg(id ORDER BY id), ARRAY[]::bigint[])
		FROM kaname.fga_outbox WHERE payload->>'user'=$1 AND payload->>'object' LIKE 'iam_group:%'`,
		"user:"+uid).Scan(&ids))
	return ids
}

func assertBindingWorkerGrant(t *testing.T, r protocolRig, id domain.AccessBindingID, uid, granted string, groups ...string) {
	t.Helper()
	var actual []string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT coalesce(array_agg(object ORDER BY object), ARRAY[]::text[])
		FROM kaname.access_binding_emitted_tuples WHERE binding_id=$1 AND fga_user=$2 AND relation='v_get'`,
		id, "user:"+uid).Scan(&actual))
	require.Equal(t, []string{"iam_group:" + granted}, actual,
		"the ledger must contain exactly one grant and no old or cross-account grant")
	require.Equal(t, 1, stageCount(t, r, id), "only the selected group is an active member of this binding")
	for _, gid := range groups {
		groupLifecycleAccess(t, r, gid, uid, gid == granted)
	}
}

func TestBindingWorkersActiveActive(t *testing.T) {
	r := writerProtocolRig(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	r.ctx = ctx

	initial := stageSeedGroups(t, r, r.a, 1, "blue")[0]
	replacement := stageSeedGroups(t, r, r.a, 1, "red")[0]
	foreign := stageSeedGroups(t, r, r.b, 1, "blue")[0]
	const replicas = 3
	const slots = 2
	require.Equal(t, slots, seed.BindingConsumerSlots)
	// Stop every consumer between the real commit and ACK. One pod may
	// own two distinct attempts, including when both need a takeover.
	bindings := make([]domain.AccessBindingID, replicas*slots)
	for i := range bindings {
		account := r.a
		if i == len(bindings)-1 {
			account = r.b
		}
		bindings[i] = stageBinding(t, r, account, true)
	}
	targets := make(map[domain.AccessBindingID]bool, len(bindings))
	subjects := make(map[domain.AccessBindingID]string, len(bindings))
	for _, id := range bindings {
		targets[id] = true
		var user string
		require.NoError(t, r.runtime.QueryRow(ctx, `SELECT subject_id FROM kaname.access_bindings WHERE id=$1`, id).Scan(&user))
		subjects[id] = user
		require.Zero(t, stageCount(t, r, id))
	}
	editor := seedMemberUser(t, ctx, r.admin, r.a, "binding-workers-editor")
	_, err := r.admin.Exec(ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, editor)
	require.NoError(t, err)
	groupMetadataEditorBinding(t, r, editor, "binding_workers_editor", "update", "get", "list")
	ops := operations.NewRepo(r.runtime, "kaname")
	update := groupapp.NewUpdateGroupUseCase(r.repo, ops).WithLifecycleWriter(membershipParticipant(t, r))
	groupapp.NewHandler(nil, update, nil, nil, nil, nil, nil, nil).WithEnrolledGroupMetadata(enrolledGroupMetadata(t, r))
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(ctx, r.bundle))

	var inventory int
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*) FROM kaname.access_bindings WHERE status='ACTIVE'`).Scan(&inventory))
	entered := make(chan bindingWorkerAttempt, len(bindings))
	release := make(chan struct{})
	workers := make(map[string]*runningBindingWorker, replicas)
	for i := range replicas {
		pod := fmt.Sprintf("binding-worker-%d", i)
		workers[pod] = startBindingWorker(t, r, &bindingWorkerGate{
			Reconciler: bindingStageEngine(t, r, nil), pod: pod, targets: targets, entered: entered, release: release,
		})
	}
	first := workers["binding-worker-0"]
	observerResult := make(chan error, 1)
	runPass := func(worker *runningBindingWorker, ctx context.Context) (seed.BackfillResult, error) {
		runner := seed.NewBackfillRunner(worker.engine, kanamepg.NewBackfillAdapter(r.runtime), seed.BackfillConfig{
			Work: worker.work, Interval: time.Hour, Logger: slog.New(slog.DiscardHandler),
		})
		return runner.RunOnce(ctx)
	}
	go func() {
		_, err := runPass(first, first.ctx)
		observerResult <- err
	}()

	held := make(map[domain.AccessBindingID]string, len(bindings))
	counts := make(map[string]int, replicas)
	var pass string
	journal := make(map[domain.AccessBindingID][]int64, len(bindings))
	for range bindings {
		select {
		case got := <-entered:
			require.NoError(t, got.err)
			require.Contains(t, workers, got.pod)
			require.NotContains(t, held, got.id)
			held[got.id] = got.pod
			counts[got.pod]++
			row, err := readBindingWorkerReceipt(r, got.id)
			require.NoError(t, err)
			require.Equal(t, got.pod, row.holder)
			require.Zero(t, row.successes, "the real commit is ahead of the queue acknowledgement")
			require.NotEmpty(t, row.pass)
			if pass == "" {
				pass = row.pass
			}
			require.Equal(t, pass, row.pass)
			journal[got.id] = bindingWorkerJournal(t, r, subjects[got.id])
			require.NotEmpty(t, journal[got.id], "the permission was written before cancellation")
		case err := <-observerResult:
			t.Fatalf("the initial P8 observer exited before all six claims: %v", err)
		case <-ctx.Done():
			t.Fatal("all three replicas must independently materialize two items from the same pass")
		}
	}
	for pod := range workers {
		require.Equal(t, slots, counts[pod], "concurrent claims on %s", pod)
	}

	first.cancel()
	first.awaitStop(t)
	select {
	case err := <-observerResult:
		require.ErrorIs(t, err, context.Canceled)
	case <-ctx.Done():
		t.Fatal("the original pass observer did not cancel")
	}
	for id, pod := range held {
		if pod == "binding-worker-0" {
			before, err := readBindingWorkerReceipt(r, id)
			require.NoError(t, err)
			require.Equal(t, pod, before.holder)
			require.Less(t, before.completed, before.requested)
			require.Empty(t, before.result)
		}
	}

	close(release)
	result, err := runPass(workers["binding-worker-1"], ctx)
	require.NoError(t, err)
	require.True(t, result.Executed)
	require.Equal(t, inventory, result.BindingsExamined)
	require.Equal(t, inventory, result.BindingsReconciled)
	require.Zero(t, result.BindingsFailed)
	require.Zero(t, result.BindingsDeferred)
	var observed, matching, measured, recovered int
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*),
		count(*) FILTER(WHERE EXISTS (
			SELECT FROM kaname.binding_reconcile_completion c
			WHERE (c.binding_id,c.generation,c.worker,c.claimed_at,c.outcome)
				=(o.binding_id,o.generation,o.worker,o.claimed_at,o.outcome) AND c.xmin=o.xmin)),
		count(*) FILTER(WHERE jsonb_array_length(attempts)>0 AND
			(attempts->-1->>'lock_wait_ns')::bigint>0 AND
			(attempts->-1->>'lock_hold_ns')::bigint >= (attempts->-1->>'apply_ns')::bigint AND
			(attempts->-1->>'apply_ns')::bigint>0 AND pool_capacity>=pool_in_use AND pool_wait_ns>=0 AND
			attempts->-1 ? 'staged_reached' AND
			attempts->-1->'staged' ?& ARRAY['primary_acquire_ns','rr_spool_setup_ns','rr_capture_ns','rr_verify_ns',
				'before_writer_admission_ns','epoch_guard_ns','writer_prepare_ns','spool_reset_ns','spool_close_ns','after_spool_close_ns']
			AND NOT (attempts->-1->'staged' ? 'spool_hijack_ns')),
		count(*) FILTER(WHERE recovered AND attempts='[]'::jsonb)
		FROM kaname.binding_reconcile_observation o WHERE binding_id=ANY($1::text[])
			AND outcome='converged'`, bindings).Scan(&observed, &matching, &measured, &recovered))
	require.Equal(t, len(bindings), observed, "a cancelled or lost claim is not an ACK")
	require.Equal(t, observed, matching, "each observation and completion are committed by the same ACK")
	require.Equal(t, len(bindings)-slots, measured, "both live replicas recorded both transactions")
	require.Equal(t, slots, recovered, "a receipt replay must not fabricate a second lock duration")
	// Exercise the same aggregate query as Kind, including a replay after
	// lost ACK. The replay contributes a queue observation but no new lock.
	query, err := os.ReadFile("../../../../operator/test/kind/binding-observations.sql")
	require.NoError(t, err)
	var totals struct {
		Confirmed  int `json:"confirmed"`
		Unmatched  int `json:"unmatched"`
		Incomplete int `json:"incomplete"`
		Recovered  int `json:"recovered_receipts"`
		Timings    map[string]struct {
			Count int `json:"count"`
		} `json:"timings"`
	}
	require.NoError(t, r.runtime.QueryRow(ctx, string(query), int64(0), time.Now().Add(time.Minute).UnixNano()).Scan(&totals))
	require.Equal(t, inventory, totals.Confirmed)
	require.Zero(t, totals.Unmatched)
	require.Zero(t, totals.Incomplete)
	require.Equal(t, slots, totals.Recovered)
	require.Equal(t, inventory, totals.Timings["queue_ms"].Count)
	for _, phase := range []string{"lock_wait_ms", "lock_hold_ms", "apply_ms", "attempt_ms"} {
		require.GreaterOrEqual(t, totals.Timings[phase].Count, measured, phase)
	}
	for id, pod := range held {
		receipt, err := readBindingWorkerReceipt(r, id)
		require.NoError(t, err)
		require.Equal(t, pass, receipt.pass, "the new observer must finish the interrupted pass")
		require.Equal(t, receipt.requested, receipt.completed)
		require.EqualValues(t, 1, receipt.successes)
		require.Equal(t, seed.BindingConvergeOutcomeConverged, receipt.result)
		if pod == "binding-worker-0" {
			require.NotEqual(t, pod, receipt.pod)
			require.Contains(t, []string{"binding-worker-1", "binding-worker-2"}, receipt.pod)
			require.EqualValues(t, 1, receipt.retries)
		} else {
			require.Equal(t, pod, receipt.pod)
			require.Zero(t, receipt.retries)
		}
		require.Equal(t, journal[id], bindingWorkerJournal(t, r, subjects[id]), "reclaimed work must not emit duplicate rights")
	}
	assertGrants := func(accountAGroup string) {
		t.Helper()
		for i, id := range bindings {
			expected := accountAGroup
			if i == len(bindings)-1 {
				expected = foreign
			}
			assertBindingWorkerGrant(t, r, id, subjects[id], expected, initial, replacement, foreign)
		}
	}
	assertGrants(initial)

	// Mutate real selector inputs through the installed metadata writer. Hold
	// the object-drain tick out of this test so only the distributed selector
	// sweep can advance the binding receipts or update the emitted ledger.
	for _, change := range []struct {
		group string
		tier  domain.LabelVal
	}{{initial, "red"}, {replacement, "blue"}} {
		op, err := update.Execute(declarerCtx(ctx, editor), groupapp.UpdateGroupInput{
			ID: domain.GroupID(change.group), Labels: domain.Labels{"tier": change.tier}, UpdateMask: []string{"labels"},
		})
		require.NoError(t, err)
		require.Nil(t, awaitOperation(t, ctx, ops, op.ID).Error)
	}
	for _, id := range bindings[:len(bindings)-1] {
		require.True(t, ledgerHasTuple(t, ctx, r.runtime, id, "user:"+subjects[id], "v_get", "iam_group:"+initial))
		require.False(t, ledgerHasTuple(t, ctx, r.runtime, id, "user:"+subjects[id], "v_get", "iam_group:"+replacement))
	}
	require.NoError(t, workers["binding-worker-2"].work.ScheduleSelectors(ctx, time.Hour))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		for _, id := range bindings {
			receipt, err := readBindingWorkerReceipt(r, id)
			if !assert.NoError(c, err) {
				continue
			}
			assert.EqualValues(c, 2, receipt.successes)
			assert.Equal(c, receipt.requested, receipt.completed)
			assert.Contains(c, []string{"binding-worker-1", "binding-worker-2"}, receipt.pod)
		}
	}, 20*time.Second, 100*time.Millisecond)
	assertGrants(replacement)
	// A subsequent successful attempt clears the live failure counter.
	// Both phases must have succeeded without exhausting a single claim.
	var failed int
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*) FROM kaname.binding_reconcile_observation
		WHERE outcome='failed'`).Scan(&failed))
	require.Zero(t, failed, "a later sweep must not hide an exhausted worker")
}
