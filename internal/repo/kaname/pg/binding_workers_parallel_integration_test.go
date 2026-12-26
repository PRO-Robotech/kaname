// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type bindingParallelGate struct {
	entered atomic.Bool
	release chan struct{}
}

type bindingParallelSnapshot struct {
	pod            string
	id             domain.AccessBindingID
	pid            int32
	repeatableRead bool
	accounts       any
}

type bindingParallelTracer struct {
	pod     string
	gates   map[domain.AccessBindingID]*bindingParallelGate
	reached chan<- bindingParallelSnapshot
	rr      sync.Map
}

func (b *bindingParallelTracer) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	claim, ok := seed.BindingClaimFromContext(ctx)
	gate := b.gates[claim.ID]
	if !ok || gate == nil {
		return ctx
	}
	pid := int32(conn.PgConn().PID())
	switch data.SQL {
	case "begin isolation level repeatable read":
		b.rr.Store(pid, struct{}{})
	case "SELECT kaname.authority_binding_epoch_read($1::text[])":
		// The real snapshot and temporary command spool already exist. The
		// final RR verification, RR commit and writer admission are ahead.
		_, repeatableRead := b.rr.LoadAndDelete(pid)
		if gate.entered.Swap(true) {
			return ctx
		}
		select {
		case b.reached <- bindingParallelSnapshot{pod: b.pod, id: claim.ID, pid: pid, repeatableRead: repeatableRead, accounts: data.Args[0]}:
		case <-ctx.Done():
			return ctx
		}
		select {
		case <-gate.release:
		case <-ctx.Done():
		}
	}
	return ctx
}

func (*bindingParallelTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestBindingWorkersIndependentSnapshots(t *testing.T) {
	r := writerProtocolRig(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	r.ctx = ctx
	const replicas, slots = 3, 2
	require.Equal(t, slots, seed.BindingConsumerSlots)

	type fixture struct{ account, user, group string }
	ids := make([]domain.AccessBindingID, 0, replicas*slots)
	bindings := make(map[domain.AccessBindingID]fixture, replicas*slots)
	gates := make(map[domain.AccessBindingID]*bindingParallelGate, replicas*slots)
	for i := range replicas * slots {
		_, account := kac127SeedUserAndAccount(t, ctx, r.admin, fmt.Sprintf("parallel%d", i))
		group := stageSeedGroups(t, r, account, 1, "parallel")[0]
		id := stageBinding(t, r, account, false)
		var user string
		require.NoError(t, r.runtime.QueryRow(ctx, `SELECT subject_id FROM kaname.access_bindings WHERE id=$1`, id).Scan(&user))
		ids = append(ids, id)
		bindings[id] = fixture{account: account, user: user, group: group}
		gates[id] = &bindingParallelGate{release: make(chan struct{})}
	}
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(ctx, r.bundle))

	// Each replica gets one real engine and its own pool, shared by both
	// consumers. P8 claims and account-anchored grants use the normal paths.
	reached := make(chan bindingParallelSnapshot, len(bindings))
	workers := make(map[string]*runningBindingWorker, replicas)
	for i := range replicas {
		pod := fmt.Sprintf("binding-parallel-%d", i)
		podRig := r
		cfg := r.runtime.Config()
		cfg.ConnConfig.Tracer = &bindingParallelTracer{pod: pod, gates: gates, reached: reached}
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		require.NoError(t, err)
		t.Cleanup(pool.Close)
		podRig.runtime = pool
		podRig.repo = kanamepg.New(pool, nil)
		workers[pod] = startBindingWorker(t, podRig, &bindingWorkerGate{
			pod: pod, Reconciler: bindingStageEngine(t, podRig, nil),
		})
	}
	var inventory int
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*) FROM kaname.access_bindings WHERE status='ACTIVE'`).Scan(&inventory))
	queue := workers["binding-parallel-0"].work
	pass, err := queue.StartBindingPass(ctx, "startup", time.Hour)
	require.NoError(t, err)
	require.Equal(t, inventory, pass.Size)

	held := make(map[domain.AccessBindingID]bindingParallelSnapshot, len(bindings))
	counts := make(map[string]int, replicas)
	pids := make([]int32, 0, len(bindings))
	wait, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	for range bindings {
		select {
		case snap := <-reached:
			require.Contains(t, bindings, snap.id)
			require.NotContains(t, held, snap.id)
			require.NotContains(t, pids, snap.pid)
			require.True(t, snap.repeatableRead, "stage backend must begin a REPEATABLE READ transaction")
			require.Equal(t, []string{bindings[snap.id].account}, snap.accounts, "scope before writer admission")
			row, err := readBindingWorkerReceipt(r, snap.id)
			require.NoError(t, err)
			require.Equal(t, pass.ID, row.pass)
			require.Equal(t, snap.pod, row.holder)
			require.Zero(t, row.successes)
			require.Zero(t, stageCount(t, r, snap.id))
			held[snap.id] = snap
			counts[snap.pod]++
			pids = append(pids, snap.pid)
		case <-wait.Done():
			t.Fatalf("only %d of %d PostgreSQL snapshots reached the pre-writer barrier: %v", len(held), len(bindings), counts)
		}
	}
	for pod := range workers {
		require.Equal(t, slots, counts[pod], "concurrent snapshots on %s", pod)
	}

	var active, writerLocks int
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_stat_activity
		WHERE pid=ANY($1::int[]) AND state='idle in transaction' AND backend_xmin IS NOT NULL`, pids).Scan(&active))
	require.Equal(t, len(bindings), active, "all six independent snapshots must be live at the same time")
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_locks l
		LEFT JOIN pg_catalog.pg_class c ON c.oid=l.relation
		LEFT JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		WHERE l.pid=ANY($1::int[]) AND (l.locktype='advisory' OR (n.nspname='kaname' AND l.mode<>'AccessShareLock'))`, pids).Scan(&writerLocks))
	require.Zero(t, writerLocks, "only read locks on business tables while the snapshots are held")

	// Leave one snapshot held while every other account commits and ACKs,
	// including work in the remaining slot of the same replica.
	var paused bindingParallelSnapshot
	for id, snap := range held {
		if snap.pid == pids[0] {
			paused = snap
			continue
		}
		close(gates[id].release)
	}
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		for id, snap := range held {
			if id == paused.id {
				continue
			}
			row, err := readBindingWorkerReceipt(r, id)
			if assert.NoError(c, err) {
				assert.Equal(c, snap.pod, row.pod, "binding %s", id)
				assert.Equal(c, row.requested, row.completed, "binding %s", id)
				assert.Equal(c, seed.BindingConvergeOutcomeConverged, row.result, "binding %s", id)
			}
		}
	}, 20*time.Second, 100*time.Millisecond)
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_stat_activity
		WHERE pid=$1 AND state='idle in transaction' AND backend_xmin IS NOT NULL`, paused.pid).Scan(&active))
	require.Equal(t, 1, active)
	require.Zero(t, stageCount(t, r, paused.id))
	close(gates[paused.id].release)

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		result, done, err := queue.ReadBindingPass(ctx, pass)
		if assert.NoError(c, err) && assert.True(c, done) {
			assert.Equal(c, inventory, result.BindingsReconciled)
			assert.Zero(c, result.BindingsFailed)
			assert.Zero(c, result.BindingsDeferred)
		}
	}, 20*time.Second, 100*time.Millisecond)
	var failed, singleAttempt int
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*) FILTER (WHERE outcome='failed'),
		count(*) FILTER (WHERE binding_id=ANY($1::text[]) AND outcome='converged'
			AND jsonb_array_length(attempts)=1 AND NOT recovered)
		FROM kaname.binding_reconcile_observation`, ids).Scan(&failed, &singleAttempt))
	require.Zero(t, failed, "a later success must not hide a failed claim")
	require.Equal(t, len(bindings), singleAttempt, "each independent snapshot must converge without a retry or takeover")

	for id, f := range bindings {
		assertBindingWorkerGrant(t, r, id, f.user, f.group)
	}
	tx, err := r.runtime.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	var at time.Time
	require.NoError(t, tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at))
	asker := relverdict.NewSemanticTransactionAsker(tx, r.bundle, at)
	for _, f := range bindings {
		for _, target := range bindings {
			allowed, err := asker.Allowed(ctx, "user:"+f.user, "iam_group", target.group, "v_get", nil)
			require.NoError(t, err)
			require.Equal(t, f.group == target.group, allowed, "native Check for %s on %s", f.user, target.group)
		}
	}
	require.NoError(t, tx.Rollback(ctx))
}
