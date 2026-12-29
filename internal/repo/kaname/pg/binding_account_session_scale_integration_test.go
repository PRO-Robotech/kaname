// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

type sessionScaleOwner struct {
	binding    domain.AccessBindingID
	generation int64
}

func seedSessionScaleOwners(t *testing.T, r protocolRig, seat *kanamepg.Repository) []sessionScaleOwner {
	t.Helper()
	const cohortSize = 12
	base := context.WithoutCancel(r.ctx)
	owners := make([]sessionScaleOwner, 0, cohortSize)
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "session-scale-warmup")
	for i := range cohortSize {
		r := bindingFunctionalRequestRig(t, r, base)
		registrar, _, _ := admissionRegistrar(t, r, regStore{inner: personalBootstrapRegistrationStore(t, r, seat)})
		out := registerProjectInviteUser(t, r, registrar, fmt.Sprintf("binding-scale-%02d@example.invalid", i))
		require.False(t, out.Invited)
		var owner sessionScaleOwner
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT b.id,w.requested
			FROM ONLY kaname.access_bindings b JOIN ONLY kaname.binding_reconcile_work w ON w.binding_id=b.id
			JOIN ONLY kaname.accounts a ON a.id=b.resource_id
			WHERE b.resource_type='account' AND b.resource_id=$1 AND a.owner_user_id=b.subject_id
			  AND b.subject_id=$2 AND b.role_id=$3 AND b.target='{"allInScope":true}'::jsonb AND b.status='ACTIVE'`,
			out.View.User.AccountID, out.View.User.ID, domain.OwnerRoleID).Scan(&owner.binding, &owner.generation))
		claim, err := queue.ClaimBinding(r.ctx, time.Minute)
		require.NoError(t, err)
		require.True(t, claim.ID == owner.binding)
		require.Equal(t, owner.generation, claim.Generation)
		claim.Observation = &seed.BindingObservation{}
		require.NoError(t, bindingStageEngine(t, r, nil).ConvergeBinding(seed.WithBindingClaim(r.ctx, claim), owner.binding))
		verificationFinishClaim(t, r, queue, claim)
		owners = append(owners, owner)
	}
	return owners
}

type sessionScaleWorker struct {
	pool   *pgxpool.Pool
	queue  *kanamepg.BindingWorkQueue
	engine *reconcile.Reconciler
	pid    uint32
}

type sessionScaleSample struct {
	claim             seed.BindingClaim
	started, finished time.Time
	err               error
	ack               bool
	rr                sessionScaleRRObservation
}

const (
	sessionScaleRREpoch = iota
	sessionScaleRRCapture
	sessionScaleRRPublication
	sessionScaleRRStageCount
)

type sessionScaleRRStage struct {
	calls, successes int
	elapsed          time.Duration
}

type sessionScaleRRObservation [sessionScaleRRStageCount]sessionScaleRRStage

type sessionScaleRRObservationKey struct{}
type sessionScaleRRQueryKey struct{}

type sessionScaleRRQuery struct {
	stage   *sessionScaleRRStage
	started time.Time
}

type sessionScaleRRTracer struct{}

func (sessionScaleRRTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	observation, ok := ctx.Value(sessionScaleRRObservationKey{}).(*sessionScaleRRObservation)
	if !ok {
		return ctx
	}
	var phase int
	switch {
	case query.SQL == "SELECT kaname.authority_binding_epoch_read($1::text[])":
		phase = sessionScaleRREpoch
	case strings.Contains(query.SQL, "FROM kaname.authority_binding_stage_capture_scoped_delta_v1("):
		phase = sessionScaleRRCapture
	case strings.Contains(query.SQL, "FROM kaname.authority_binding_stage_mark_publication_v1("):
		phase = sessionScaleRRPublication
	default:
		return ctx
	}
	stage := &observation[phase]
	stage.calls++
	return context.WithValue(ctx, sessionScaleRRQueryKey{}, sessionScaleRRQuery{stage: stage, started: time.Now()})
}

func (sessionScaleRRTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	query, ok := ctx.Value(sessionScaleRRQueryKey{}).(sessionScaleRRQuery)
	if ok && data.Err == nil {
		query.stage.elapsed += time.Since(query.started)
		query.stage.successes++
	}
}

// A non-nil tracer must support BatchTracer to preserve the binding command batch path.
func (sessionScaleRRTracer) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return ctx
}

func (sessionScaleRRTracer) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}
func (sessionScaleRRTracer) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData)     {}

func prepareSessionScale(t *testing.T, r protocolRig, width int) []sessionScaleWorker {
	t.Helper()
	workers := make([]sessionScaleWorker, width)
	seen := make(map[uint32]bool, width)
	for i := range workers {
		cfg := r.runtime.Config()
		cfg.MaxConns, cfg.MinConns = 1, 0
		require.True(t, cfg.ConnConfig.Tracer == nil, "measured worker pool already has a tracer")
		cfg.ConnConfig.Tracer = sessionScaleRRTracer{}
		pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
		require.NoError(t, err)
		t.Cleanup(pool.Close)
		worker := r
		worker.runtime, worker.repo = pool, kanamepg.New(pool, nil)
		engine := bindingStageEngine(t, worker, nil)
		workerID := fmt.Sprintf("owner-session-scale-%d", i)
		workers[i] = sessionScaleWorker{pool: pool, queue: kanamepg.NewBindingWorkQueue(pool, workerID),
			engine: engine, pid: sessionScaleBackend(t, r.ctx, pool)}
		require.False(t, seen[workers[i].pid])
		seen[workers[i].pid] = true
	}
	return workers
}

func sessionScaleBackend(t *testing.T, ctx context.Context, pool *pgxpool.Pool) uint32 {
	t.Helper()
	c, err := pool.Acquire(ctx)
	require.NoError(t, err)
	defer c.Release()
	return c.Conn().PgConn().PID()
}

func (w sessionScaleWorker) reconcile(ctx context.Context, s *sessionScaleSample) {
	s.started = time.Now()
	s.claim, s.err = w.queue.ClaimBinding(ctx, time.Minute)
	if s.err != nil || s.claim.ID == "" {
		return
	}
	s.claim.Observation = &seed.BindingObservation{}
	sweepCtx := context.WithValue(ctx, sessionScaleRRObservationKey{}, &s.rr)
	s.err = w.engine.SweepBinding(seed.WithBindingClaim(sweepCtx, s.claim), s.claim.ID)
	if s.err != nil {
		return
	}
	s.ack, s.err = w.queue.FinishBinding(ctx, s.claim, seed.BindingConvergeOutcomeConverged)
	s.finished = time.Now()
}

// All requests are queued before timing the first ClaimBinding to the last
// FinishBinding. Each worker processes its own share without waiting for the
// others. Keep probes and duplicate ACK checks outside the timed group.
func runSessionScaleTrial(t *testing.T, r protocolRig, workers []sessionScaleWorker, owners []sessionScaleOwner) {
	t.Helper()
	// Keep the enqueue path off every measured session, including worker zero.
	producer := kanamepg.NewBindingWorkQueue(r.runtime, "session-scale-producer")
	width := len(workers)
	expected := make(map[domain.AccessBindingID]int64, len(owners))
	for i := range owners {
		owners[i].generation++
		expected[owners[i].binding] = owners[i].generation
		require.NoError(t, producer.RequestBinding(r.ctx, owners[i].binding, owners[i].generation))
	}
	start := make(chan struct{})
	out := make([]sessionScaleSample, len(owners))
	var wg sync.WaitGroup
	for i, worker := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := i; j < len(out); j += width {
				worker.reconcile(r.ctx, &out[j])
				if !out[j].ack || out[j].err != nil {
					return
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	var first, last time.Time
	var verify, latency []time.Duration
	var sumWait, sumHold, sumVerify time.Duration
	var rrTotals sessionScaleRRObservation
	for i, s := range out {
		require.NoError(t, s.err)
		require.True(t, s.ack, "missing receipt for worker %d", i%width)
		require.Empty(t, s.claim.Pass)
		generation, ok := expected[s.claim.ID]
		require.True(t, ok, "unexpected or repeated grant")
		require.Equal(t, generation, s.claim.Generation)
		delete(expected, s.claim.ID)
		require.Len(t, s.claim.Observation.Attempts, 1)
		a := s.claim.Observation.Attempts[0]
		require.Equal(t, "accounts", a.Path)
		require.True(t, a.EmptyAccount)
		require.NotNil(t, a.Staged)
		require.NotNil(t, a.Staged.RRVerify)
		for phase, name := range [sessionScaleRRStageCount]string{
			sessionScaleRREpoch:       "epoch_read",
			sessionScaleRRCapture:     "capture_scoped_delta",
			sessionScaleRRPublication: "mark_publication",
		} {
			stage := s.rr[phase]
			require.Equal(t, 1, stage.calls, "completion %d: %s calls", i+1, name)
			require.Equal(t, 1, stage.successes, "completion %d: %s successes", i+1, name)
			rrTotals[phase].calls += stage.calls
			rrTotals[phase].elapsed += stage.elapsed
		}
		sumWait += a.LockWait
		sumHold += a.LockHold
		sumVerify += *a.Staged.RRVerify
		verify = append(verify, *a.Staged.RRVerify)
		require.True(t, s.finished.After(s.started))
		if first.IsZero() || s.started.Before(first) {
			first = s.started
		}
		if s.finished.After(last) {
			last = s.finished
		}
		latency = append(latency, s.finished.Sub(s.started))
		duplicate, err := workers[i%width].queue.FinishBinding(r.ctx, s.claim, seed.BindingConvergeOutcomeConverged)
		require.NoError(t, err)
		require.False(t, duplicate)
		var n int
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.binding_reconcile_completion c
            JOIN ONLY kaname.binding_reconcile_work w ON w.binding_id=c.binding_id AND w.completed=c.generation AND w.applied_generation=c.generation
            WHERE c.binding_id=$1 AND c.generation=$2 AND c.outcome='converged' AND c.worker=$3`,
			s.claim.ID, s.claim.Generation, fmt.Sprintf("owner-session-scale-%d", i%width)).Scan(&n))
		require.Equal(t, 1, n)
	}
	require.Empty(t, expected)
	for _, worker := range workers {
		require.True(t, worker.pid == sessionScaleBackend(t, r.ctx, worker.pool), "measured worker changed PostgreSQL backend")
	}
	elapsed := last.Sub(first)
	require.Positive(t, elapsed)
	slices.Sort(verify)
	slices.Sort(latency)
	t.Logf("PG16 workers=%d completions=%d elapsed=%s rate=%.3f latency_median=%s latency_max=%s verify_median=%s verify_max=%s verify_total=%s wait_total=%s hold_total=%s",
		width, len(out), elapsed, float64(len(out))/elapsed.Seconds(), (latency[5]+latency[6])/2, latency[11],
		(verify[5]+verify[6])/2, verify[11], sumVerify, sumWait, sumHold)
	t.Logf("RRSQL workers=%d epoch_calls=%d epoch_total=%s capture_calls=%d capture_total=%s publication_calls=%d publication_total=%s verify_total=%s",
		width, rrTotals[sessionScaleRREpoch].calls, rrTotals[sessionScaleRREpoch].elapsed,
		rrTotals[sessionScaleRRCapture].calls, rrTotals[sessionScaleRRCapture].elapsed,
		rrTotals[sessionScaleRRPublication].calls, rrTotals[sessionScaleRRPublication].elapsed, sumVerify)
}

// Compare a fresh backend with three repeats and a fresh backend again.
// This is a controlled queue experiment on a single database. The product
// topology, invitations, HTTP issuance and its RPS budgets run separately.
func TestBindingAccountSessionScale(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	world, seat, _ := personalBootstrapTestRig(t, "active", false, nil)
	base := context.WithoutCancel(world.r.ctx)
	r := bindingFunctionalRequestRig(t, world.r, base)
	var version int
	require.NoError(t, r.runtime.QueryRow(r.ctx, "SELECT current_setting('server_version_num')::int/10000").Scan(&version))
	require.Equal(t, 16, version)
	owners := seedSessionScaleOwners(t, r, seat)
	require.Len(t, owners, 12)
	for _, size := range []struct {
		name  string
		width int
	}{
		{"start-1", 1}, {"up-3", 3}, {"up-5", 5}, {"down-3", 3}, {"down-1", 1},
	} {
		if !t.Run(size.name, func(t *testing.T) {
			group := r
			var cancel context.CancelFunc
			group.ctx, cancel = context.WithTimeout(base, 120*time.Second)
			defer cancel()
			workers := prepareSessionScale(t, group, size.width)
			for _, phase := range []string{"first", "reuse-1", "reuse-2", "reuse-3", "replace"} {
				if phase == "replace" {
					for _, w := range workers {
						w.pool.Close()
					}
					workers = prepareSessionScale(t, group, size.width)
				}
				if !t.Run(phase, func(t *testing.T) { runSessionScaleTrial(t, group, workers, owners) }) {
					t.FailNow()
				}
			}
		}) {
			t.FailNow()
		}
	}
}
