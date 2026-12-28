// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// A single synchronous caller uses this tracer. Failures are injected at
// pgx query boundaries, independently of the application's request context.
type stageCleanupTrace struct {
	mode            string
	cancelRequest   context.CancelFunc
	commits, resets int
	stagePID        uint32
}

func (s *stageCleanupTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	switch {
	case strings.Contains(data.SQL, "CREATE TEMP TABLE kaname_binding_stage"):
		s.stagePID = conn.PgConn().PID()
		s.commits = 0
	case s.stagePID != 0 && strings.EqualFold(data.SQL, "commit"):
		s.commits++
		if s.mode == "commit-error" && s.commits == 2 {
			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			return cancelled
		}
	case data.SQL == "DISCARD TEMP":
		s.resets++
		switch s.mode {
		case "cancel-during-reset":
			s.cancelRequest()
		case "reset-error":
			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			return cancelled
		case "reset-timeout":
			<-ctx.Done()
		}
	}
	return ctx
}

func (*stageCleanupTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// A clean reused session and a fresh replacement must be indistinguishable
// to the next borrower except for the backend PID and prepared-plan cache.
func TestBindingStageSessionCleanup(t *testing.T) {
	for _, mode := range []string{"reuse", "reset-error", "reset-timeout", "cancel-during-reset", "commit-error", "early-return", "queued-empty", "queued-missing"} {
		t.Run(mode, func(t *testing.T) {
			r := writerProtocolRig(t)
			stageSeedGroups(t, r, r.a, 2, "blue")
			id := stageBinding(t, r, r.a, false)
			trace := &stageCleanupTrace{mode: mode}
			cfg := r.runtime.Config()
			cfg.MaxConns = 1
			cfg.MinConns = 0
			cfg.ConnConfig.Tracer = trace
			pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
			require.NoError(t, err)
			t.Cleanup(pool.Close)
			single := r
			single.runtime = pool
			single.repo = kanamepg.New(pool, nil)
			engine := bindingStageEngine(t, single, nil)
			checkSession := func() (uint32, string) {
				t.Helper()
				require.Zero(t, pool.Stat().AcquiredConns())
				var pid uint32
				var name, path string
				var clean bool
				require.NoError(t, pool.QueryRow(r.ctx, `SELECT pg_backend_pid(),session_user,current_setting('search_path'),
					current_user=session_user AND NOT EXISTS(SELECT FROM pg_catalog.pg_class WHERE relnamespace=pg_my_temp_schema())
					AND NOT EXISTS(SELECT FROM pg_catalog.pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory')`).Scan(&pid, &name, &path, &clean))
				require.Equal(t, r.role, name)
				require.True(t, clean)
				return pid, path
			}
			before, path := checkSession()
			queue := kanamepg.NewBindingWorkQueue(r.runtime, "session-cleanup")
			sweep := func(event int64) {
				t.Helper()
				require.NoError(t, queue.RequestBinding(r.ctx, id, event))
				job, e := queue.ClaimBinding(r.ctx, 15*time.Second)
				require.NoError(t, e)
				require.Equal(t, id, job.ID)
				job.Observation = &seed.BindingObservation{}
				request, cancel := context.WithCancel(r.ctx)
				defer cancel()
				trace.cancelRequest = cancel
				require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(request, job), id))
				if trace.mode == "cancel-during-reset" {
					require.ErrorIs(t, request.Err(), context.Canceled)
				}
				require.Len(t, job.Observation.Attempts, 1)
				attempt := job.Observation.Attempts[0]
				require.NotNil(t, attempt.Staged)
				require.NotNil(t, attempt.Staged.SpoolReset)
				require.NotNil(t, attempt.Staged.SpoolClose)
				require.Equal(t, trace.mode != "reuse", attempt.Staged.SpoolHijack != nil)
				ok, e := queue.FinishBinding(r.ctx, job, seed.BindingConvergeOutcomeConverged)
				require.NoError(t, e)
				require.True(t, ok)
				var count int
				require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*) FROM kaname.binding_reconcile_completion
					WHERE binding_id=$1 AND generation=$2 AND outcome='converged'`, id, job.Generation).Scan(&count))
				require.Equal(t, 1, count)
				require.Equal(t, 2, stageCount(t, r, id))
			}
			switch mode {
			case "commit-error":
				require.Error(t, engine.ReconcileBinding(r.ctx, id))
				require.Equal(t, 2, trace.commits)
				require.Zero(t, trace.resets)
				require.Zero(t, stageCount(t, r, id))
			case "queued-empty":
				account, _ := emptyAccountFixture(t, r)
				require.NoError(t, bindingStageEngine(t, r, nil).ConvergeBinding(r.ctx, account))
				job := emptyAccountClaim(t, r, queue, account, 1)
				require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, job), job.ID))
				require.Len(t, job.Observation.Attempts, 1)
				require.True(t, job.Observation.Attempts[0].EmptyAccount)
				require.Equal(t, 1, trace.resets)
				verifyEmptyAccountCommitted(t, r, job, 1)
				ok, err := queue.FinishBinding(r.ctx, job, seed.BindingConvergeOutcomeConverged)
				require.NoError(t, err)
				require.True(t, ok)
			case "queued-missing":
				job := emptyAccountClaim(t, r, queue, "no-such-binding", 1)
				require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, job), job.ID))
				require.Equal(t, 1, trace.commits)
				require.Zero(t, trace.resets)
				ok, err := queue.FinishBinding(r.ctx, job, seed.BindingConvergeOutcomeConverged)
				require.NoError(t, err)
				require.True(t, ok)
			case "early-return":
				require.NoError(t, engine.ReconcileBinding(r.ctx, "no-such-binding"))
				require.Zero(t, trace.resets)
				require.Zero(t, stageCount(t, r, id))
			default:
				sweep(1)
				require.Equal(t, 1, trace.resets)
			}
			require.Equal(t, before, trace.stagePID)
			after, nextPath := checkSession()
			require.Equal(t, path, nextPath)
			require.Equal(t, mode == "reuse" || mode == "queued-empty", after == before)
			trace.mode = "reuse"
			sweep(2)
			require.Equal(t, after, trace.stagePID)
			next, nextPath := checkSession()
			require.Equal(t, path, nextPath)
			require.Equal(t, after, next)
		})
	}
}
