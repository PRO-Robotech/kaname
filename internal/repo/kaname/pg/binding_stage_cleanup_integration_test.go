// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

type bindingStageCleanupTrace struct {
	changeSource     func()
	interrupt        func(context.Context, uint32)
	stages           int
	conflicts        int
	conflictRollback bool
}

func (tr *bindingStageCleanupTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "CREATE TEMP TABLE kaname_binding_stage") {
		tr.stages++
	}
	if tr.changeSource != nil && strings.HasPrefix(q.SQL, "SELECT kaname.authority_protocol_enter") {
		tr.changeSource()
		tr.changeSource = nil
	}
	if q.SQL == "rollback" && tr.conflicts == 1 && !tr.conflictRollback {
		tr.conflictRollback = true
		if tr.interrupt != nil {
			tr.interrupt(ctx, conn.PgConn().PID())
		}
	}
	return ctx
}

func (tr *bindingStageCleanupTrace) TraceQueryEnd(_ context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	var pgerr *pgconn.PgError
	if errors.As(q.Err, &pgerr) && pgerr.Code == "40001" && pgerr.Message == "binding stage changed" {
		tr.conflicts++
	}
}

func TestBindingStageCleanupWriter(t *testing.T) {
	for _, tc := range []struct {
		name      string
		interrupt bool
	}{
		{"confirmed", false},
		{"unconfirmed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := writerProtocolRig(t)
			group := stageSeedGroups(t, r, r.a, 1, "blue")[0]
			id := stageBinding(t, r, r.a, true)
			r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
			var user string
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT subject_id FROM kaname.access_bindings WHERE id=$1`, id).Scan(&user))
			queue := kanamepg.NewBindingWorkQueue(r.runtime, "cleanup-first")
			require.NoError(t, queue.RequestBinding(r.ctx, id, 1))
			claim, err := queue.ClaimBinding(r.ctx, time.Minute)
			require.NoError(t, err)
			require.Equal(t, id, claim.ID)
			claim.Observation = &seed.BindingObservation{}
			tracer := &bindingStageCleanupTrace{changeSource: func() {
				stageSeedGroups(t, r, r.a, 1, "late")
			}}
			if tc.interrupt {
				tracer.interrupt = func(ctx context.Context, pid uint32) {
					var terminated bool
					require.NoError(t, r.admin.QueryRow(ctx, `SELECT pg_terminate_backend($1, 3000)`, pid).Scan(&terminated))
					require.True(t, terminated)
				}
			}
			engine := bindingStageEngine(t, r, tracer)
			err = engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), id)
			require.Equal(t, 1, tracer.conflicts)
			require.True(t, tracer.conflictRollback)
			if tc.interrupt {
				var cleanup interface{ PreparedCleanupFailed() bool }
				require.ErrorAs(t, err, &cleanup)
				require.True(t, cleanup.PreparedCleanupFailed())
				require.ErrorIs(t, err, kaname.ErrBindingStageEpochChanged)
				var pgerr *pgconn.PgError
				require.ErrorAs(t, err, &pgerr)
				require.Equal(t, "40001", pgerr.Code)
				require.Equal(t, "binding stage changed", pgerr.Message)
				require.Equal(t, 1, tracer.stages)
				require.Len(t, claim.Observation.Attempts, 1)
				require.Equal(t, "cleanup", claim.Observation.Attempts[0].Failure)
				require.Empty(t, claim.Observation.Attempts[0].Conflict)
				require.Zero(t, stageCount(t, r, id))
				require.Empty(t, bindingWorkerJournal(t, r, user))
				require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+user, "v_get", "iam_group:"+group))
				var untouched bool
				require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT applied_generation IS NULL AND completed=0 AND failures=0 AND lease_token=$2::uuid
					FROM kaname.binding_reconcile_work WHERE binding_id=$1`, id, claim.Token).Scan(&untouched))
				require.True(t, untouched)

				peer := kanamepg.NewBindingWorkQueue(r.runtime, "cleanup-peer")
				held, err := peer.ClaimBinding(r.ctx, time.Minute)
				require.NoError(t, err)
				require.Empty(t, held.ID)
				_, err = r.admin.Exec(r.ctx, `UPDATE kaname.binding_reconcile_work SET lease_until=clock_timestamp()-interval '1 second'
					WHERE binding_id=$1 AND lease_token=$2::uuid`, id, claim.Token)
				require.NoError(t, err)
				recovered, err := peer.ClaimBinding(r.ctx, time.Minute)
				require.NoError(t, err)
				require.Equal(t, id, recovered.ID)
				require.Equal(t, claim.Generation, recovered.Generation)
				require.NotEqual(t, claim.Token, recovered.Token)
				require.Empty(t, recovered.Applied)
				ok, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeFailed)
				require.NoError(t, err)
				require.False(t, ok)
				require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, recovered), id))
				ok, err = peer.FinishBinding(r.ctx, recovered, seed.BindingConvergeOutcomeConverged)
				require.NoError(t, err)
				require.True(t, ok)
				receipt, err := readBindingWorkerReceipt(r, id)
				require.NoError(t, err)
				require.Equal(t, recovered.Generation, receipt.completed)
				require.EqualValues(t, 1, receipt.retries)
				require.EqualValues(t, 1, receipt.successes)
				require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+user, "v_get", "iam_group:"+group))
				return
			}
			require.NoError(t, err)
			require.Equal(t, 2, tracer.stages)
			require.Len(t, claim.Observation.Attempts, 2)
			require.Contains(t, []string{"snapshot", "40001"}, claim.Observation.Attempts[0].Conflict)
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+user, "v_get", "iam_group:"+group))
			// Simulate a lost response after the successful COMMIT. The saved
			// application receipt, under the live lease, decides the outcome.
			actual, err := queue.AcknowledgeBinding(r.ctx, claim, seed.BindingConvergeOutcomeFailed)
			require.NoError(t, err)
			require.Equal(t, seed.BindingConvergeOutcomeConverged, actual)
		})
	}
}
