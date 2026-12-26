// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

type bindingDeltaRollbackTrace struct {
	*stageQueryBarrier
	censuses atomic.Int32
	prepares atomic.Int32
	missing  atomic.Int32
}

func (tr *bindingDeltaRollbackTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_capture_scoped_delta_v1(") ||
		strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_capture_delta_v1(") ||
		strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_sequence_capture_v3(") {
		tr.censuses.Add(1)
	}
	if strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_sequence_prepare_v3(") {
		tr.prepares.Add(1)
	}
	return tr.stageQueryBarrier.TraceQueryStart(ctx, conn, q)
}

func (tr *bindingDeltaRollbackTrace) TraceQueryEnd(_ context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	var err *pgconn.PgError
	if errors.As(q.Err, &err) && err.Code == "42883" && err.Where == "" {
		tr.missing.Add(1)
	}
}

func TestBindingDeltaRestagesAfterMigrationRollback(t *testing.T) {
	const entry = "SELECT kaname.authority_protocol_enter_typed_v"
	const scoped = "_binding_account_registration_delta.sql"
	for _, tc := range []struct {
		name, stage, before string
		account             bool
		remove              int64
	}{
		{"publication rebase", "_binding_publication_delta.sql", entry, false, 20261226130000},
		{"account rebase", scoped, entry, true, 20261226120000},
		{"scoped capture", scoped, "FROM kaname.authority_binding_stage_capture_scoped_delta_v1(", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage, _ := historicalMigrationStage(t, tc.stage)
			r := writerProtocolRig(t, stage)
			var binding domain.AccessBindingID
			var object, user string
			if tc.account {
				object = "iam_group:" + stageSeedGroups(t, r, r.a, 1, "migration-rollback")[0]
				binding = stageBinding(t, r, r.a, false)
				require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT subject_id FROM kaname.access_bindings WHERE id=$1`, binding).Scan(&user))
			} else {
				target := seedBindingPublicationTarget(t, r, r.a, "migration_rollback", "project")
				binding, object, user = target.binding, "project:"+string(target.project), target.user
			}
			require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
			r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
			queue := kanamepg.NewBindingWorkQueue(r.runtime, "publication-migration-rollback")
			require.NoError(t, queue.RequestBinding(r.ctx, binding, 1))
			claim, err := queue.ClaimBinding(r.ctx, time.Minute)
			require.NoError(t, err)
			require.Equal(t, binding, claim.ID)
			trace := &bindingDeltaRollbackTrace{stageQueryBarrier: stageBarrier(t, tc.before)}
			engine := bindingStageEngine(t, r, trace)
			ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
			done := make(chan struct{})
			var result error
			go func() {
				defer close(done)
				result = engine.SweepBinding(ctx, claim.ID)
			}()
			t.Cleanup(func() {
				cancel()
				<-done
			})
			select {
			case <-trace.reached:
			case <-done:
				t.Fatalf("the sweep ended before the rollback barrier: %v", result)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if tc.remove != 0 {
				db := stdlib.OpenDB(*r.admin.Config().ConnConfig)
				t.Cleanup(func() { require.NoError(t, db.Close()) })
				provider := stagedMigrationProvider(t, db, migrations.FS)
				down, err := provider.Down(r.ctx)
				require.NoError(t, err)
				require.Equal(t, tc.remove, down.Source.Version)
			} else {
				// A full migration drains legacy table readers; here the open
				// RR observes the disappearance of just one optional entry.
				_, err := r.admin.Exec(r.ctx, `DROP FUNCTION kaname.authority_binding_stage_capture_scoped_delta_v1(jsonb,text[],jsonb,integer,integer)`)
				require.NoError(t, err)
				var absent bool
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT to_regprocedure('kaname.authority_binding_stage_capture_scoped_delta_v1(jsonb,text[],jsonb,integer,integer)') IS NULL`).Scan(&absent))
				require.True(t, absent)
			}
			close(trace.release)
			select {
			case <-done:
				require.NoError(t, result)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			missing := trace.missing.Load()
			if tc.remove == 0 {
				// The open RR may still see the old catalog entry. In that
				// case its already valid census can finish on the same attempt.
				require.LessOrEqual(t, missing, int32(1))
			} else {
				require.EqualValues(t, 1, missing)
			}
			require.EqualValues(t, 1+missing, trace.censuses.Load())
			require.EqualValues(t, 1, trace.prepares.Load())
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, binding, "user:"+user, "v_get", object))
			ack, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
			require.NoError(t, err)
			require.True(t, ack)
		})
	}
}

func TestBindingDeltaPreservesUndefinedDependencyError(t *testing.T) {
	stage, _ := historicalMigrationStage(t, "_user_unblock_effect_reservation.sql")
	r := writerProtocolRig(t, stage)
	target := seedBindingPublicationTarget(t, r, r.a, "missing_dependency", "project")
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "publication-dependency-error")
	require.NoError(t, queue.RequestBinding(r.ctx, target.binding, 1))
	claim, err := queue.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, target.binding, claim.ID)
	trace := &bindingDeltaRollbackTrace{stageQueryBarrier: stageBarrier(t, "SELECT kaname.authority_protocol_enter_typed_v")}
	engine := bindingStageEngine(t, r, trace)
	ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
	done := make(chan struct{})
	var result error
	go func() {
		defer close(done)
		result = engine.SweepBinding(ctx, claim.ID)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	stageWait(t, r, trace.reached)
	// The top-level function is still present. Only a dependency in its
	// body is missing in this owner-controlled fixture.
	_, err = r.admin.Exec(r.ctx, `CREATE OR REPLACE FUNCTION kaname.authority_binding_stage_rebase_publication_v1(
        p_binding text,p_accounts text[],p_expected jsonb,p_generation bigint,p_token uuid,p_rows integer,p_reads integer)
     RETURNS TABLE(epochs jsonb,logical_rows integer,logical_reads integer) LANGUAGE plpgsql VOLATILE SECURITY DEFINER
     SET search_path=pg_catalog,pg_temp AS $broken$
     BEGIN PERFORM kaname.missing_publication_dependency_for_test(); END;
     $broken$`)
	require.NoError(t, err)
	close(trace.release)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var postgres *pgconn.PgError
	require.ErrorAs(t, result, &postgres)
	require.Equal(t, "42883", postgres.Code)
	require.Contains(t, postgres.Message, "missing_publication_dependency_for_test")
	require.EqualValues(t, 1, trace.censuses.Load())
	require.Zero(t, trace.prepares.Load())
	require.Zero(t, trace.missing.Load())
}
