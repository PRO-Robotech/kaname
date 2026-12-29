// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

const projectionWriterBegin = "begin isolation level read committed"

type projectionRollbackTrace struct {
	verificationIntervalTrace
	rr                  []uint32
	captureV2, rebaseV5 []error
	captureV1, rebaseV4 []error
	status              byte
}

func (tr *projectionRollbackTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if q.SQL == "begin isolation level repeatable read" {
		tr.rr = append(tr.rr, conn.PgConn().PID())
	}
	tr.status = conn.PgConn().TxStatus()
	return tr.verificationIntervalTrace.TraceQueryStart(ctx, conn, q)
}

func (tr *projectionRollbackTrace) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryEndData) {
	statement, _ := ctx.Value(verificationTraceKey{}).(string)
	switch {
	case strings.Contains(statement, projectionCaptureCall):
		tr.captureV2 = append(tr.captureV2, q.Err)
	case strings.Contains(statement, verificationCapture):
		tr.captureV1 = append(tr.captureV1, q.Err)
	case strings.Contains(statement, projectionRebaseCall):
		tr.rebaseV5 = append(tr.rebaseV5, q.Err)
	case strings.Contains(statement, inviteRebaseCall):
		tr.rebaseV4 = append(tr.rebaseV4, q.Err)
	}
	tr.verificationIntervalTrace.TraceQueryEnd(ctx, conn, q)
}

func TestBindingProjectionRollback(t *testing.T) {
	const projectionVersion int64 = 20261228044338
	const emptyAccountVersion int64 = 20261228044335
	stage, predecessor := historicalMigrationStage(t, "_binding_project_projection.sql")
	require.Equal(t, projectionVersion, stage.version)
	require.Equal(t, emptyAccountVersion, predecessor)
	f := newProjectProjectionFixture(t, stage)
	r := f.request(t)
	db := stdlib.OpenDB(*r.admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, stage.source)
	restoreStagedMigrationAtCleanup(t, provider, projectionVersion)

	checkCatalog := func(t *testing.T, installed bool) {
		t.Helper()
		r := f.request(t)
		var head int64
		var present int
		var predecessors bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
			(SELECT max(version_id) FROM ONLY public.goose_db_version WHERE is_applied),
			(SELECT count(*) FROM pg_proc WHERE pronamespace='kaname'::regnamespace AND proname IN (
				'authority_binding_stage_capture_scoped_delta_v2',
				'authority_binding_stage_rebase_publication_v5',
				'_authority_binding_confirm_projection_v1')),
			to_regprocedure('kaname.authority_binding_stage_capture_scoped_delta_v1(jsonb,text[],jsonb,integer,integer)') IS NOT NULL
			AND to_regprocedure('kaname.authority_binding_stage_rebase_publication_v4(text,text[],jsonb,bigint,uuid,integer,integer)') IS NOT NULL`).
			Scan(&head, &present, &predecessors))
		require.True(t, predecessors)
		if installed {
			require.Equal(t, projectionVersion, head)
			require.Equal(t, 3, present)
		} else {
			require.Equal(t, emptyAccountVersion, head)
			require.Zero(t, present)
		}
	}

	for _, tc := range []struct {
		name, gate string
		status     byte
	}{
		{"before-capture", projectionCaptureCall, 'T'},
		{"before-writer", projectionWriterBegin, 'I'},
	} {
		if tc.gate == projectionWriterBegin {
			r := f.request(t)
			up, err := provider.UpByOne(r.ctx)
			require.NoError(t, err)
			require.Equal(t, projectionVersion, up.Source.Version)
		}
		if !t.Run(tc.name, func(t *testing.T) {
			checkCatalog(t, true)
			r := f.request(t)
			inventory := f.inventory(t)
			priorMembers, priorAudits := bindingRejectionEffects(t, r, f.binding)
			if tc.gate == projectionCaptureCall {
				require.Empty(t, priorMembers)
				require.Empty(t, priorAudits)
			} else {
				f.requireEffects(t, inventory, priorMembers)
			}
			queue, claim := claimVerificationTarget(t, r, f.binding)
			if tc.gate == projectionCaptureCall {
				require.True(t, t.Run("catalog_overload", func(t *testing.T) {
					checkUnexpectedProjectionFunctions(t, f, claim)
				}))
				checkCatalog(t, true)
			}
			r = f.request(t)
			claim.Observation = &seed.BindingObservation{}
			before := bindingVerificationPreserved(t, r, claim)

			trace := &projectionRollbackTrace{verificationIntervalTrace: verificationIntervalTrace{
				pauses: []string{tc.gate, verificationCapture}, at: make(chan verificationStatement),
			}}
			r = f.request(t)
			engine := bindingStageEngine(t, r, trace)
			ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
			sweep := &verificationSweep{verificationIntervalTrace: &trace.verificationIntervalTrace, ctx: ctx, done: make(chan struct{})}
			go func() {
				defer close(sweep.done)
				sweep.err = engine.SweepBinding(ctx, claim.ID)
			}()
			t.Cleanup(func() {
				cancel()
				<-sweep.done
			})

			first := sweep.pause(t)
			require.Contains(t, first.sql, tc.gate)
			require.Equal(t, tc.status, trace.status)
			require.Len(t, trace.rr, 1)
			require.Len(t, trace.captures, 1)
			checkOriginalClaimCapture(t, trace.captures[0], f.binding, inventory.coords, inventory.sources)
			if tc.gate == projectionCaptureCall {
				require.Empty(t, trace.captureV2, "the first capture has reached the call but has not executed")
			} else {
				require.Equal(t, []error{nil}, trace.captureV2, "capture v2 completed before the writer began")
			}
			require.Empty(t, trace.rebaseV5)
			require.Zero(t, trace.applies)
			r = f.request(t)
			var barrier stageQueryBarrier
			barrier.pid.Store(trace.rr[0])
			stageAssertBeforeEntry(t, r, &barrier)
			verificationAssertUnapplied(t, r, claim)

			down, err := provider.Down(r.ctx)
			require.NoError(t, err)
			require.Equal(t, projectionVersion, down.Source.Version)
			checkCatalog(t, false)
			require.Equal(t, before, bindingVerificationPreserved(t, r, claim))
			close(first.resume)

			retry := sweep.pause(t)
			require.Contains(t, retry.sql, verificationCapture)
			require.Equal(t, byte('T'), trace.status)
			require.Len(t, trace.rr, 2)
			require.NotEqual(t, trace.rr[0], trace.rr[1], "the failed snapshot connection was retired")
			require.Len(t, trace.captures, 2)
			checkOriginalClaimCapture(t, trace.captures[1], f.binding, inventory.coords, inventory.sources)
			require.Len(t, trace.captureV2, 1)
			require.Empty(t, trace.captureV1)
			var missing error
			missingFunction := "authority_binding_stage_capture_scoped_delta_v2"
			// An already open RR transaction can retain the old capture entry.
			// Exactly one public call must fail. A successful capture must
			// be followed by the missing v5 verifier in the new RC snapshot.
			if tc.gate == projectionCaptureCall && trace.captureV2[0] != nil {
				require.Empty(t, trace.rebaseV5)
				missing = trace.captureV2[0]
			} else {
				require.NoError(t, trace.captureV2[0])
				require.Len(t, trace.rebaseV5, 1)
				missing = trace.rebaseV5[0]
				missingFunction = "authority_binding_stage_rebase_publication_v5"
			}
			pgErr := bindingVerificationSQLState(t, missing, "42883")
			require.Contains(t, pgErr.Message, missingFunction)
			require.Empty(t, pgErr.Where)
			require.Empty(t, pgErr.InternalQuery)
			require.Positive(t, pgErr.Position)
			require.Zero(t, trace.applies)

			r = f.request(t)
			verificationAssertUnapplied(t, r, claim)
			require.Equal(t, before, bindingVerificationPreserved(t, r, claim))
			members, audits := bindingRejectionEffects(t, r, f.binding)
			require.ElementsMatch(t, priorMembers, members)
			require.ElementsMatch(t, priorAudits, audits)
			f.requireRights(t, r, f.foreign)
			close(retry.resume)

			sweep.finish(t, 2, 1, "")
			require.Equal(t, []error{nil}, trace.captureV1)
			require.Equal(t, []error{nil}, trace.rebaseV4)
			require.Len(t, claim.Observation.Attempts, 2)
			require.Empty(t, claim.Observation.Attempts[0].ProjectVerifier)
			require.Equal(t, "v4", claim.Observation.Attempts[1].ProjectVerifier)
			verificationFinishClaim(t, f.request(t), queue, claim)
			assertProjectInviteWork(t, f.request(t), claim, claim.Generation, claim.Generation)
			f.requireEffects(t, inventory, priorMembers)
		}) {
			return
		}
	}

	t.Run("catalog_after_rollback", func(t *testing.T) {
		checkCatalog(t, false)
		r := f.request(t)
		queue, claim := claimVerificationTarget(t, r, f.binding)
		require.True(t, t.Run("wrong_signature", func(t *testing.T) {
			checkUnexpectedProjectionFunctions(t, f, claim)
		}))

		checkCatalog(t, false)
		r = f.request(t)
		claim.Observation = &seed.BindingObservation{}
		trace := &projectionRollbackTrace{}
		engine := bindingStageEngine(t, r, trace)
		require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), claim.ID))
		require.Equal(t, []error{nil}, trace.captureV1)
		require.Equal(t, []error{nil}, trace.rebaseV4)
		require.Empty(t, trace.captureV2)
		require.Empty(t, trace.rebaseV5)
		require.Equal(t, 1, trace.applies)
		require.Len(t, claim.Observation.Attempts, 1)
		require.Equal(t, "v4", claim.Observation.Attempts[0].ProjectVerifier)
		verificationFinishClaim(t, r, queue, claim)
	})
}

// Install only the wrong signature of one name. This makes an overload on
// schema 212 and a lone remnant after rollback to 211. Both must fail in the
// real catalog read, before either capture or any durable apply.
func checkUnexpectedProjectionFunctions(t *testing.T, f projectProjectionFixture, claim seed.BindingClaim) {
	t.Helper()
	for _, name := range []string{
		"authority_binding_stage_capture_scoped_delta_v2",
		"authority_binding_stage_rebase_publication_v5",
		"_authority_binding_confirm_projection_v1",
	} {
		if !t.Run(name, func(t *testing.T) {
			r := f.request(t)
			before := bindingVerificationPreserved(t, r, claim)
			members, audits := bindingRejectionEffects(t, r, claim.ID)
			function := pgx.Identifier{"kaname", name}.Sanitize() + "(boolean)"
			_, err := r.admin.Exec(r.ctx, "CREATE FUNCTION "+function+" RETURNS boolean LANGUAGE sql AS 'SELECT $1'")
			require.NoError(t, err)
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(f.base, 5*time.Second)
				defer cancel()
				_, err := r.admin.Exec(ctx, "DROP FUNCTION "+function)
				require.NoError(t, err)
			})

			trace := &projectionRollbackTrace{}
			engine := bindingStageEngine(t, r, trace)
			err = engine.SweepBinding(seed.WithBindingClaim(r.ctx, claim), claim.ID)
			require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
			require.Len(t, trace.rr, 1)
			require.Empty(t, trace.captures)
			require.Zero(t, trace.rebases)
			require.Zero(t, trace.applies)
			verificationAssertUnapplied(t, r, claim)
			require.Equal(t, before, bindingVerificationPreserved(t, r, claim))
			afterMembers, afterAudits := bindingRejectionEffects(t, r, claim.ID)
			require.ElementsMatch(t, members, afterMembers)
			require.ElementsMatch(t, audits, afterAudits)
		}) {
			return
		}
	}
}
