// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type bindingDependentRoleWriter struct {
	*kanamepg.GrantPolicyWriters
	admissions []kaname.AuthorityFencePlan
}

func (w *bindingDependentRoleWriter) RoleMutationWriter(ctx context.Context, request kaname.RoleMutationRequest, actor domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	writer, err := w.GrantPolicyWriters.RoleMutationWriter(ctx, request, actor)
	if err == nil {
		fence := writer.AuthorityFence()
		w.admissions = append(w.admissions, kaname.AuthorityFencePlan{Mode: fence.Mode(), Accounts: fence.Accounts()})
	}
	return writer, err
}

func TestBindingDependentProgressAfterRetryExhaustion(t *testing.T) {
	r := writerProtocolRig(t)
	ctx := r.ctx
	// Keep the P8 inventory to the two operands. Remove the unrelated bootstrap
	// bindings from this disposable database before preparing either operand.
	_, err := r.admin.Exec(ctx, `DELETE FROM kaname.access_bindings`)
	require.NoError(t, err)
	for _, account := range []string{r.a, r.b} {
		stageSeedGroups(t, r, account, 1, "dependent-progress")
	}
	hot := stageBinding(t, r, r.a, false)
	cold := stageBinding(t, r, r.b, false)
	roleID := bindingRow(t, r, hot).RoleID
	ownerCtx := declarerCtx(ctx, bindingPublicOwner(t, r))
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(ctx, r.bundle))

	writers, err := kanamepg.NewGrantPolicyWriters(ctx, r.repo, r.bundle)
	require.NoError(t, err)
	observedWriter := &bindingDependentRoleWriter{GrantPolicyWriters: writers}
	ops := operations.NewRepo(r.runtime, "kaname")
	update := roleapp.NewUpdateRoleUseCase(r.repo, ops, rolePolicyCatalog(t, r)).
		WithRoleAuthorityWriter(observedWriter).WithRoleUpdateAuthorityAdmission(writers).
		WithTupleReconciler(bindingapp.NewRoleTupleReconciler())
	roles := roleapp.NewHandler(nil, update, nil, nil, nil)
	var serverVersion int
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT current_setting('server_version_num')::integer`).Scan(&serverVersion))
	require.Equal(t, 16, serverVersion/10000)
	t.Logf("PostgreSQL server_version_num=%d", serverVersion)

	readRole := func() (string, []string, int64) {
		t.Helper()
		var version string
		var verbs []string
		var revision int64
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT xmin::text,
			ARRAY(SELECT jsonb_array_elements_text(r.rules->0->'verbs') ORDER BY 1),
			(SELECT revision FROM ONLY kaname.authority_binding_epoch WHERE scope=$2)
			FROM ONLY kaname.roles r WHERE id=$1`, roleID, r.a).Scan(&version, &verbs, &revision))
		return version, verbs, revision
	}
	changeRole := func(attempt int) {
		t.Helper()
		version, oldVerbs, revision := readRole()
		verbs := []string{"get", "list"}
		if len(oldVerbs) == 2 {
			verbs = []string{"list"}
		}
		op, err := roles.Update(ownerCtx, &iamv1.UpdateRoleRequest{
			RoleId: string(roleID), UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"rules"}},
			Rules: []*iamv1.Rule{{Module: "iam", Resources: []string{"group"}, Verbs: verbs}},
		})
		require.NoError(t, err)
		result := awaitOperation(t, ctx, ops, op.GetId())
		require.Nil(t, result.Error, "the dependency update must commit during the apply gap")
		require.Len(t, observedWriter.admissions, attempt)
		require.Equal(t, kaname.AuthorityFencePlan{
			Mode: kaname.AuthorityFenceAccounts, Accounts: []domain.AccountID{domain.AccountID(r.a)},
		}, observedWriter.admissions[attempt-1])
		newVersion, got, newRevision := readRole()
		require.Equal(t, verbs, got)
		require.NotEqual(t, version, newVersion)
		require.Greater(t, newRevision, revision)
		t.Logf("snapshot %d: committed role rules %v -> %v, account revision %d -> %d", attempt, oldVerbs, got, revision, newRevision)
	}

	first := kanamepg.NewBindingWorkQueue(r.runtime, "dependent-first")
	peer := kanamepg.NewBindingWorkQueue(r.runtime, "dependent-peer")
	// The earlier pending event gives hot the first queue position. StartBindingPass
	// records a finite inventory that includes both independent accounts.
	const eventID = 1
	require.NoError(t, first.RequestBinding(ctx, hot, eventID))
	pass, err := first.StartBindingPass(ctx, "startup", time.Hour)
	require.NoError(t, err)
	require.Equal(t, 2, pass.Size)
	claim, err := first.ClaimBinding(ctx, 15*time.Second)
	require.NoError(t, err)
	require.Equal(t, hot, claim.ID)
	require.Equal(t, pass.ID, claim.Pass)

	verifyCensus := func(id domain.AccessBindingID, generation int64, want string) {
		t.Helper()
		var planned int64
		var observed *int64
		var result string
		require.NoError(t, r.runtime.QueryRow(ctx, `SELECT generation,observed_generation,coalesce(result,'')
			FROM kaname.binding_reconcile_census WHERE pass_id=$1 AND binding_id=$2`, pass.ID, id).
			Scan(&planned, &observed, &result))
		require.Equal(t, generation, planned)
		require.Equal(t, want, result)
		if want == "" {
			require.Nil(t, observed)
		} else {
			require.NotNil(t, observed)
			require.Equal(t, generation, *observed)
		}
	}
	eventAcknowledged := func(want bool) {
		t.Helper()
		var got bool
		require.NoError(t, r.runtime.QueryRow(ctx, `SELECT reconciled FROM kaname.binding_reconcile_event
			WHERE binding_id=$1 AND event_id=$2`, hot, eventID).Scan(&got))
		require.Equal(t, want, got)
	}

	coldEngine := bindingStageEngine(t, r, nil)
	convergeCold := func() {
		t.Helper()
		coldClaim, err := peer.ClaimBinding(ctx, 15*time.Second)
		require.NoError(t, err)
		require.Equal(t, cold, coldClaim.ID)
		require.Equal(t, pass.ID, coldClaim.Pass)
		require.Zero(t, stageCount(t, r, cold))
		require.NoError(t, coldEngine.ConvergeBinding(seed.WithBindingClaim(ctx, coldClaim), cold))
		verificationFinishClaim(t, r, peer, coldClaim)
		require.Equal(t, 1, stageCount(t, r, cold))
		verifyCensus(cold, coldClaim.Generation, seed.BindingConvergeOutcomeConverged)
		t.Logf("cold key committed and acknowledged generation %d while hot was at the first apply barrier", coldClaim.Generation)
	}

	const snapshots = 3 // The current account-scoped stage limit.
	exhaust := func(q *kanamepg.BindingWorkQueue, claim seed.BindingClaim, round int, firstBarrier func()) {
		t.Helper()
		trace := &verificationIntervalTrace{
			pauses: []string{verificationEntry, verificationEntry, verificationEntry},
			at:     make(chan verificationStatement),
		}
		engine := bindingStageEngine(t, r, trace)
		claim.Observation = &seed.BindingObservation{}
		attemptCtx, cancel := context.WithCancel(seed.WithBindingClaim(ctx, claim))
		run := &verificationSweep{verificationIntervalTrace: trace, ctx: attemptCtx, done: make(chan struct{})}
		go func() {
			defer close(run.done)
			run.err = engine.ConvergeBinding(attemptCtx, claim.ID)
		}()
		defer func() {
			cancel()
			<-run.done
		}()
		for i := range snapshots {
			at := run.pause(t)
			require.Equal(t, "accounts", at.args[0])
			require.Equal(t, []string{r.a}, at.args[1])
			if i == 0 && firstBarrier != nil {
				firstBarrier()
			}
			changeRole((round-1)*snapshots + i + 1)
			close(at.resume)
		}
		select {
		case <-run.done:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		var pgErr *pgconn.PgError
		require.ErrorIs(t, run.err, iamerr.ErrAborted)
		require.ErrorIs(t, run.err, kaname.ErrBindingStageEpochChanged)
		require.ErrorContains(t, run.err, "binding stage retry exhausted")
		require.ErrorAs(t, run.err, &pgErr)
		require.Equal(t, "40001", pgErr.Code)
		require.Equal(t, "binding stage changed", pgErr.Message)
		require.Equal(t, snapshots, trace.censuses)
		require.Len(t, trace.conflicts, snapshots)
		require.Zero(t, trace.applies)
		require.Zero(t, trace.globalLocks)
		require.Len(t, claim.Observation.Attempts, snapshots)
		for _, attempt := range claim.Observation.Attempts {
			require.Equal(t, "accounts", attempt.Path)
			require.Equal(t, "snapshot", attempt.Conflict)
			require.Empty(t, attempt.Failure)
			require.Zero(t, attempt.Apply)
		}
		verificationAssertUnapplied(t, r, claim)
		actual, err := q.AcknowledgeBinding(ctx, claim, seed.BindingConvergeOutcomeFailed)
		require.NoError(t, err)
		require.Equal(t, seed.BindingConvergeOutcomeFailed, actual)
		replayed, err := q.AcknowledgeBinding(ctx, claim, seed.BindingConvergeOutcomeFailed)
		require.NoError(t, err)
		require.Empty(t, replayed)
		var failed, completed, requested int64
		var unleased, backedOff bool
		var passAttempts int
		require.NoError(t, r.runtime.QueryRow(ctx, `SELECT completed,requested,failures,pass_attempts,
			lease_token IS NULL,available_at>(SELECT max(finished_at) FROM kaname.binding_reconcile_observation
			    WHERE binding_id=$1 AND generation=$2 AND outcome='failed')
			FROM kaname.binding_reconcile_work WHERE binding_id=$1`, hot, claim.Generation).
			Scan(&completed, &requested, &failed, &passAttempts, &unleased, &backedOff))
		require.Equal(t, claim.Generation, requested)
		require.Zero(t, completed)
		require.EqualValues(t, round, failed)
		require.Equal(t, round, passAttempts)
		require.True(t, unleased)
		require.True(t, backedOff)
		eventAcknowledged(false)
		var observations int
		require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*)
			FROM kaname.binding_reconcile_observation WHERE binding_id=$1 AND generation=$2
			AND outcome='failed' AND NOT recovered AND jsonb_array_length(attempts)=$3
			AND NOT EXISTS (SELECT FROM jsonb_array_elements(attempts) a
			                WHERE a->>'conflict' IS DISTINCT FROM 'snapshot')`,
			hot, claim.Generation, snapshots).Scan(&observations))
		require.Equal(t, round, observations)
		require.Zero(t, stageCount(t, r, hot))
		t.Logf("hot generation %d: %d PostgreSQL stale snapshots (SQLSTATE %s, %s), ACK=%s, completed=%d, failures=%d, pass_attempts=%d, lease cleared and backoff set",
			claim.Generation, len(trace.conflicts), pgErr.Code, pgErr.Message, actual, completed, failed, passAttempts)
	}

	exhaust(first, claim, 1, convergeCold)
	verifyCensus(hot, claim.Generation, "")
	_, done, err := peer.ReadBindingPass(ctx, pass)
	require.NoError(t, err)
	require.False(t, done, "the first failure leaves a second pass attempt")
	claimAfterBackoff := func(q *kanamepg.BindingWorkQueue) seed.BindingClaim {
		t.Helper()
		var next seed.BindingClaim
		require.Eventually(t, func() bool {
			var err error
			next, err = q.ClaimBinding(ctx, 15*time.Second)
			return err == nil && next.ID != ""
		}, 5*time.Second, 20*time.Millisecond)
		require.Equal(t, hot, next.ID)
		require.Equal(t, claim.Generation, next.Generation)
		require.Empty(t, next.Applied)
		return next
	}
	retry := claimAfterBackoff(peer)
	require.Equal(t, pass.ID, retry.Pass)
	require.NotEqual(t, claim.Token, retry.Token)
	exhaust(peer, retry, 2, nil)
	verifyCensus(hot, claim.Generation, seed.BindingConvergeOutcomeFailed)
	runner := seed.NewBackfillRunner(coldEngine, kanamepg.NewBackfillAdapter(r.runtime), seed.BackfillConfig{
		Work: first, Interval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	})
	result, err := runner.RunOnce(ctx)
	require.ErrorContains(t, err, "backfill: 1 of 2 bindings not converged")
	require.True(t, result.Executed)
	require.Equal(t, 2, result.BindingsExamined)
	require.Equal(t, 1, result.BindingsReconciled)
	require.Zero(t, result.BindingsDeferred)
	require.Equal(t, 1, result.BindingsFailed)
	require.Equal(t, []domain.AccessBindingID{hot}, result.FailedBindings)
	var witnessed int
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT witnessed FROM kaname.binding_reconcile_report WHERE pass_id=$1`, pass.ID).Scan(&witnessed))
	require.Equal(t, 1, witnessed)
	t.Log("P8 published 2 examined, 1 witnessed convergence, 1 failure and returned an error")

	// Event processing can recover the pending generation after its real
	// backoff. The already published P8 still describes its failed attempt.
	recovery := claimAfterBackoff(first)
	require.Empty(t, recovery.Pass)
	require.NotEqual(t, retry.Token, recovery.Token)
	require.NoError(t, coldEngine.SweepBinding(seed.WithBindingClaim(ctx, recovery), hot))
	verificationFinishClaim(t, r, first, recovery)
	require.Equal(t, 1, stageCount(t, r, hot))
	eventAcknowledged(true)
	verifyCensus(hot, claim.Generation, seed.BindingConvergeOutcomeFailed)
	result.Executed = false
	result.Chunks = 0
	replayed, done, err := peer.ReadBindingPass(ctx, pass)
	require.NoError(t, err)
	require.True(t, done)
	require.Equal(t, result, replayed)
	t.Logf("ordinary sweep recovered generation %d after backoff and acknowledged the event; P8 outcome stayed failed", recovery.Generation)
}
