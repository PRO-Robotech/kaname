// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/stretchr/testify/require"
)

func TestBindingProjectionLease(t *testing.T) {
	f := newProjectProjectionFixture(t)
	// Exercise COMMIT before any sweep has materialized rejections. A refused
	// COMMIT must discard the initial batch as well as the continuation.
	if !t.Run("expired_at_commit", func(t *testing.T) {
		checkProjectionLeaseLoss(t, f, 3, true)
	}) {
		return
	}
	if !t.Run("takeover_before_rebase", func(t *testing.T) {
		checkProjectionLeaseLoss(t, f, 4, false)
	}) {
		return
	}
	t.Run("intersecting_project", func(t *testing.T) {
		checkProjectionProjectIntersection(t, f)
	})
}

func checkProjectionLeaseLoss(t *testing.T, f projectProjectionFixture, invitation int, atCommit bool) {
	t.Helper()
	r := f.request(t)
	inventory := f.inventory(t)
	prior, priorAudits := bindingRejectionEffects(t, r, f.binding)
	if atCommit {
		require.Empty(t, prior)
		require.Empty(t, priorAudits)
	}
	queue, claim := claimVerificationTarget(t, r, f.binding)
	claim.Observation = &seed.BindingObservation{}
	var completed int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT completed FROM ONLY kaname.binding_reconcile_work
		WHERE binding_id=$1`, f.binding).Scan(&completed))

	gates := []string{verificationEntry, projectionRebaseCall}
	if atCommit {
		gates = append(gates, "AND completed<$3 AND requested>=$3 FOR UPDATE", "commit")
	}
	sweep := startVerificationSweep(t, f.request(t), claim, false, gates...)
	entry := sweep.pause(t)
	require.Equal(t, "global", entry.args[0])
	f.requireCapture(t, sweep, inventory, 1)

	project := activateProjectionLeaseInvite(t, f, invitation, inventory, prior)
	originalWorker := assertProjectInviteLease(t, f.request(t), claim)
	f.requireRights(t, f.request(t), f.foreign, project)
	close(entry.resume)
	rebase := sweep.pause(t)
	require.Contains(t, rebase.sql, projectionRebaseCall)

	const takeoverWorker = "projection-lease-peer"
	nextQueue := kanamepg.NewBindingWorkQueue(r.runtime, takeoverWorker)
	takeover := func() seed.BindingClaim {
		t.Helper()
		next, err := claimDeltaTarget(t, f.request(t), nextQueue, f.binding, time.Minute)
		require.NoError(t, err)
		require.Equal(t, f.binding, next.ID)
		require.Equal(t, claim.Generation, next.Generation)
		require.NotEqual(t, claim.Token, next.Token)
		require.Empty(t, next.Applied)
		return next
	}

	var winner seed.BindingClaim
	if atCommit {
		close(rebase.resume)
		receipt := sweep.pause(t)
		// Rebase has validated the invitation and arranged a continuation.
		// Shorten the lease before the application takes the work row lock.
		setProjectionLeaseExpiry(t, f.request(t), claim, 4)
		close(receipt.resume)
		commit := sweep.pause(t)
		require.Equal(t, "commit", commit.sql)
		observer := f.request(t)
		require.Eventually(t, func() bool {
			var expired bool
			err := observer.runtime.QueryRow(observer.ctx, `SELECT lease_until<=clock_timestamp()
				FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$1 AND lease_token=$2::uuid`,
				f.binding, claim.Token).Scan(&expired)
			return err == nil && expired
		}, 8*time.Second, 50*time.Millisecond)
		close(commit.resume)
	} else {
		setProjectionLeaseExpiry(t, f.request(t), claim, -1)
		winner = takeover()
		close(rebase.resume)
	}

	select {
	case <-sweep.done:
	case <-sweep.ctx.Done():
		t.Fatal(sweep.ctx.Err())
	}
	require.ErrorIs(t, sweep.err, seed.ErrBindingClaimLost)
	pgErr := bindingVerificationSQLState(t, sweep.err, "40001")
	f.requireCapture(t, sweep, inventory, 1)
	require.Equal(t, 1, sweep.rebases)
	require.Empty(t, sweep.conflicts)
	require.Len(t, claim.Observation.Attempts, 1)
	if atCommit {
		require.Equal(t, "binding continuation lost its lease or receipt", pgErr.Message)
		require.Equal(t, 1, sweep.applies)
		require.Equal(t, "v5", claim.Observation.Attempts[0].ProjectVerifier)
		winner = takeover()
	} else {
		require.Equal(t, "binding verification lost its lease", pgErr.Message)
		require.Equal(t, "kaname_binding_verification_lease_v1", pgErr.ConstraintName)
		require.Zero(t, sweep.applies)
		require.Empty(t, claim.Observation.Attempts[0].ProjectVerifier)
	}

	r = f.request(t)
	verificationAssertUnapplied(t, r, winner)
	assertProjectInviteWork(t, r, winner, claim.Generation, completed)
	var observations int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.binding_reconcile_observation
		WHERE binding_id=$1 AND generation=$2`, f.binding, claim.Generation).Scan(&observations))
	require.Zero(t, observations)
	members, audits := bindingRejectionEffects(t, r, f.binding)
	require.ElementsMatch(t, prior, members)
	require.ElementsMatch(t, priorAudits, audits)
	f.requireRights(t, f.request(t), f.foreign, project)
	ack, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.False(t, ack)

	current := f.inventory(t)
	require.Contains(t, current.coords, originalBindingCoord{"iam.project", project})
	winner.Observation = &seed.BindingObservation{}
	next := startVerificationSweep(t, f.request(t), winner, false)
	next.finish(t, 1, 1, "")
	f.requireCapture(t, next, current, 1)
	require.Equal(t, 1, next.rebases)
	require.Len(t, winner.Observation.Attempts, 1)
	require.Equal(t, "v5", winner.Observation.Attempts[0].ProjectVerifier)
	result := verificationFinishClaim(t, f.request(t), nextQueue, winner)
	require.Equal(t, takeoverWorker, result.worker)
	require.NotEqual(t, originalWorker, result.worker)
	assertProjectInviteWork(t, f.request(t), winner, claim.Generation, claim.Generation)
	f.requireEffects(t, current, prior)
	f.requireRights(t, f.request(t), f.foreign, project)
}

func setProjectionLeaseExpiry(t *testing.T, r protocolRig, claim seed.BindingClaim, seconds int) {
	t.Helper()
	tag, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.binding_reconcile_work
		SET lease_until=clock_timestamp()+$3::integer*interval '1 second'
		WHERE binding_id=$1 AND lease_token=$2::uuid`, claim.ID, claim.Token, seconds)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
}

func activateProjectionLeaseInvite(t *testing.T, f projectProjectionFixture, index int,
	inventory projectProjectionInventory, prior []bindingRejectionMember,
) string {
	t.Helper()
	before := readProjectInviteConfirmationEpochs(t, f.request(t))
	project := f.activate(t, index, inventory, prior, len(prior) == 0)
	after := readProjectInviteConfirmationEpochs(t, f.request(t))
	require.Equal(t, before.count+1, after.count)
	require.Equal(t, before.root+2, after.root)
	return project
}

func checkProjectionProjectIntersection(t *testing.T, f projectProjectionFixture) {
	t.Helper()
	confirmProjectInviteUser(t, f.admissionRequest(t), f.owner)
	r := f.request(t)
	inventory := f.inventory(t)
	prior, priorAudits := bindingRejectionEffects(t, r, f.binding)
	queue, claim := claimVerificationTarget(t, r, f.binding)
	claim.Observation = &seed.BindingObservation{}
	sweep := startVerificationSweep(t, f.request(t), claim, false, verificationEntry, verificationEntry)
	entry := sweep.pause(t)
	require.Equal(t, "global", entry.args[0])
	f.requireCapture(t, sweep, inventory, 1)
	require.Contains(t, inventory.coords, originalBindingCoord{"iam.project", f.project})

	first := activateProjectionLeaseInvite(t, f, 5, inventory, prior)
	before := readProjectInviteConfirmationEpochs(t, f.request(t))
	factory, err := kanamepg.NewStagedMetadataMutationWriters(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	plans, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
	ops := operations.NewRepo(r.runtime, "kaname")
	update := projectapp.NewUpdateProjectUseCase(r.repo, ops).
		WithRelationStore(door, nil).WithProjectMetadataWriter(factory)
	description := domain.Description("new description between invite confirmations")
	op, err := update.Execute(declarerCtx(r.ctx, string(f.owner.View.User.ID)), projectapp.UpdateProjectInput{
		ID: domain.ProjectID(f.project), Description: &description, UpdateMask: []string{"description"},
	})
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, r.ctx, ops, op.ID).Error)
	var stored string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT description FROM ONLY kaname.projects
		WHERE id=$1 AND account_id=$2`, f.project, f.tenant).Scan(&stored))
	require.Equal(t, string(description), stored)
	after := readProjectInviteConfirmationEpochs(t, f.request(t))
	require.Equal(t, before.root, after.root)
	require.Equal(t, before.sum+1, after.sum)
	require.Equal(t, before.scopes[f.tenant].Revision+1, after.scopes[f.tenant].Revision)
	require.Equal(t, before.count, after.count)
	second := activateProjectionLeaseInvite(t, f, 6, inventory, prior)
	require.NotEqual(t, first, second)
	close(entry.resume)

	retry := sweep.pause(t)
	require.Equal(t, "global", retry.args[0])
	current := f.inventory(t)
	require.Contains(t, current.coords, originalBindingCoord{"iam.project", first})
	require.Contains(t, current.coords, originalBindingCoord{"iam.project", second})
	f.requireCapture(t, sweep, current, 2)
	require.Zero(t, sweep.applies)
	verificationAssertUnapplied(t, f.request(t), claim)
	members, audits := bindingRejectionEffects(t, f.request(t), f.binding)
	require.ElementsMatch(t, prior, members)
	require.ElementsMatch(t, priorAudits, audits)
	f.requireRights(t, f.request(t), f.foreign, first, second)
	close(retry.resume)

	sweep.finish(t, 2, 1, projectionRebaseCall)
	require.Equal(t, 2, sweep.rebases)
	require.Len(t, claim.Observation.Attempts, 2)
	require.Empty(t, claim.Observation.Attempts[0].ProjectVerifier)
	require.Equal(t, "v5", claim.Observation.Attempts[1].ProjectVerifier)
	verificationFinishClaim(t, f.request(t), queue, claim)
	assertProjectInviteWork(t, f.request(t), claim, claim.Generation, claim.Generation)
	f.requireEffects(t, current, prior)
	f.requireRights(t, f.request(t), f.foreign, first, second)
}
