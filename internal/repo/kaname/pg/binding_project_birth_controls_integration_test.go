// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func projectBirthFixture(t *testing.T, populate func(protocolRig)) (sevenCRUDPublicWorld, *kanamepg.Repository) {
	t.Helper()
	w, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) {
		populate(r)
	})
	w.r = bindingFunctionalRequestRig(t, w.r, context.WithoutCancel(w.ctx))
	w.ctx = w.r.ctx
	w.ops = operations.NewRepo(w.r.runtime, "kaname")
	var major int
	require.NoError(t, w.r.runtime.QueryRow(w.ctx, `SELECT current_setting('server_version_num')::int / 10000`).Scan(&major))
	require.Equal(t, 16, major)
	return w, seat
}

func createProjectBirthAccount(t *testing.T, w sevenCRUDPublicWorld, seat *kanamepg.Repository, creator string) *iamv1.CreateAccountMetadata {
	t.Helper()
	return createProjectBirthWithJournal(t, w, seat, creator, true)
}

func createProjectBirthWithJournal(t *testing.T, w sevenCRUDPublicWorld, seat *kanamepg.Repository, creator string, wantHistory bool) *iamv1.CreateAccountMetadata {
	t.Helper()
	command, err := kanamepg.NewStagedAccountCreation(w.ctx, w.r.repo, seat, w.r.bundle)
	require.NoError(t, err)
	require.NotNil(t, command)
	create := accountapp.NewCreateAccountUseCase(w.r.repo, w.ops).RequireAccountCreationAuthority().WithAccountCreationCommand(command)
	handler := accountapp.NewHandler(create, nil, nil, nil, nil)
	before := readProjectAccountCreateEpochs(t, w.r)
	op, err := handler.Create(declarerCtx(w.ctx, creator), &iamv1.CreateAccountRequest{Name: "project-birth-control"})
	require.NoError(t, err)
	require.NotNil(t, op)
	if !wantHistory {
		return checkBindingAccountCreateJournalResult(t, w.r, w, creator, op.GetId(), 1, 0, before)
	}
	done := sevenCRUDOwnOperation(t, w, op.GetId())
	require.Nil(t, done.Error)
	require.NotNil(t, done.Response)
	meta := accountCreateGrantMetadata(t, done)
	after := readProjectAccountCreateEpochs(t, w.r)
	checkProjectAccountCreateCommit(t, w.r, creator, meta, 1, before, after)
	var sealed bool
	require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT EXISTS(
		SELECT FROM ONLY kaname_reconcile.binding_account_create_delta d
		JOIN ONLY kaname.authority_binding_epoch e ON e.scope=d.keys[2]
		JOIN ONLY kaname.users u ON u.id=d.keys[1] AND u.account_id=d.keys[5]
		WHERE d.keys[1]=$1 AND d.keys[2]=$2 AND d.keys[3]=$3
		  AND e.revision=d.account_revision AND e.generation=d.event_xid::text
		  AND d.xmin=e.xmin)`, creator, meta.GetAccountId(), meta.GetDefaultProjectId()).Scan(&sealed))
	require.True(t, sealed)
	return meta
}

type projectBirthDecision struct {
	own, foreign     bool
	rejected, audits int
}

func checkProjectBirthDecision(t *testing.T, r protocolRig, target bindingPublicationTarget, project string, rejected int) projectBirthDecision {
	t.Helper()
	own, foreign := "project:"+string(target.project), "project:"+project
	ownAllowed, foreignAllowed := checkVerificationAccess(t, r, target.user, "v_get", own, foreign)
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, "user:"+target.user, "v_get", own))
	require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, target.binding, "user:"+target.user, "v_get", foreign))
	members, audits := projectAccountCreateRejections(t, r, target.binding, []string{project})
	require.Equal(t, rejected, members)
	require.Equal(t, rejected, audits)
	return projectBirthDecision{own: ownAllowed, foreign: foreignAllowed, rejected: members, audits: audits}
}

func finishProjectBirthContinuation(t *testing.T, r protocolRig, target bindingPublicationTarget,
	project string, queue *kanamepg.BindingWorkQueue, claim seed.BindingClaim, sweep *verificationSweep,
) verificationClaimResult {
	t.Helper()
	result := finishProjectBirthInitialClaim(t, r, queue, claim, sweep)
	checkProjectBirthDecision(t, r, target, project, 0)
	finishProjectBirthOnNextWorker(t, r, target, claim)
	checkProjectBirthDecision(t, r, target, project, 1)
	return result
}

func finishProjectBirthInitialClaim(t *testing.T, r protocolRig, queue *kanamepg.BindingWorkQueue,
	claim seed.BindingClaim, sweep *verificationSweep,
) verificationClaimResult {
	t.Helper()
	sweep.finish(t, 1, 1, "")
	require.Equal(t, 1, sweep.rebases)
	require.Len(t, claim.Observation.Attempts, 1)
	require.Equal(t, "v4", claim.Observation.Attempts[0].ProjectVerifier)
	result := verificationFinishClaim(t, r, queue, claim)
	assertProjectInviteWork(t, r, claim, claim.Generation+1, claim.Generation)
	return result
}

func finishProjectBirthOnNextWorker(t *testing.T, r protocolRig, target bindingPublicationTarget, claim seed.BindingClaim) {
	t.Helper()
	const worker = "birth-continuation"
	nextWorker := kanamepg.NewBindingWorkQueue(r.runtime, worker)
	next, err := claimDeltaTarget(t, r, nextWorker, target.binding, time.Minute)
	require.NoError(t, err)
	require.Equal(t, claim.ID, next.ID)
	require.Equal(t, claim.Generation+1, next.Generation)
	require.NotEqual(t, claim.Token, next.Token)
	next.Observation = &seed.BindingObservation{}
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(seed.WithBindingClaim(r.ctx, next), next.ID))
	require.Len(t, next.Observation.Attempts, 1)
	require.Equal(t, "v4", next.Observation.Attempts[0].ProjectVerifier)
	verificationFinishClaim(t, r, nextWorker, next)
	assertProjectInviteWork(t, r, next, next.Generation, next.Generation)
	var firstWorker, nextHolder string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT first.worker,continuation.worker
		FROM ONLY kaname.binding_reconcile_completion first
		JOIN ONLY kaname.binding_reconcile_completion continuation USING (binding_id)
		WHERE first.binding_id=$1 AND first.generation=$2 AND continuation.generation=$3`, claim.ID, claim.Generation, next.Generation).
		Scan(&firstWorker, &nextHolder))
	require.Equal(t, worker, nextHolder)
	require.NotEqual(t, firstWorker, nextHolder)
}

func testProjectBirthLease(t *testing.T, atCommit, loseLease bool) {
	t.Helper()
	var target bindingPublicationTarget
	var creator string
	w, seat := projectBirthFixture(t, func(r protocolRig) {
		target = seedBindingPublicationTarget(t, r, r.a, "birth_lease", "project")
		creator, _ = kac127SeedUserAndAccount(t, r.ctx, r.admin, "birthlease")
	})
	checkProjectBirthLease(t, w.r, target, atCommit, loseLease, func() string {
		return createProjectBirthWithJournal(t, w, seat, creator, true).GetDefaultProjectId()
	})
}

func checkProjectBirthLeaseLoss(t *testing.T, r protocolRig, target bindingPublicationTarget, atCommit bool, publish func() string) projectInviteEvidence {
	t.Helper()
	return checkProjectBirthLease(t, r, target, atCommit, true, publish)
}

// The signed continuation is validated first during rebase, then by a
// deferred trigger at COMMIT. Neither rejection authorizes another census.
func checkProjectBirthLease(t *testing.T, r protocolRig, target bindingPublicationTarget, atCommit, loseLease bool, publish func() string) projectInviteEvidence {
	t.Helper()
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, target.binding))
	old, claim := claimVerificationTarget(t, r, target.binding)
	claim.Observation = &seed.BindingObservation{}
	pauses := []string{verificationEntry}
	if atCommit {
		pauses = append(pauses, "SET applied_generation=", "commit")
	}
	sweep := startVerificationSweep(t, r, claim, false, pauses...)
	first := sweep.pause(t)
	require.Equal(t, "global", first.args[0])
	project := publish()
	originalWorker := assertProjectInviteLease(t, r, claim)
	if !loseLease {
		checkLiveLease := func() {
			t.Helper()
			var live bool
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT (lease_generation=$2
				AND lease_token=$3::uuid AND lease_until>clock_timestamp()) IS TRUE
				FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$1`,
				claim.ID, claim.Generation, claim.Token).Scan(&live))
			require.True(t, live)
		}
		verificationAssertUnapplied(t, r, claim)
		if atCommit {
			close(first.resume)
			close(sweep.pause(t).resume)
			commit := sweep.pause(t)
			require.Equal(t, "commit", commit.sql)
			checkLiveLease()
			close(commit.resume)
		} else {
			checkLiveLease()
			close(first.resume)
		}
		result := finishProjectBirthContinuation(t, r, target, project, old, claim, sweep)
		decision := checkProjectBirthDecision(t, r, target, project, 1)
		return readProjectInviteEvidence(t, r, claim, originalWorker, sweep.censuses, result, decision, true)
	}
	const takeoverWorker = "birth-takeover"
	next := kanamepg.NewBindingWorkQueue(r.runtime, takeoverWorker)
	takeover := func() seed.BindingClaim {
		winner, err := claimDeltaTarget(t, r, next, claim.ID, time.Minute)
		require.NoError(t, err)
		require.Equal(t, claim.ID, winner.ID)
		require.Equal(t, claim.Generation, winner.Generation)
		require.NotEqual(t, claim.Token, winner.Token)
		return winner
	}
	var winner seed.BindingClaim
	offset := -1
	if atCommit {
		offset = 4
	}
	tag, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.binding_reconcile_work
		SET lease_until=clock_timestamp()+$3::int*interval '1 second'
		WHERE binding_id=$1 AND lease_token=$2::uuid`, claim.ID, claim.Token, offset)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	if atCommit {
		close(first.resume)
		close(sweep.pause(t).resume)
		commit := sweep.pause(t)
		require.Equal(t, "commit", commit.sql)
		// The application holds the work row. Observe the database clock,
		// without taking that lock or changing anything in the transaction.
		require.Eventually(t, func() bool {
			var expired bool
			err := r.runtime.QueryRow(r.ctx, `SELECT lease_until<=clock_timestamp()
				FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$1 AND lease_token=$2::uuid`,
				claim.ID, claim.Token).Scan(&expired)
			return err == nil && expired
		}, 8*time.Second, 50*time.Millisecond)
		close(commit.resume)
	} else {
		winner = takeover()
		close(first.resume)
	}
	select {
	case <-sweep.done:
	case <-sweep.ctx.Done():
		t.Fatal(sweep.ctx.Err())
	}
	require.ErrorIs(t, sweep.err, seed.ErrBindingClaimLost)
	require.Equal(t, 1, sweep.censuses)
	require.Equal(t, 1, sweep.rebases)
	require.Len(t, claim.Observation.Attempts, 1)
	if atCommit {
		require.Equal(t, 1, sweep.applies)
		require.Equal(t, "v4", claim.Observation.Attempts[0].ProjectVerifier)
		winner = takeover()
	} else {
		require.Zero(t, sweep.applies)
		require.Empty(t, claim.Observation.Attempts[0].ProjectVerifier)
	}
	lostApplied := verificationAssertUnapplied(t, r, winner)
	checkProjectBirthDecision(t, r, target, project, 0)
	ack, err := old.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.False(t, ack)
	winner.Observation = &seed.BindingObservation{}
	winnerTrace := &verificationIntervalTrace{}
	require.NoError(t, bindingStageEngine(t, r, winnerTrace).SweepBinding(seed.WithBindingClaim(r.ctx, winner), winner.ID))
	require.Equal(t, 1, winnerTrace.censuses)
	require.Equal(t, 1, winnerTrace.applies)
	require.Len(t, winnerTrace.captures, 1)
	var fresh verificationCaptureInput
	require.NoError(t, json.Unmarshal(winnerTrace.captures[0], &fresh))
	require.Equal(t, string(winner.ID), fresh.Binding)
	require.True(t, projectInviteCapturedProject(fresh, project))
	result := verificationFinishClaim(t, r, next, winner)
	require.Equal(t, takeoverWorker, result.worker)
	require.NotEqual(t, originalWorker, result.worker)
	require.Len(t, winner.Observation.Attempts, 1)
	require.Equal(t, "v4", winner.Observation.Attempts[0].ProjectVerifier)
	decision := checkProjectBirthDecision(t, r, target, project, 1)
	assertProjectInviteWork(t, r, winner, claim.Generation, claim.Generation)
	evidence := readProjectInviteEvidence(t, r, claim, originalWorker, sweep.censuses+winnerTrace.censuses, result, decision, false)
	evidence.LostAttempts = &sweep.applies
	evidence.LostApplied = &lostApplied
	evidence.LostACK = &ack
	return evidence
}

func TestBindingProjectBirthRequiresFreshSnapshot(t *testing.T) {
	testProjectBirthDependencyMutations(t)
	for _, name := range []string{"takeover_before_rebase", "expired_at_commit"} {
		t.Run(name, func(t *testing.T) {
			atCommit := name == "expired_at_commit"
			testProjectBirthLease(t, atCommit, true)
			t.Run("live_lease", func(t *testing.T) { testProjectBirthLease(t, atCommit, false) })
		})
	}
	for _, scenario := range []string{"missing_history", "journal_share", "ordinary_update", "creator_dependency", "home_account_dependency"} {
		t.Run(scenario, func(t *testing.T) {
			initialInventory := testProjectBirthSnapshot(t, scenario, true)
			t.Run("unchanged", func(t *testing.T) {
				inventory := testProjectBirthSnapshot(t, scenario, false)
				if scenario == "home_account_dependency" {
					require.Equal(t, initialInventory, inventory, "both callers must start from the same census inventory")
				}
			})
		})
	}
}

func projectBindingDependencyKeys(t *testing.T, r protocolRig, input verificationCaptureInput) ([]string, []string) {
	t.Helper()
	// The global project capture combines its payload with these anchors
	// and all subject rows. Read them while the fixture is still unchanged.
	var sourceAndAnchorKeys, subjectKeys []string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		ARRAY(SELECT key FROM unnest(ARRAY[b.resource_id,b.role_id,b.subject_id,p.account_id,b.id]) AS keys(key)
			WHERE key<>''),
		ARRAY(SELECT s.subject_id FROM ONLY kaname.access_binding_subjects s
			WHERE s.binding_id=b.id AND s.subject_id<>'')
		FROM ONLY kaname.access_bindings b
		JOIN ONLY kaname.projects p ON p.id=b.resource_id
		WHERE b.id=$1 AND b.scope=3`, input.Binding).Scan(&sourceAndAnchorKeys, &subjectKeys))
	for _, s := range input.Sources {
		sourceAndAnchorKeys = append(sourceAndAnchorKeys, s.ID)
	}
	for _, c := range input.Coordinates {
		sourceAndAnchorKeys = append(sourceAndAnchorKeys, c.ID)
	}
	return sourceAndAnchorKeys, subjectKeys
}

func testProjectBirthSnapshot(t *testing.T, scenario string, changed bool) string {
	t.Helper()
	obstacle := ""
	if changed {
		obstacle = scenario
	}
	var target bindingPublicationTarget
	var creator, home string
	w, seat := projectBirthFixture(t, func(r protocolRig) {
		target = seedBindingPublicationTarget(t, r, r.a, "birth_control", "project")
		creator, home = kac127SeedUserAndAccount(t, r.ctx, r.admin, "birthold")
		if obstacle == "creator_dependency" {
			require.NoError(t, insertABSubjectRaw(r.ctx, r.admin, string(target.binding), "user", creator, 1))
		}
	})
	r := w.r
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, target.binding))
	queue, claim := claimVerificationTarget(t, r, target.binding)
	claim.Observation = &seed.BindingObservation{}
	attempts := 1
	if obstacle != "" {
		attempts = 2
	}
	sweep := startProjectAccountCreateSweep(t, r, claim, attempts, false)
	first := sweep.pause(t)
	require.Equal(t, "global", first.args[0])
	require.Equal(t, 1, sweep.censuses)
	input := sweep.captureInput(t)
	require.Equal(t, string(target.binding), input.Binding)
	sourceAndAnchorKeys, subjectKeys := projectBindingDependencyKeys(t, r, input)
	require.NotContains(t, sourceAndAnchorKeys, creator)
	require.NotContains(t, sourceAndAnchorKeys, home)
	dependencies := append(sourceAndAnchorKeys, subjectKeys...)
	var inventory string
	if scenario == "home_account_dependency" {
		// Project IDs are generated per database. Compare their stable
		// account/name keys and every scope/revision before selecting a caller.
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
			ARRAY(SELECT jsonb_build_array(scope,revision) FROM ONLY kaname.authority_binding_epoch ORDER BY scope),
			ARRAY(SELECT jsonb_build_array(account_id,name) FROM ONLY kaname.projects ORDER BY account_id,name)
		)::text`).Scan(&inventory))
	}
	if obstacle == "home_account_dependency" {
		// Both runs capture the same seeded accounts. Only the caller of
		// Account.Create differs, which changes the home key of its witness.
		home = r.a
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM ONLY kaname.accounts WHERE id=$1`, home).Scan(&creator))
		require.NotContains(t, dependencies, creator)
		require.Contains(t, dependencies, home)
	}
	var additionalSubject bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.access_binding_subjects
		WHERE binding_id=$1 AND subject_id=$2 AND ordinal>0)`, target.binding, creator).Scan(&additionalSubject))
	require.Equal(t, obstacle == "creator_dependency", additionalSubject)

	// After capture, an index build holds the same SHARE lock across
	// the skipped journal entry, the fresh census, application and ACK.
	var build pgx.Tx
	if obstacle == "journal_share" {
		var err error
		build, err = r.admin.Begin(r.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, build)
		_, err = build.Exec(r.ctx, "LOCK TABLE ONLY kaname_reconcile.binding_account_create_delta IN SHARE MODE")
		require.NoError(t, err)
	}
	meta := createProjectBirthWithJournal(t, w, seat, creator, build == nil)
	project := meta.GetDefaultProjectId()
	if scenario == "home_account_dependency" {
		var intersections []string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT ARRAY(
			SELECT DISTINCT key FROM unnest(d.keys) AS keys(key) WHERE key=ANY($2::text[]) ORDER BY key)
			FROM ONLY kaname_reconcile.binding_account_create_delta d WHERE d.keys[2]=$1 AND d.keys[5]=$3`,
			meta.GetAccountId(), dependencies, home).Scan(&intersections))
		if changed {
			require.Equal(t, []string{home}, intersections)
		} else {
			require.Empty(t, intersections)
		}
	}
	switch obstacle {
	case "missing_history":
		tag, err := r.admin.Exec(r.ctx, `DELETE FROM ONLY kaname_reconcile.binding_account_create_delta WHERE keys[2]=$1`, meta.GetAccountId())
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	case "ordinary_update":
		before := readProjectAccountCreateEpochs(t, r)
		factory, err := kanamepg.NewStagedMetadataMutationWriters(r.ctx, r.repo, r.bundle)
		require.NoError(t, err)
		plans, err := authzmodel.New(r.bundle.ModelSource())
		require.NoError(t, err)
		door := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
		update := projectapp.NewUpdateProjectUseCase(r.repo, w.ops).
			WithRelationStore(door, nil).WithProjectMetadataWriter(factory)
		description := domain.Description("changed after creation")
		op, err := update.Execute(declarerCtx(r.ctx, creator), projectapp.UpdateProjectInput{
			ID: domain.ProjectID(project), Description: &description, UpdateMask: []string{"description"},
		})
		require.NoError(t, err)
		require.Nil(t, sevenCRUDOwnOperation(t, w, op.ID).Error)
		var stored string
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT description FROM ONLY kaname.projects WHERE id=$1`, project).Scan(&stored))
		require.Equal(t, string(description), stored)
		after := readProjectAccountCreateEpochs(t, r)
		require.Equal(t, before.root, after.root)
		require.Equal(t, before.ordinary, after.ordinary)
		require.Equal(t, before.count, after.count)
		require.EqualValues(t, 1, after.sum-before.sum)
		var unrecorded bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT e.revision=d.account_revision+1
			AND e.generation=d.event_xid::text
			AND NOT EXISTS(SELECT FROM ONLY kaname_reconcile.binding_publication_delta p WHERE p.scope=e.scope)
			FROM ONLY kaname_reconcile.binding_account_create_delta d
			JOIN ONLY kaname.authority_binding_epoch e ON e.scope=d.keys[2] WHERE e.scope=$1`, meta.GetAccountId()).Scan(&unrecorded))
		require.True(t, unrecorded)
	}
	verificationAssertUnapplied(t, r, claim)
	checkProjectBirthDecision(t, r, target, project, 0)
	close(first.resume)
	if obstacle == "" {
		finishProjectBirthContinuation(t, r, target, project, queue, claim, sweep)
		return inventory
	}

	retry := sweep.pause(t)
	require.Equal(t, "global", retry.args[0])
	require.Equal(t, 2, sweep.censuses)
	if scenario == "home_account_dependency" {
		// The trace retains PostgreSQL's 40001 "binding stage changed"
		// from v4 before any application of the first snapshot.
		require.Equal(t, 1, sweep.rebases)
		require.Len(t, sweep.conflicts, 1)
		require.Contains(t, sweep.conflicts[0], inviteRebaseCall)
		require.Zero(t, sweep.applies)
	}
	verificationAssertUnapplied(t, r, claim)
	checkProjectBirthDecision(t, r, target, project, 0)
	close(retry.resume)
	sweep.finish(t, 2, 1, inviteRebaseCall)
	checkProjectBirthDecision(t, r, target, project, 1)
	verificationFinishClaim(t, r, queue, claim)
	var requested, completed int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT requested,completed FROM kaname.binding_reconcile_work
		WHERE binding_id=$1`, target.binding).Scan(&requested, &completed))
	require.Equal(t, claim.Generation, requested)
	require.Equal(t, claim.Generation, completed)
	if build != nil {
		var held bool
		require.NoError(t, build.QueryRow(r.ctx, `SELECT EXISTS (
			SELECT FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='relation'
			AND relation='kaname_reconcile.binding_account_create_delta'::regclass
			AND mode='ShareLock' AND granted)`).Scan(&held))
		require.True(t, held)
		require.NoError(t, build.Rollback(r.ctx))
	}
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, target.binding))
	checkProjectBirthDecision(t, r, target, project, 1)
	return inventory
}

func TestBindingProjectBirthSharesRegistrationContinuationBudget(t *testing.T) {
	t.Run("registration", func(t *testing.T) { testProjectBirthContinuationBudget(t, false) })
	t.Run("registration_and_confirmation", func(t *testing.T) { testProjectBirthContinuationBudget(t, true) })
}

func testProjectBirthContinuationBudget(t *testing.T, confirm bool) {
	var target, publisher bindingPublicationTarget
	var creator string
	w, seat := projectBirthFixture(t, func(r protocolRig) {
		target = seedBindingPublicationTarget(t, r, r.a, "birth_mixed", "project")
		publisher = seedBindingPublicationTarget(t, r, r.b, "birth_pub", "project")
		creator, _ = kac127SeedUserAndAccount(t, r.ctx, r.admin, "birthmix")
	})
	r := w.r
	f := bindingLocalEpochFixture{sevenCRUDPublicWorld: w, store: personalBootstrapRegistrationStore(t, r, seat)}
	var confirmation humansession.ConfirmVerificationInput
	if confirm {
		confirmation = verificationPeer(t, f, 203)
	}
	engine := bindingStageEngine(t, r, nil)
	require.NoError(t, engine.SweepBinding(r.ctx, target.binding))
	queue, claim := claimVerificationTarget(t, r, target.binding)
	var registered, created string
	var entries, rebases, publicationRows int
	var trace verificationCostTrace
	trace.run = func(conn *pgx.Conn, q pgx.TraceQueryStartData) {
		t.Helper()
		if strings.Contains(q.SQL, verificationEntry) {
			entries++
			require.Equal(t, 1, entries, "the mixed interval must keep the original census")
			require.Equal(t, "global", q.Args[0])
			before := readProjectAccountCreateEpochs(t, r)
			registered = verificationRegister(t, f, "birth-mixed")
			after := readProjectAccountCreateEpochs(t, r)
			require.EqualValues(t, 1, after.count-before.count)
			var registrationRows int
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname_reconcile.binding_registration_delta
				WHERE keys[3]=$1 AND previous_revision=$2 AND revision=$3`, registered, before.root, after.root).Scan(&registrationRows))
			require.Equal(t, 1, registrationRows)
			created = createProjectBirthAccount(t, w, seat, creator).GetDefaultProjectId()

			before = readProjectAccountCreateEpochs(t, r)
			require.NoError(t, engine.SweepBinding(r.ctx, publisher.binding))
			after = readProjectAccountCreateEpochs(t, r)
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname_reconcile.binding_publication_delta
				WHERE binding_id=$1 AND scope=$2`, publisher.binding, r.b).Scan(&publicationRows))
			require.Positive(t, publicationRows)
			require.EqualValues(t, publicationRows, after.sum-before.sum)
			for _, project := range []string{registered, created} {
				checkProjectBirthDecision(t, r, publisher, project, 1)
			}
			if confirm {
				before = readProjectAccountCreateEpochs(t, r)
				confirmVerificationPeer(t, f, confirmation)
				after = readProjectAccountCreateEpochs(t, r)
				require.Equal(t, before.root+1, after.root)
				require.Equal(t, before.ordinary+1, after.ordinary)
				require.Equal(t, before.count, after.count)
				require.Equal(t, 1, verificationWitnessCount(t, r, before.root, after.root))
			}
			return
		}
		require.Contains(t, q.SQL, inviteRebaseCall)
		rebases++
		limits := verificationCost{q.Args[len(q.Args)-2].(int), q.Args[len(q.Args)-1].(int)}
		readPendingWork := func() string {
			t.Helper()
			verificationAssertUnapplied(t, r, claim)
			var work string
			var pending bool
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT to_jsonb(w)::text,
				(requested=$2 AND lease_generation=$2 AND lease_token=$3::uuid
				 AND lease_until>clock_timestamp()) IS TRUE
				FROM ONLY kaname.binding_reconcile_work w WHERE binding_id=$1`,
				claim.ID, claim.Generation, claim.Token).Scan(&work, &pending))
			require.True(t, pending, "the original generation must still own the live lease with no continuation")
			return work
		}
		beforeWork := readPendingWork()
		beforeResult := bindingCustodyState(t, r, target.binding)
		cost := probeVerificationCostAndCheckRejections(t, r, conn, q, limits, func(probe string) {
			t.Helper()
			// Read on the fixture connections before the next signed probe.
			require.True(t, beforeWork == readPendingWork(), "queue state changed after rolling back the %s budget probe", probe)
			require.Equal(t, beforeResult, bindingCustodyState(t, r, target.binding), "binding effects after rolling back the %s budget probe", probe)
			for _, project := range []string{registered, created} {
				checkProjectBirthDecision(t, r, target, project, 0)
			}
			t.Logf("%s budget rollback preserved rights, binding effects and queue", probe)
		})
		// Vector, both histories and new scopes, disjoint publication, and
		// one receipt for the whole interval all use the same budget.
		expected := verificationCost{rows: 7 + 2 + 2 + publicationRows + 3, reads: 12 + 6 + 2 + 4}
		if confirm {
			// One verification witness and the lease check share the budget.
			expected.rows += 2
			expected.reads++
		}
		require.Equal(t, expected, cost)
	}

	err := bindingStageEngine(t, r, &trace).SweepBinding(seed.WithBindingClaim(r.ctx, claim), claim.ID)
	require.NoError(t, err)
	require.Equal(t, 1, entries)
	require.Equal(t, 1, rebases)
	require.NotEqual(t, registered, created)
	for _, project := range []string{registered, created} {
		checkProjectBirthDecision(t, r, target, project, 0)
	}
	verificationFinishClaim(t, r, queue, claim)
	follow, err := claimDeltaTarget(t, r, queue, target.binding, time.Minute)
	require.NoError(t, err)
	require.Equal(t, target.binding, follow.ID)
	require.Equal(t, claim.Generation+1, follow.Generation)
	require.NotEqual(t, claim.Token, follow.Token)
	require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, follow), follow.ID))
	verificationFinishClaim(t, r, queue, follow)
	var requested, completed int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT requested,completed FROM kaname.binding_reconcile_work WHERE binding_id=$1`, target.binding).Scan(&requested, &completed))
	require.Equal(t, follow.Generation, requested)
	require.Equal(t, follow.Generation, completed)
	for _, project := range []string{registered, created} {
		checkProjectBirthDecision(t, r, target, project, 1)
		checkProjectBirthDecision(t, r, publisher, project, 1)
	}
}
