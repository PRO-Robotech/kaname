// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

// Commit one independent ceremony at each original census, before its first
// writer admission. The existing global sweep budget permits four attempts.
const inviteRebaseCall = "FROM kaname.authority_binding_stage_rebase_publication_v4("

func TestBindingProjectInviteConfirmationV4(t *testing.T) {
	t.Run("active_confirmation_during_journal_maintenance", testActiveConfirmationDuringJournalMaintenance)
	t.Run("invite_activation", testBindingProjectInviteActivationIntervals)
	t.Run("independent_confirmation_budget", func(t *testing.T) {
		testBindingProjectInviteConfirmation(t, inviteRebaseCall, true, 0, nil)
	})
	t.Run("confirmation_limit", func(t *testing.T) {
		for _, test := range []struct {
			name  string
			limit verificationCost
		}{
			{"exact", verificationCost{41, 35}},
			{"one_row_short", verificationCost{40, 35}},
			{"one_read_short", verificationCost{41, 34}},
		} {
			t.Run(test.name, func(t *testing.T) {
				testBindingProjectInviteConfirmation(t, inviteRebaseCall, true, 0, &test.limit)
			})
		}
	})
	t.Run("fresh_registration_and_confirmation", func(t *testing.T) {
		testBindingProjectInviteConfirmation(t, inviteRebaseCall, false, 0, nil)
	})
}

// With ROOT +1 and no new account the optional journal cannot apply.
// Merely mentioning that table under a zero LIMIT would still block the
// admission transaction during maintenance. Hold the lock through apply.
func testActiveConfirmationDuringJournalMaintenance(t *testing.T) {
	t.Helper()
	var target bindingPublicationTarget
	f := newBindingLocalEpochFixture(t, false, func(r protocolRig) {
		target = seedBindingPublicationTarget(t, r, r.a, "active_confirmation", "project")
	})
	f.id = target.binding
	peer := verificationPeer(t, f, 314)
	queue, claim := claimVerificationTarget(t, f.r, f.id)
	claim.Observation = &seed.BindingObservation{}
	sweep := startVerificationSweep(t, f.r, claim, false, verificationEntry)
	pause := sweep.pause(t)
	require.Equal(t, "global", pause.args[0])
	before := readProjectInviteConfirmationEpochs(t, f.r)
	confirmVerificationPeer(t, f, peer)
	after := readProjectInviteConfirmationEpochs(t, f.r)
	require.Equal(t, before.root+1, after.root)
	require.Equal(t, before.count, after.count)
	require.Equal(t, before.sum+1, after.sum)
	holder, err := f.r.admin.Begin(f.r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, holder)
	_, err = holder.Exec(f.r.ctx, "LOCK TABLE ONLY kaname_reconcile.binding_invite_confirmation_delta IN ACCESS EXCLUSIVE MODE NOWAIT")
	require.NoError(t, err)
	close(pause.resume)
	select {
	case <-sweep.done:
	case <-time.After(15 * time.Second):
		t.Fatal("ordinary confirmation waited for unrelated invitation history")
	}
	sweep.finish(t, 1, 1, "")
	require.NoError(t, holder.Rollback(f.r.ctx))
	require.Equal(t, 1, sweep.rebases)
	require.Len(t, claim.Observation.Attempts, 1)
	require.Equal(t, "v4", claim.Observation.Attempts[0].ProjectVerifier)
	verificationFinishClaim(t, f.r, queue, claim)
	require.True(t, ledgerHasTuple(t, f.r.ctx, f.r.runtime, f.id, "user:"+target.user, "v_get", "project:"+string(target.project)))
}

func TestBindingProjectInviteConfirmationV3(t *testing.T) {
	stage, _ := historicalMigrationStage(t, "_binding_account_create_delta.sql")
	require.EqualValues(t, 20261228044317, stage.version)
	t.Run("fresh_registration_and_confirmation", func(t *testing.T) {
		testBindingProjectInviteConfirmation(t, creationRebaseCall, false, 0, nil, stage)
	})
	t.Run("invite_activation", func(t *testing.T) {
		testBindingProjectInviteConfirmation(t, creationRebaseCall, true, 4, nil, stage)
	})
}

type projectInviteConfirmationTrace struct {
	verificationIntervalTrace
	verifier    string
	beforeEntry func(int) projectAccountCreateEpochs
	epochs      []projectAccountCreateEpochs
	calls       int
	probing     bool
	budget      func(*pgx.Conn, pgx.TraceQueryStartData)
	decisions   []error
	t           *testing.T
}

func (tr *projectInviteConfirmationTrace) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryEndData) {
	if tr.probing {
		return
	}
	statement, _ := ctx.Value(verificationTraceKey{}).(string)
	if tr.verifier != "" && strings.Contains(statement, tr.verifier) {
		tr.decisions = append(tr.decisions, q.Err)
	}
	tr.verificationIntervalTrace.TraceQueryEnd(ctx, conn, q)
}

func (tr *projectInviteConfirmationTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if tr.probing {
		return ctx
	}
	ctx = tr.verificationIntervalTrace.TraceQueryStart(ctx, conn, q)
	switch {
	case strings.Contains(q.SQL, verificationEntry):
		require.Equal(tr.t, "global", q.Args[0])
		require.Equal(tr.t, len(tr.epochs)+1, tr.censuses, "publish after the census and before writer admission")
		require.Len(tr.t, tr.captures, tr.censuses)
		require.Equal(tr.t, len(tr.epochs), tr.calls)
		tr.epochs = append(tr.epochs, tr.beforeEntry(tr.censuses))
	case strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_rebase_publication_v"):
		require.Contains(tr.t, q.SQL, tr.verifier)
		if tr.budget != nil {
			tr.probing = true
			defer func() { tr.probing = false }()
			tr.budget(conn, q)
		}
		require.Len(tr.t, tr.epochs, tr.censuses)
		require.Equal(tr.t, tr.calls+1, tr.censuses)
		require.Equal(tr.t, []string(nil), q.Args[1], "the project census covers the global epoch vector")
		var expected map[string]json.RawMessage
		require.NoError(tr.t, json.Unmarshal(q.Args[2].([]byte), &expected))
		require.Len(tr.t, expected, 4)
		before := tr.epochs[tr.calls]
		var generation string
		require.NoError(tr.t, json.Unmarshal(expected["$generation"], &generation))
		require.Equal(tr.t, before.generation, generation)
		require.Equal(tr.t, fmt.Sprint(before.root), string(expected[""]))
		require.Equal(tr.t, fmt.Sprint(before.sum), string(expected["$sum"]))
		require.Equal(tr.t, fmt.Sprint(before.count), string(expected["$count"]))
		tr.calls++
	}
	return ctx
}

func testBindingProjectInviteConfirmation(t *testing.T, verifier string, activateInvite bool, wantConflicts int, limit *verificationCost, stage ...migrationStage) {
	t.Helper()
	const sweepAttempts = 4
	var target bindingPublicationTarget
	w, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) {
		target = seedBindingPublicationTarget(t, r, r.a, "invite_confirmation", "project")
	}, stage...)
	r := bindingFunctionalRequestRig(t, w.r, context.WithoutCancel(w.ctx))
	w.r, w.ctx = r, r.ctx
	w.ops = operations.NewRepo(r.runtime, "kaname")
	var major int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::int / 10000`).Scan(&major))
	require.Equal(t, 16, major)

	f := bindingLocalEpochFixture{sevenCRUDPublicWorld: w, store: personalBootstrapRegistrationStore(t, r, seat)}
	registrar, _, _ := admissionRegistrar(t, r, regStore{inner: f.store})
	engine := bindingStageEngine(t, r, nil)
	var invites [sweepAttempts]registration.Output
	if activateInvite {
		inviter := registerProjectInviteUser(t, r, registrar, "project-sweep-inviter@example.invalid")
		require.False(t, inviter.Invited)
		confirmProjectInviteUser(t, f, inviter)
		require.NotEqual(t, r.a, string(inviter.View.User.AccountID))
		invite := newProjectInviteUseCase(t, w)
		for i := range invites[:max(1, wantConflicts)] {
			invites[i] = prepareProjectInvite(t, w, invite, registrar, inviter.View.User.ID, inviter.View.User.AccountID,
				fmt.Sprintf("project-sweep-invite-%d@example.invalid", i))
		}
	}

	require.NoError(t, engine.SweepBinding(r.ctx, target.binding))
	queue, claim := claimVerificationTarget(t, r, target.binding)
	claim.Observation = &seed.BindingObservation{}
	var projects []string
	var membershipMaintenance pgx.Tx
	trace := &projectInviteConfirmationTrace{t: t, verifier: verifier}
	if wantConflicts == 0 {
		trace.budget = func(conn *pgx.Conn, q pgx.TraceQueryStartData) {
			t.Helper()
			limits := verificationCost{q.Args[len(q.Args)-2].(int), q.Args[len(q.Args)-1].(int)}
			if limit != nil {
				// Only lower the two parameters of the actual v4 SQL call on this
				// fixture. Keep the live transaction, claim and normal ACK path.
				require.True(t, activateInvite)
				require.Equal(t, inviteRebaseCall, verifier)
				require.GreaterOrEqual(t, limits.rows, limit.rows)
				require.GreaterOrEqual(t, limits.reads, limit.reads)
				q.Args[len(q.Args)-2], q.Args[len(q.Args)-1] = limit.rows, limit.reads
				return
			}
			cost := probeVerificationCost(t, r, conn, q, limits)
			// Both operations have ROOT +2, sum +13 and one birth. Only the
			// activation consumes the additional producer and journal reads.
			want := verificationCost{14, 23}
			if activateInvite {
				want = verificationCost{41, 35}
			}
			require.Equal(t, want, cost)
		}
	}
	trace.beforeEntry = func(attempt int) projectAccountCreateEpochs {
		t.Helper()
		require.LessOrEqual(t, attempt, sweepAttempts)
		verificationAssertUnapplied(t, r, claim)
		before := readProjectInviteConfirmationEpochs(t, r)
		var delta projectInviteConfirmationDelta
		if activateInvite {
			delta = activateProjectInvite(t, f, invites[attempt-1], verifier == inviteRebaseCall)
		} else {
			delta = registerAndConfirmProjectInvitePeer(t, f, registrar, fmt.Sprintf("project-sweep-fresh-%d@example.invalid", attempt))
			// Both registration and ordinary confirmation have committed.
			// Maintenance of memberships and the optional invitation journal
			// must not block the writer or force a new census
			// when the two ordinary journals already cover this interval.
			require.Nil(t, membershipMaintenance)
			holder, err := r.admin.Begin(r.ctx)
			require.NoError(t, err)
			lifecycleRollback(t, holder)
			_, err = holder.Exec(r.ctx, "LOCK TABLE ONLY kaname.memberships IN SHARE MODE NOWAIT")
			require.NoError(t, err)
			if verifier == inviteRebaseCall {
				_, err = holder.Exec(r.ctx, "LOCK TABLE ONLY kaname_reconcile.binding_invite_confirmation_delta IN ACCESS EXCLUSIVE MODE NOWAIT")
				require.NoError(t, err)
			}
			membershipMaintenance = holder
		}

		projects = append(projects, delta.project)
		checkProjectBirthDecision(t, r, target, delta.project, 0)
		verificationAssertUnapplied(t, r, claim)
		return before.projectAccountCreateEpochs
	}

	err := bindingStageEngine(t, r, trace).SweepBinding(seed.WithBindingClaim(r.ctx, claim), claim.ID)
	if membershipMaintenance != nil {
		require.NoError(t, membershipMaintenance.Rollback(r.ctx))
	}
	t.Logf("censuses=%d verifier_checks=%d snapshot_conflicts=%d application_attempts=%d",
		trace.censuses, trace.calls, len(trace.conflicts), trace.applies)
	// An exhausted SQL budget and an exhausted snapshot retry budget must
	// both leave the original claim usable. A fresh invocation does not
	// inject a second activation or override the normal SQL limits.
	recoverClaim := func() {
		t.Helper()
		recovery := &projectInviteConfirmationTrace{t: t, verifier: verifier, beforeEntry: func(int) projectAccountCreateEpochs {
			return readProjectAccountCreateEpochs(t, r)
		}}
		require.NoError(t, bindingStageEngine(t, r, recovery).SweepBinding(seed.WithBindingClaim(r.ctx, claim), claim.ID))
		recovery.check(t, 1, 0, 1)
		verificationFinishClaim(t, r, queue, claim)
		assertProjectInviteWork(t, r, claim, claim.Generation, claim.Generation)
	}
	if limit != nil {
		require.Len(t, trace.decisions, 1)
		if *limit != (verificationCost{41, 35}) {
			require.Error(t, err)
			bindingVerificationSQLState(t, trace.decisions[0], "54000")
			trace.check(t, 1, 0, 0)
			require.Len(t, projects, 1)
			verificationAssertUnapplied(t, r, claim)
			assertProjectInviteWork(t, r, claim, claim.Generation, claim.Generation-1)
			checkProjectBirthDecision(t, r, target, projects[0], 0)
			recoverClaim()
			checkProjectBirthDecision(t, r, target, projects[0], 1)
			return
		}
		require.NoError(t, trace.decisions[0])
	}
	if wantConflicts == 0 {
		require.NoError(t, err)
	}
	require.Len(t, projects, trace.censuses)

	if wantConflicts > 0 {
		require.ErrorIs(t, err, iamerr.ErrAborted)
		require.ErrorIs(t, err, kaname.ErrBindingStageEpochChanged)
		require.Equal(t, "rebase_publication_v3", seed.BindingConflictStageName(err))
		require.Len(t, trace.decisions, wantConflicts)
		var original, returned *pgconn.PgError
		require.ErrorAs(t, trace.decisions[len(trace.decisions)-1], &original)
		require.ErrorAs(t, err, &returned)
		require.Same(t, original, returned)
		require.Equal(t, "40001", returned.Code)
		require.Equal(t, "binding stage changed", returned.Message)
		require.Equal(t, "binding stage retry exhausted: "+
			errors.Join(iamerr.ErrAborted, kaname.ErrBindingStageEpochChanged, returned).Error(), err.Error())
		trace.check(t, wantConflicts, wantConflicts, 0)
		verificationAssertUnapplied(t, r, claim)
		for _, project := range projects {
			checkProjectBirthDecision(t, r, target, project, 0)
		}
		recoverClaim()
	} else {
		// A continuation for an independent birth should keep the first
		// census, acknowledge it once, and leave the new project to follow-on.
		require.NoError(t, err)
		trace.check(t, 1, 0, 1)
		if verifier == inviteRebaseCall {
			require.Len(t, claim.Observation.Attempts, 1)
			require.Equal(t, "v4", claim.Observation.Attempts[0].ProjectVerifier)
		}
		checkProjectBirthDecision(t, r, target, projects[0], 0)
		verificationFinishClaim(t, r, queue, claim)
		follow, err := claimDeltaTarget(t, r, queue, target.binding, time.Minute)
		require.NoError(t, err)
		require.Equal(t, claim.ID, follow.ID)
		require.Equal(t, claim.Generation+1, follow.Generation)
		require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, follow), claim.ID))
		verificationFinishClaim(t, r, queue, follow)
	}
	for _, project := range projects {
		checkProjectBirthDecision(t, r, target, project, 1)
	}
}

func testBindingProjectInviteActivationIntervals(t *testing.T) {
	t.Helper()
	testProjectInviteEdges(t)

	var homeControl string
	for _, name := range []string{
		"same_home_pair", "mixed_registration_and_account_create", "foreign_home_generation",
		"home_dependency_control", "home_dependency",
		"changed_binding_dependency_control", "changed_binding_dependency",
		"missing_history_control", "missing_history",
		"takeover_before_rebase_control", "takeover_before_rebase",
		"expired_at_commit_control", "expired_at_commit",
	} {
		t.Run(name, func(t *testing.T) {
			testProjectInviteInterval(t, name, func(inventory string) {
				t.Helper()
				if name == "home_dependency_control" {
					homeControl = inventory
				} else {
					require.NotEmpty(t, homeControl, "run the home control before its changed side")
					require.Equal(t, homeControl, inventory, "home dependency must be the only change")
				}
			})
		})
	}
}

// Every paired case starts with the same logical data in its own database.
// Fresh account and project IDs differ across databases. Compare all epoch
// revisions, project keys and materialized decisions using stable account
// names, plus the source and coordinate counts of the actual initial capture.
func projectInviteInventory(t *testing.T, r protocolRig, target bindingPublicationTarget, input verificationCaptureInput,
	inviterHome domain.AccountID, inviter domain.UserID,
) string {
	t.Helper()
	var inventory string
	// The inviter's personal account gets a new name on every registration.
	// Identify just that row by its actual owner and account, preserving
	// the names and scopes of all other accounts.
	require.NoError(t, r.admin.QueryRow(r.ctx, `WITH account_keys AS (
		SELECT id,CASE WHEN id=$4 AND owner_user_id=$5 THEN '@inviter' ELSE name END AS name
		FROM ONLY kaname.accounts
	) SELECT jsonb_build_array(
		ARRAY(SELECT jsonb_build_array(coalesce(a.name,e.scope),e.revision)
			FROM ONLY kaname.authority_binding_epoch e LEFT JOIN account_keys a ON a.id=e.scope
			ORDER BY 1),
		ARRAY(SELECT jsonb_build_array(a.name,p.name)
			FROM ONLY kaname.projects p JOIN account_keys a ON a.id=p.account_id
			ORDER BY 1),
		ARRAY(SELECT jsonb_build_array(a.name,p.name,m.verification_status)
			FROM ONLY kaname.access_binding_target_members m
			JOIN ONLY kaname.projects p ON p.id=m.object_id
			JOIN account_keys a ON a.id=p.account_id
			WHERE m.binding_id=$1 AND m.object_type='iam.project' ORDER BY 1),
		(SELECT count(*) FROM ONLY kaname_reconcile.binding_invite_confirmation_delta),
		$2::int,$3::int
	)::text`, target.binding, len(input.Sources), len(input.Coordinates), inviterHome, inviter).Scan(&inventory))
	require.Contains(t, inventory, `"@inviter"`)
	return inventory
}

func testProjectInviteInterval(t *testing.T, name string, recordInventory func(string)) {
	t.Helper()
	var independentTarget, homeTarget bindingPublicationTarget
	var invitationHome, controlHome, importedHome domain.Account
	var owner string
	w, seat := projectBirthFixture(t, func(r protocolRig) {
		independentTarget = seedBindingPublicationTarget(t, r, r.a, "invite_confirmation", "project")
		owner = bindingPublicOwner(t, r)
		seedBindingUpdateMethod(t, r, owner, independentTarget.binding)

		// The home dependency uses the same owner binding and structural facts
		// as Account.Create, so the inviter exercises the public authorization.
		invitationHome, _ = sevenCRUDSeedAccount(t, r, "invite-confirmation-home")
		controlHome, _ = sevenCRUDSeedAccount(t, r, "invite-control-home")
		homeTarget = seedBindingPublicationTarget(t, r, string(invitationHome.ID), "invite_home_dependency", "project")
		if name != "foreign_home_generation" {
			return
		}
		// Model a pre-existing epoch imported from a database whose transaction
		// counter was ahead of this cluster. Only the fixture's generation is
		// set before activation. The confirmation, history and both snapshots
		// must be produced by the real local transactions.
		importedHome, _ = sevenCRUDSeedAccount(t, r, "invite-imported-home")
		tag, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.authority_binding_epoch
			SET generation=(pg_snapshot_xmax(pg_current_snapshot())::text::numeric+100000)::text
			WHERE scope=$1`, importedHome.ID)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	})
	f := bindingLocalEpochFixture{sevenCRUDPublicWorld: w, store: personalBootstrapRegistrationStore(t, w.r, seat)}
	registrar, _, _ := admissionRegistrar(t, w.r, regStore{inner: f.store})
	invite := newProjectInviteUseCase(t, w)
	inviter := registerProjectInviteUser(t, w.r, registrar, "project-sweep-inviter@example.invalid")
	require.False(t, inviter.Invited)
	confirmProjectInviteUser(t, f, inviter)
	inviterID, independentHome := inviter.View.User.ID, inviter.View.User.AccountID
	require.NotEqual(t, w.r.a, string(independentHome))
	require.NoError(t, bindingStageEngine(t, w.r, nil).SweepBinding(w.ctx, independentTarget.binding))

	scenario, control := strings.CutSuffix(name, "_control")
	r := bindingFunctionalRequestRig(t, f.r, context.WithoutCancel(w.ctx))
	f.r, f.ctx = r, r.ctx
	target := independentTarget
	actor, home := inviterID, independentHome
	var pending registration.Output
	if scenario == "home_dependency" {
		target = homeTarget
		require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, target.binding))
		// Prepare both homes in the same order in each fixture. Only the
		// selected confirmation may change which account intersects the keys.
		outside := prepareProjectInvite(t, f.sevenCRUDPublicWorld, invite, registrar,
			controlHome.OwnerUserID, controlHome.ID, "project-sweep-outside@example.invalid")
		inside := prepareProjectInvite(t, f.sevenCRUDPublicWorld, invite, registrar,
			invitationHome.OwnerUserID, invitationHome.ID, "project-sweep-inside@example.invalid")
		pending = inside
		if control {
			pending = outside
		}
		home = pending.View.User.AccountID
	} else {
		if name == "foreign_home_generation" {
			actor, home = importedHome.OwnerUserID, importedHome.ID
		}
		pending = prepareProjectInvite(t, f.sevenCRUDPublicWorld, invite, registrar, actor, home,
			fmt.Sprintf("project-sweep-%s@example.invalid", strings.ReplaceAll(scenario, "_", "-")))
	}
	if scenario == "takeover_before_rebase" || scenario == "expired_at_commit" {
		publish := func() string {
			return activateProjectInvite(t, f, pending, true).project
		}
		atCommit := scenario == "expired_at_commit"
		var evidence projectInviteEvidence
		if control {
			evidence = checkProjectBirthLease(t, r, target, atCommit, false, publish)
		} else {
			evidence = checkProjectBirthLeaseLoss(t, r, target, atCommit, publish)
		}
		evidence.log(t)
		return
	}
	var second registration.Output
	if name == "same_home_pair" {
		second = prepareProjectInvite(t, f.sevenCRUDPublicWorld, invite, registrar, actor, home,
			"project-sweep-same-home-second@example.invalid")
	}

	queue, claim := claimVerificationTarget(t, r, target.binding)
	claim.Observation = &seed.BindingObservation{}
	needsFreshCensus := name == "home_dependency" || name == "changed_binding_dependency" || name == "missing_history"
	pauses := []string{verificationEntry}
	if needsFreshCensus {
		pauses = append(pauses, verificationEntry)
	}
	sweep := startVerificationSweep(t, r, claim, false, pauses...)
	first := sweep.pause(t)
	require.Equal(t, "global", first.args[0])
	require.Equal(t, 1, sweep.censuses)
	input := sweep.captureInput(t)
	require.Equal(t, string(target.binding), input.Binding)
	var anchorAccount string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT p.account_id
		FROM ONLY kaname.access_bindings b JOIN ONLY kaname.projects p ON p.id=b.resource_id
		WHERE b.id=$1 AND b.resource_type='project'`, target.binding).Scan(&anchorAccount))
	require.Equal(t, name == "home_dependency", anchorAccount == string(home))
	var dependencies []string
	if scenario == "home_dependency" {
		sourceAndAnchorKeys, subjectKeys := projectBindingDependencyKeys(t, r, input)
		dependencies = append(sourceAndAnchorKeys, subjectKeys...)
		require.Contains(t, dependencies, string(invitationHome.ID))
		require.NotContains(t, dependencies, string(controlHome.ID))
		recordInventory(projectInviteInventory(t, r, target, input, independentHome, inviterID))
		// Only the intersection changes. Neither participant of this
		// pair carries the imported epoch from foreign_home_generation.
		var localHomes int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*)
			FROM ONLY kaname.authority_binding_epoch
			WHERE scope IN ($1,$2) AND generation::xid8 < pg_snapshot_xmax(pg_current_snapshot())`,
			invitationHome.ID, controlHome.ID).Scan(&localHomes))
		require.Equal(t, 2, localHomes)
	}

	before := readProjectInviteConfirmationEpochs(t, r)
	var activated projectInviteConfirmationDelta
	if name == "missing_history" {
		holder, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, holder)
		_, err = holder.Exec(r.ctx, `LOCK TABLE ONLY kaname_reconcile.binding_invite_confirmation_delta IN SHARE MODE`)
		require.NoError(t, err)
		activated = activateProjectInvite(t, f, pending, false)
		require.NoError(t, holder.Rollback(r.ctx))
		require.Zero(t, sevenCRUDCount(t, f.sevenCRUDPublicWorld, `SELECT count(*)
			FROM ONLY kaname_reconcile.binding_invite_confirmation_delta WHERE keys[1]=$1`, pending.View.User.ID))
	} else {
		activated = activateProjectInvite(t, f, pending, true)
	}
	require.NotEqual(t, target.user, string(pending.View.User.ID))
	require.False(t, projectInviteCapturedProject(input, activated.project))
	if scenario == "home_dependency" {
		var intersections []string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT ARRAY(
			SELECT DISTINCT key FROM unnest(d.keys) AS keys(key) WHERE key=ANY($3::text[]) ORDER BY key)
			FROM ONLY kaname_reconcile.binding_invite_confirmation_delta d WHERE d.keys[1]=$1 AND d.keys[3]=$2`,
			pending.View.User.ID, activated.project, dependencies).Scan(&intersections))
		if control {
			require.Empty(t, intersections)
		} else {
			require.Equal(t, []string{string(home)}, intersections)
		}
	}
	projects := []string{activated.project}
	switch name {
	case "foreign_home_generation":
		var beyond bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT generation::xid8>pg_snapshot_xmax(pg_current_snapshot())
			FROM ONLY kaname.authority_binding_epoch WHERE scope=$1`, home).Scan(&beyond))
		require.True(t, beyond, "the stored generation cannot refer to this cluster's local activation")
	case "same_home_pair":
		other := activateProjectInvite(t, f, second, true)
		require.Equal(t, activated.home, other.home)
		require.NotEqual(t, activated.birthXID, other.birthXID)
		require.NotEqual(t, activated.account, other.account)
		projects = append(projects, other.project)
		after := readProjectInviteConfirmationEpochs(t, r)
		require.EqualValues(t, 4, after.root-before.root)
		require.EqualValues(t, 2, after.scopes[activated.home].Revision-before.scopes[activated.home].Revision)
		require.EqualValues(t, 2, after.count-before.count)
	case "mixed_registration_and_account_create":
		fresh := registerAndConfirmProjectInvitePeer(t, f, registrar, "project-sweep-mixed-fresh@example.invalid")
		created := createProjectBirthAccount(t, f.sevenCRUDPublicWorld, seat, string(inviterID))
		projects = append(projects, fresh.project, created.GetDefaultProjectId())
		after := readProjectInviteConfirmationEpochs(t, r)
		require.EqualValues(t, 3, after.count-before.count)
		require.Equal(t, 2+fresh.covered(), after.root-before.root)
	case "changed_binding_dependency":
		beforeChange := readProjectAccountCreateEpochs(t, r)
		updateProjectBirthBinding(t, f.sevenCRUDPublicWorld, owner, target.binding)
		afterChange := readProjectAccountCreateEpochs(t, r)
		require.Greater(t, afterChange.sum, beforeChange.sum)
		require.Equal(t, beforeChange.count, afterChange.count)
	}
	for _, project := range projects {
		checkProjectBirthDecision(t, r, target, project, 0)
	}
	originalWorker := assertProjectInviteLease(t, r, claim)
	close(first.resume)

	var result verificationClaimResult
	if needsFreshCensus {
		retry := sweep.pause(t)
		require.Equal(t, "global", retry.args[0])
		require.Equal(t, 2, sweep.censuses)
		require.Equal(t, 1, sweep.rebases)
		require.Len(t, sweep.conflicts, 1)
		require.Contains(t, sweep.conflicts[0], inviteRebaseCall)
		require.Zero(t, sweep.applies)
		require.Len(t, sweep.captures, 2)
		var fresh verificationCaptureInput
		require.NoError(t, json.Unmarshal(sweep.captures[1], &fresh))
		require.Equal(t, string(target.binding), fresh.Binding)
		require.True(t, projectInviteCapturedProject(fresh, activated.project))
		require.Equal(t, originalWorker, assertProjectInviteLease(t, r, claim))
		checkProjectBirthDecision(t, r, target, activated.project, 0)
		close(retry.resume)
		sweep.finish(t, 2, 1, inviteRebaseCall)
		require.Len(t, claim.Observation.Attempts, 2)
		require.Equal(t, "v4", claim.Observation.Attempts[1].ProjectVerifier)
		result = verificationFinishClaim(t, r, queue, claim)
		assertProjectInviteWork(t, r, claim, claim.Generation, claim.Generation)
	} else {
		sweep.finish(t, 1, 1, "")
		require.Equal(t, 1, sweep.rebases)
		require.Len(t, claim.Observation.Attempts, 1)
		require.Equal(t, "v4", claim.Observation.Attempts[0].ProjectVerifier)
		for _, project := range projects {
			checkProjectBirthDecision(t, r, target, project, 0)
		}
		result = verificationFinishClaim(t, r, queue, claim)
		assertProjectInviteWork(t, r, claim, claim.Generation+1, claim.Generation)
		// ACK g must leave every new project for the next generation.
		// Check the boundary before the next worker can publish anything.
		for _, project := range projects {
			checkProjectBirthDecision(t, r, target, project, 0)
		}
		finishProjectBirthOnNextWorker(t, r, target, claim)
	}
	require.Equal(t, originalWorker, result.worker)
	decision := checkProjectBirthDecision(t, r, target, activated.project, 1)
	for _, project := range projects[1:] {
		checkProjectBirthDecision(t, r, target, project, 1)
	}
	switch scenario {
	case "home_dependency", "changed_binding_dependency", "missing_history":
		readProjectInviteEvidence(t, r, claim, originalWorker, sweep.censuses, result, decision, control).log(t)
	}
}

type projectInviteEvidence struct {
	Snapshots          int   `json:"snapshots"`
	Applications       int   `json:"applications"`
	Receipt            bool  `json:"receipt"`
	ACK                bool  `json:"ack"`
	FollowACK          bool  `json:"follow_ack"`
	WorkerChanged      bool  `json:"worker_changed"`
	Own                bool  `json:"own"`
	Foreign            bool  `json:"foreign"`
	Rejected           int   `json:"rejected"`
	Audits             int   `json:"audits"`
	EdgesBefore        *int  `json:"edges_before,omitempty"`
	EdgesAfter         *int  `json:"edges_after,omitempty"`
	EdgesAtRetry       *int  `json:"edges_at_retry,omitempty"`
	RetryLease         *bool `json:"retry_lease,omitempty"`
	RetryApplied       *bool `json:"retry_applied,omitempty"`
	RetryReceipt       *bool `json:"retry_receipt,omitempty"`
	RetryACK           *bool `json:"retry_ack,omitempty"`
	EdgesAfterG        *int  `json:"edges_after_g,omitempty"`
	EdgesAfterFollow   *int  `json:"edges_after_follow,omitempty"`
	NetworkBefore      *bool `json:"network_before,omitempty"`
	NetworkAfterG      *bool `json:"network_after_g,omitempty"`
	NetworkAfterFollow *bool `json:"network_after_follow,omitempty"`
	Personal           *bool `json:"personal,omitempty"`
	History            *int  `json:"history,omitempty"`
	LostAttempts       *int  `json:"lost_attempts,omitempty"`
	LostApplied        *bool `json:"lost_applied,omitempty"`
	LostACK            *bool `json:"lost_ack,omitempty"`
}

func readProjectInviteEvidence(t *testing.T, r protocolRig, claim seed.BindingClaim, originalWorker string, snapshots int,
	result verificationClaimResult, decision projectBirthDecision, wantFollow bool,
) projectInviteEvidence {
	t.Helper()
	var followWorker string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT coalesce((
		SELECT worker FROM ONLY kaname.binding_reconcile_completion
		WHERE binding_id=$1 AND generation=$2 AND outcome='converged'),'')`,
		claim.ID, claim.Generation+1).Scan(&followWorker))
	followACK := followWorker != ""
	require.Equal(t, wantFollow, followACK)
	workerChanged := result.worker != originalWorker
	if followACK {
		require.Equal(t, originalWorker, result.worker)
		workerChanged = followWorker != originalWorker
		require.True(t, workerChanged)
	}
	return projectInviteEvidence{
		Snapshots: snapshots, Applications: result.applications, Receipt: result.receipt,
		ACK: result.ack, FollowACK: followACK, WorkerChanged: workerChanged,
		Own: decision.own, Foreign: decision.foreign, Rejected: decision.rejected, Audits: decision.audits,
	}
}

func (e projectInviteEvidence) log(t *testing.T) {
	t.Helper()
	encoded, err := json.Marshal(e)
	require.NoError(t, err)
	t.Logf("KANAME_INVITE_V1 %s", encoded)
}

func assertProjectInviteWork(t *testing.T, r protocolRig, claim seed.BindingClaim, wantRequested, wantCompleted int64) {
	t.Helper()
	var requested, completed int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT requested,completed FROM kaname.binding_reconcile_work
		WHERE binding_id=$1`, claim.ID).Scan(&requested, &completed))
	require.Equal(t, wantRequested, requested)
	require.Equal(t, wantCompleted, completed)
}

func newProjectInviteUseCase(t *testing.T, w sevenCRUDPublicWorld) *userapp.InviteUserUseCase {
	t.Helper()
	r := w.r
	runner, err := kanamepg.NewInviteDecisionRunner(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	return userapp.NewInviteUserUseCase(r.repo, w.ops, delegationNativeDoor{r: r}).
		WithInviteDecisions(runner).WithInviteTTL(time.Hour).
		WithInviteMailRateLimit(outboxtypes.InviteMailRateLimit{MaxPerWindow: 5, Window: time.Hour}, nil)
}

func registerProjectInviteUser(t *testing.T, r protocolRig, registrar *registration.RegisterUseCase, email string) registration.Output {
	t.Helper()
	out, err := registrar.Execute(r.ctx, registration.Input{
		Email: email, Password: "correct-horse-battery-staple-9",
	})
	require.NoError(t, err)
	require.False(t, out.View.EmailVerified)
	return out
}

func confirmProjectInviteUser(t *testing.T, f bindingLocalEpochFixture, out registration.Output) {
	t.Helper()
	confirmVerificationPeer(t, f, humansession.ConfirmVerificationInput{
		Bearer: out.Bearer, Code: admissionLetter(t, f.r, out.View.User.ID, "mail.verification.send"),
	})
}

func prepareProjectInvite(t *testing.T, w sevenCRUDPublicWorld, invite *userapp.InviteUserUseCase, registrar *registration.RegisterUseCase, actor domain.UserID, home domain.AccountID, email string) registration.Output {
	t.Helper()
	op, err := invite.CreateMembership(declarerCtx(w.ctx, string(actor)), membershipapp.CreateInput{
		AccountID: home, Email: domain.Email(email),
	})
	require.NoError(t, err)
	require.NotNil(t, op)
	require.Nil(t, awaitDelegatedOperation(t, w.ctx, w.ops, op.ID).Error)
	out := registerProjectInviteUser(t, w.r, registrar, email)
	subject := out.View.User
	require.True(t, out.Invited)
	require.Equal(t, domain.InviteStatusPending, subject.InviteStatus)
	require.Equal(t, home, subject.AccountID)
	member := readProjectInviteConfirmationMember(t, w.r, subject.ID)
	require.Equal(t, domain.MembershipStatePending, member.state)
	require.Equal(t, string(home), member.account)
	require.Equal(t, string(actor), member.invitedBy)
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.users u
		WHERE u.id=$1 AND u.account_id=$2 AND u.invite_status='PENDING' AND u.email_verified_at IS NULL
		  AND NOT EXISTS(SELECT FROM ONLY kaname.accounts a WHERE a.owner_user_id=u.id)`, subject.ID, home))
	return out
}

func activateProjectInvite(t *testing.T, f bindingLocalEpochFixture, out registration.Output, witnessed bool) projectInviteConfirmationDelta {
	t.Helper()
	r := f.r
	subject, home := out.View.User.ID, string(out.View.User.AccountID)
	pending := readProjectInviteConfirmationMember(t, r, subject)
	require.Equal(t, domain.MembershipStatePending, pending.state)
	require.Equal(t, home, pending.account)
	before := readProjectInviteConfirmationEpochs(t, r)
	confirmProjectInviteUser(t, f, out)
	after := readProjectInviteConfirmationEpochs(t, r)
	delta := readProjectInviteConfirmationDelta(t, r, subject, "iam.user.updated", before, after)
	assertProjectInviteConfirmationEpochs(t, before, after, home, delta.account)
	require.Equal(t, before.root+2, after.root)
	require.Equal(t, before.ordinary+2, after.ordinary)
	require.Equal(t, before.sum+13, after.sum)
	require.EqualValues(t, 10, after.scopes[delta.account].Revision)
	require.Equal(t, home, delta.home)
	require.Equal(t, delta.birthXID, after.scopes[home].XID)
	require.Equal(t, delta.birthXID, after.scopes[delta.account].XID)
	require.Equal(t, delta.birthXID, delta.userXID)
	require.Zero(t, delta.covered(), "older ROOT journals contain neither increment")
	require.Zero(t, delta.accountBirths)

	if witnessed {
		require.Equal(t, 1, sevenCRUDCount(t, f.sevenCRUDPublicWorld, `SELECT count(*)
			FROM ONLY kaname_reconcile.binding_invite_confirmation_delta
			WHERE generation=$1 AND previous_revision=$2 AND revision=$3 AND keys[1]=$4 AND keys[2]=$5
			  AND keys[3]=$6 AND keys[6]=$7 AND keys[7]=$8 AND account_revision=10 AND xmin::text=$9
			  AND home_generation=$10 AND home_previous_revision=$11 AND home_revision=$12`,
			before.generation, before.root, after.root, subject, delta.account, delta.project, home, pending.id, delta.birthXID,
			before.scopes[home].Generation, before.scopes[home].Revision, after.scopes[home].Revision))
	}
	require.EqualValues(t, 2, delta.userUpdates)
	require.Less(t, delta.lastUserUpdate, delta.accountBirth, "verification and activation precede the personal resources")
	active := readProjectInviteConfirmationMember(t, r, subject)
	require.Equal(t, domain.MembershipStateActive, active.state)
	require.Equal(t, pending.id, active.id)
	require.Equal(t, home, active.account)
	require.Equal(t, pending.invitedBy, active.invitedBy)
	require.Equal(t, delta.birthXID, active.xid)
	require.NotEqual(t, pending.xid, active.xid)
	return delta
}

func registerAndConfirmProjectInvitePeer(t *testing.T, f bindingLocalEpochFixture, registrar *registration.RegisterUseCase, email string) projectInviteConfirmationDelta {
	t.Helper()
	r := f.r
	before := readProjectInviteConfirmationEpochs(t, r)
	out := registerProjectInviteUser(t, r, registrar, email)
	require.False(t, out.Invited)
	subject, account := out.View.User.ID, string(out.View.User.AccountID)
	registered := readProjectInviteConfirmationEpochs(t, r)
	assertProjectInviteConfirmationEpochs(t, before, registered, "", account)
	require.Greater(t, registered.root, before.root)
	require.Equal(t, before.ordinary, registered.ordinary)
	member := readProjectInviteConfirmationMember(t, r, subject)
	require.Equal(t, domain.MembershipStateActive, member.state)
	require.Equal(t, account, member.account)
	require.Empty(t, member.invitedBy)

	confirmProjectInviteUser(t, f, out)
	after := readProjectInviteConfirmationEpochs(t, r)
	require.Equal(t, registered.generation, after.generation)
	require.True(t, maps.Equal(registered.scopes, after.scopes), "ACTIVE confirmation preserves all account epochs")
	require.Equal(t, registered.root+1, after.root)
	require.Equal(t, registered.ordinary+1, after.ordinary)
	require.Equal(t, registered.sum+1, after.sum)
	require.Equal(t, registered.count, after.count)
	require.Equal(t, member, readProjectInviteConfirmationMember(t, r, subject))

	delta := readProjectInviteConfirmationDelta(t, r, subject, "iam.user.created", before, after)
	require.Equal(t, account, delta.account)
	require.Equal(t, account, delta.home)
	require.Equal(t, member.xid, delta.birthXID)
	require.NotEqual(t, delta.birthXID, delta.userXID)
	require.Equal(t, delta.birthXID, registered.scopes[account].XID)
	require.EqualValues(t, 1, delta.registrations)
	require.Equal(t, registered.root-before.root, delta.registrationSpan)
	require.EqualValues(t, 1, delta.verificationRows)
	require.True(t, delta.currentVerification)
	require.EqualValues(t, 1, delta.userUpdates)
	require.Less(t, delta.projectBirth, delta.lastUserUpdate)
	require.Equal(t, after.root-before.root, delta.covered(), "fresh registration and ACTIVE confirmation cover the whole ROOT interval")
	require.Zero(t, delta.publicationRows)
	require.Zero(t, delta.accountBirths)
	return delta
}

func (tr *projectInviteConfirmationTrace) check(t *testing.T, censuses, conflicts, applies int) {
	t.Helper()
	require.Equal(t, censuses, tr.censuses)
	require.Equal(t, censuses, tr.calls)
	require.Len(t, tr.conflicts, conflicts)
	for _, conflict := range tr.conflicts {
		require.Contains(t, conflict, tr.verifier)
	}
	require.Equal(t, applies, tr.applies)
}

type projectInviteScopeEpoch struct {
	Generation string `json:"generation"`
	Revision   int64  `json:"revision"`
	XID        string `json:"xid"`
}

type projectInviteConfirmationEpochs struct {
	projectAccountCreateEpochs
	scopes map[string]projectInviteScopeEpoch
}

func readProjectInviteConfirmationEpochs(t *testing.T, r protocolRig) projectInviteConfirmationEpochs {
	t.Helper()
	var e projectInviteConfirmationEpochs
	var scopes []byte
	require.NoError(t, r.admin.QueryRow(r.ctx, `WITH epoch AS (
		SELECT kaname.authority_binding_epoch_read(NULL::text[]) v
	), accounts AS (
		SELECT coalesce(jsonb_object_agg(scope,jsonb_build_object('generation',generation,'revision',revision,'xid',xmin::text)),'{}'::jsonb) v
		FROM ONLY kaname.authority_binding_epoch WHERE scope<>''
	)
	SELECT epoch.v->>'$generation',(epoch.v->>'')::bigint,o.revision,(epoch.v->>'$sum')::bigint,(epoch.v->>'$count')::bigint,accounts.v
	FROM epoch CROSS JOIN accounts CROSS JOIN ONLY kaname_reconcile.binding_ordinary_root_epoch o WHERE o.singleton`).
		Scan(&e.generation, &e.root, &e.ordinary, &e.sum, &e.count, &scopes))
	require.NoError(t, json.Unmarshal(scopes, &e.scopes))
	require.EqualValues(t, len(e.scopes)+1, e.count)
	return e
}

func assertProjectInviteConfirmationEpochs(t *testing.T, before, after projectInviteConfirmationEpochs, home, personal string) {
	t.Helper()
	require.Equal(t, before.generation, after.generation)
	require.EqualValues(t, 1, after.count-before.count)
	_, previouslyPresent := before.scopes[personal]
	require.False(t, previouslyPresent)
	birth, present := after.scopes[personal]
	require.True(t, present)
	require.Positive(t, birth.Revision)
	var homeAdvance int64
	for scope, old := range before.scopes {
		current, present := after.scopes[scope]
		require.True(t, present, "all previous account scopes survive")
		if scope == home {
			require.Equal(t, old.Generation, current.Generation)
			homeAdvance = current.Revision - old.Revision
			require.EqualValues(t, 1, homeAdvance)
		} else {
			require.True(t, current == old, "unrelated account scopes preserve their epochs")
		}
	}
	if home != "" {
		require.EqualValues(t, 1, homeAdvance, "the existing home scope advanced")
	}
	require.Equal(t, after.root-before.root+homeAdvance+birth.Revision, after.sum-before.sum)
	t.Logf("root_advance=%d ordinary_root_advance=%d epoch_sum_advance=%d epoch_count_advance=%d home_advance=%d personal_revision=%d",
		after.root-before.root, after.ordinary-before.ordinary, after.sum-before.sum, after.count-before.count, homeAdvance, birth.Revision)
}

type projectInviteConfirmationMember struct {
	id, account, invitedBy, xid string
	state                       domain.MembershipState
}

func readProjectInviteConfirmationMember(t *testing.T, r protocolRig, subject domain.UserID) projectInviteConfirmationMember {
	t.Helper()
	var m projectInviteConfirmationMember
	var count int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT id,account_id,state,coalesce(invited_by,''),xmin::text,count(*) OVER ()
		FROM ONLY kaname.memberships WHERE user_id=$1`, subject).
		Scan(&m.id, &m.account, &m.state, &m.invitedBy, &m.xid, &count))
	require.Equal(t, 1, count)
	return m
}

type projectInviteConfirmationDelta struct {
	project, account, home, birthXID, userXID                              string
	registrations, registrationSpan, verificationRows, publicationRows     int64
	accountBirths, userUpdates, lastUserUpdate, accountBirth, projectBirth int64
	currentVerification                                                    bool
}

func (d projectInviteConfirmationDelta) covered() int64 {
	return d.registrationSpan + d.verificationRows + d.publicationRows
}

func readProjectInviteConfirmationDelta(t *testing.T, r protocolRig, subject domain.UserID, audit string, before, after projectInviteConfirmationEpochs) projectInviteConfirmationDelta {
	t.Helper()
	var d projectInviteConfirmationDelta
	var birthAudit, confirmationAudit bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `
		SELECT p.id,a.id,u.account_id,p.xmin::text,u.xmin::text,
		  (SELECT count(*)=1 FROM ONLY kaname.audit_outbox o
		    WHERE o.event_type=$2 AND o.event_payload->>'resource_id'=u.id AND o.xmin=p.xmin),
		  (SELECT count(*)=1 FROM ONLY kaname.audit_outbox o
		    WHERE o.event_type=$6 AND o.event_payload->>'user_id'=u.id AND o.xmin=u.xmin),
		  (SELECT count(*) FROM ONLY kaname_reconcile.binding_registration_delta d
		    WHERE d.generation=$3 AND d.previous_revision >= $4 AND d.revision <= $5),
		  (SELECT coalesce(sum(d.revision-d.previous_revision),0) FROM ONLY kaname_reconcile.binding_registration_delta d
		    WHERE d.generation=$3 AND d.previous_revision >= $4 AND d.revision <= $5),
		  (SELECT count(*) FROM ONLY kaname_reconcile.binding_verification_delta d
		    WHERE d.generation=$3 AND d.revision > $4 AND d.revision <= $5
		      AND d.slot=mod(d.revision,4096) AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid),
		  (SELECT count(*) FROM ONLY kaname_reconcile.binding_publication_delta d
		    WHERE d.generation=$3 AND d.scope='' AND d.revision > $4 AND d.revision <= $5
		      AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid),
		  (SELECT count(*) FROM ONLY kaname_reconcile.binding_account_create_delta d
		    WHERE d.generation=$3 AND d.keys[2]=a.id AND d.xmin=p.xmin),
		  EXISTS(SELECT FROM ONLY kaname_reconcile.binding_verification_delta d
		    WHERE d.generation=$3 AND d.revision=$5 AND d.slot=mod(d.revision,4096)
		      AND d.user_id=u.id AND d.account_id=u.account_id
		      AND d.xmin=u.xmin AND d.xmin=mod(d.event_xid::text::numeric,4294967296)::text::xid),
		  journal.user_updates,journal.last_user_update,journal.account_birth,journal.project_birth
		FROM ONLY kaname.users u
		JOIN ONLY kaname.accounts a ON a.owner_user_id=u.id
		JOIN ONLY kaname.projects p ON p.account_id=a.id AND p.name='default' AND p.xmin=a.xmin
		CROSS JOIN LATERAL (
		  SELECT count(*) FILTER (WHERE x.user_update) AS user_updates,
		    coalesce(max(x.sequence_no) FILTER (WHERE x.user_update),0) AS last_user_update,
		    coalesce(min(x.sequence_no) FILTER (WHERE x.account_creation),0) AS account_birth,
		    coalesce(min(x.sequence_no) FILTER (WHERE x.project_creation),0) AS project_birth
		  FROM (
		    SELECT j.sequence_no,
		      j.xmin=u.xmin AND j.resource_kind='iam_user' AND j.resource_id=u.id AND j.event_type='UPDATED' AS user_update,
		      j.xmin=a.xmin AND j.resource_kind='account' AND j.resource_id=a.id AND j.event_type='CREATED' AS account_creation,
		      j.xmin=p.xmin AND j.resource_kind='project' AND j.resource_id=p.id AND j.event_type='CREATED' AS project_creation
		    FROM ONLY kaname.resource_journal j WHERE j.resource_id IN (u.id,a.id,p.id)
		  ) x
		) journal
		WHERE u.id=$1 AND u.invite_status='ACTIVE' AND isfinite(u.email_verified_at)`,
		subject, audit, after.generation, before.root, after.root, humansession.AuditEmailVerified).
		Scan(&d.project, &d.account, &d.home, &d.birthXID, &d.userXID, &birthAudit, &confirmationAudit,
			&d.registrations, &d.registrationSpan, &d.verificationRows, &d.publicationRows, &d.accountBirths,
			&d.currentVerification, &d.userUpdates, &d.lastUserUpdate, &d.accountBirth, &d.projectBirth))
	require.True(t, birthAudit, "the personal project and %s belong to the same committed writer", audit)
	require.True(t, confirmationAudit, "the confirmation audit belongs to the user update")
	require.True(t, d.account != r.a && d.account != r.b)
	require.Positive(t, d.accountBirth)
	require.Positive(t, d.lastUserUpdate)
	require.Less(t, d.accountBirth, d.projectBirth)
	t.Logf("root_covered=%d root_gap=%d registrations=%d verification_rows=%d root_publications=%d account_births=%d user_journal_updates=%d",
		d.covered(), after.root-before.root-d.covered(), d.registrations, d.verificationRows, d.publicationRows, d.accountBirths, d.userUpdates)
	return d
}
