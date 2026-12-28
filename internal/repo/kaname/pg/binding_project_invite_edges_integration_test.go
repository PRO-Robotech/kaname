// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	"github.com/PRO-Robotech/kaname/internal/passwordverify"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func testProjectInviteEdges(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		name    string
		network bool
		changed bool
	}{
		{name: "absent_incoming_dependency_control", network: true},
		{name: "absent_incoming_dependency", network: true, changed: true},
		{name: "recovery_activation_control"},
		{name: "recovery_activation", changed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testProjectInviteEdge(t, tc.network, tc.changed)
		})
	}
}

func testProjectInviteEdge(t *testing.T, withNetwork, changed bool) {
	t.Helper()
	var target bindingPublicationTarget
	var home domain.Account
	var homeOwnerBinding domain.AccessBindingID
	var network string
	w, seat := projectBirthFixture(t, func(r protocolRig) {
		target = seedBindingPublicationTarget(t, r, r.a, "invite_edges", "project")
		home, homeOwnerBinding = sevenCRUDSeedAccount(t, r, "invite-edge-home")
		if withNetwork {
			network = ids.NewID("net")
			_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.resource_mirror(object_type,object_id)
				VALUES ('vpc.network',$1)`, network)
			require.NoError(t, err)
		}
	})
	r := w.r
	f := bindingLocalEpochFixture{sevenCRUDPublicWorld: w, store: personalBootstrapRegistrationStore(t, r, seat)}
	registrar, hasher, rule := admissionRegistrar(t, r, regStore{inner: f.store})
	pending := prepareProjectInvite(t, w, newProjectInviteUseCase(t, w), registrar,
		home.OwnerUserID, home.ID, "project-invite-edge@example.invalid")
	subject := pending.View.User.ID
	require.NotEqual(t, target.user, string(subject))
	require.NotEqual(t, r.a, string(home.ID))
	originalMember := readProjectInviteConfirmationMember(t, r, subject)

	var recoverInvite func() string
	if !withNetwork {
		// Both lanes begin with a registered PENDING invitee whose home owner
		// already has access to the member, and a deliverable recovery code.
		require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, homeOwnerBinding,
			"user:"+string(home.OwnerUserID), "owner", "account:"+string(home.ID)))
		checkProjectInviteVerb(t, r, home.OwnerUserID, "iam_user", string(subject), true)
		recoverInvite = prepareProjectInviteRecovery(t, w, seat, pending, hasher, rule)
	}

	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, target.binding))
	queue, claim := claimVerificationTarget(t, r, target.binding)
	claim.Observation = &seed.BindingObservation{}
	pauses := []string{verificationEntry}
	if changed {
		pauses = append(pauses, verificationEntry)
	}
	sweep := startVerificationSweep(t, r, claim, false, pauses...)
	first := sweep.pause(t)
	require.Equal(t, "global", first.args[0])
	require.Equal(t, 1, sweep.censuses)
	originalCapture := sweep.captureInput(t)
	require.Equal(t, string(target.binding), originalCapture.Binding)

	var mirrorXID string
	var edgesBefore, edgesAfter int
	var networkBefore bool
	if withNetwork {
		mirrorXID, edgesBefore = checkProjectInviteNetwork(t, r, subject, network, "", 0)
	}
	var project string
	wantHistory := 1
	if !withNetwork && changed {
		project = recoverInvite()
		wantHistory = 0
	} else {
		project = activateProjectInvite(t, f, pending, true).project
	}
	require.False(t, projectInviteCapturedProject(originalCapture, project), "the first census precedes the personal project")
	history := sevenCRUDCount(t, w, `SELECT count(*)
		FROM ONLY kaname_reconcile.binding_invite_confirmation_delta WHERE keys[1]=$1 OR keys[3]=$2`, subject, project)
	require.Equal(t, wantHistory, history)
	checkProjectInviteActivation(t, w, subject, originalMember, project)
	if withNetwork {
		checkProjectInviteVerb(t, r, subject, "project", project, true)
		networkBefore = checkProjectInviteVerb(t, r, subject, "vpc_network", network, false)
		if changed {
			insertProjectInviteNetworkEdge(t, r, network, project)
		}
	}

	wantEdges := 0
	if withNetwork && changed {
		wantEdges = 1
	}
	if withNetwork {
		var currentMirror string
		currentMirror, edgesAfter = checkProjectInviteNetwork(t, r, subject, network, project, wantEdges)
		require.Equal(t, mirrorXID, currentMirror)
	}
	checkProjectBirthDecision(t, r, target, project, 0)
	originalWorker := assertProjectInviteLease(t, r, claim)
	close(first.resume)

	var result verificationClaimResult
	var retryLease projectInviteLease
	var edgesAtRetry, edgesAfterG int
	if changed {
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
		require.True(t, projectInviteCapturedProject(fresh, project), "the fresh census includes the personal project")
		if withNetwork {
			currentMirror, edges := checkProjectInviteNetwork(t, r, subject, network, project, 1)
			require.Equal(t, mirrorXID, currentMirror)
			require.Equal(t, edgesAfter, edges)
			edgesAtRetry = edges
		}
		checkProjectBirthDecision(t, r, target, project, 0)
		retryLease = readProjectInviteLease(t, r, claim)
		require.Equal(t, originalWorker, retryLease.worker)
		close(retry.resume)
		sweep.finish(t, 2, 1, inviteRebaseCall)
		require.Len(t, claim.Observation.Attempts, 2)
		require.Equal(t, "v4", claim.Observation.Attempts[1].ProjectVerifier)
		result = verificationFinishClaim(t, r, queue, claim)
		assertProjectInviteWork(t, r, claim, claim.Generation, claim.Generation)
	} else {
		result = finishProjectBirthInitialClaim(t, r, queue, claim, sweep)
		checkProjectBirthDecision(t, r, target, project, 0)
	}
	require.Equal(t, originalWorker, result.worker)
	var networkAfterG bool
	if withNetwork {
		currentMirror, edges := checkProjectInviteNetwork(t, r, subject, network, project, wantEdges)
		require.Equal(t, mirrorXID, currentMirror)
		require.Equal(t, edgesAfter, edges)
		edgesAfterG = edges
		networkAfterG = checkProjectInviteVerb(t, r, subject, "vpc_network", network, changed)
	}
	if !changed {
		finishProjectBirthOnNextWorker(t, r, target, claim)
	}
	decision := checkProjectBirthDecision(t, r, target, project, 1)
	personal := checkProjectInviteVerb(t, r, subject, "project", project, true)
	evidence := readProjectInviteEvidence(t, r, claim, originalWorker, sweep.censuses, result, decision, !changed)
	evidence.Personal = &personal
	if withNetwork {
		evidence.EdgesBefore, evidence.EdgesAfter = &edgesBefore, &edgesAfter
		evidence.EdgesAfterG = &edgesAfterG
		evidence.NetworkBefore, evidence.NetworkAfterG = &networkBefore, &networkAfterG
		if changed {
			evidence.EdgesAtRetry = &edgesAtRetry
			evidence.RetryLease, evidence.RetryApplied = &retryLease.live, &retryLease.applied
			evidence.RetryReceipt, evidence.RetryACK = &retryLease.receipt, &retryLease.ack
		} else {
			currentMirror, edges := checkProjectInviteNetwork(t, r, subject, network, project, wantEdges)
			require.Equal(t, mirrorXID, currentMirror)
			require.Equal(t, edgesAfter, edges)
			evidence.EdgesAfterFollow = &edges
			networkAfterFollow := checkProjectInviteVerb(t, r, subject, "vpc_network", network, false)
			evidence.NetworkAfterFollow = &networkAfterFollow
		}
	} else {
		evidence.History = &history
	}
	evidence.log(t)
}

func projectInviteCapturedProject(input verificationCaptureInput, project string) bool {
	return slices.ContainsFunc(input.Coordinates, func(c struct{ ID string }) bool { return c.ID == project })
}

func assertProjectInviteLease(t *testing.T, r protocolRig, claim seed.BindingClaim) string {
	t.Helper()
	return readProjectInviteLease(t, r, claim).worker
}

type projectInviteLease struct {
	worker                      string
	live, applied, receipt, ack bool
}

func readProjectInviteLease(t *testing.T, r protocolRig, claim seed.BindingClaim) projectInviteLease {
	t.Helper()
	var lease projectInviteLease
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT (requested=$2 AND lease_generation=$2
		AND lease_token=$3::uuid AND lease_until>clock_timestamp()) IS TRUE, coalesce(holder,''),
		applied_generation IS NOT DISTINCT FROM $2,
		EXISTS (SELECT FROM ONLY kaname.binding_reconcile_completion WHERE binding_id=$1 AND generation=$2),
		completed >= $2
		FROM ONLY kaname.binding_reconcile_work WHERE binding_id=$1`, claim.ID, claim.Generation, claim.Token).
		Scan(&lease.live, &lease.worker, &lease.applied, &lease.receipt, &lease.ack))
	require.True(t, lease.live, "the same live lease still owns the unchanged generation")
	require.NotEmpty(t, lease.worker)
	require.False(t, lease.applied)
	require.False(t, lease.receipt)
	require.False(t, lease.ack)
	return lease
}

func prepareProjectInviteRecovery(t *testing.T, w sevenCRUDPublicWorld, seat *kanamepg.Repository, pending registration.Output,
	hasher *passwordverify.Hasher, rule *humansession.PasswordRule,
) func() string {
	t.Helper()
	r := w.r
	subject, email := pending.View.User.ID, string(pending.View.User.Email)
	sessions := kanamepg.NewHumanSessionRepo(r.runtime)
	request, err := humansession.NewRequestRecoveryUseCase(humansession.RequestRecoveryDeps{
		Store: sessions, CodeTTL: 30 * time.Minute, Dispatcher: humansession.SyncDispatcher{},
		Sources: sessions, SourcePace: humansession.SourcePace{Limit: 10000, Window: time.Hour},
		MailLimit: outboxtypes.InviteMailRateLimit{MaxPerWindow: 20, Window: time.Hour},
	})
	require.NoError(t, err)
	require.NoError(t, request.Execute(r.ctx, humansession.RequestRecoveryInput{Email: email}))
	code := admissionLetter(t, r, subject, "mail.recovery.send")

	recovery, err := kanamepg.NewRecoveryCompletionStore(r.runtime, userapp.ActivateInviteForLane)
	require.NoError(t, err)
	observed := &personalBootstrapRecoveryObserver{
		RecoveryCompletionStore: recovery.WithHumanAdmissionParticipant(personalBootstrapAdmission(t, r, seat)),
	}
	complete, err := humansession.NewCompleteRecoveryUseCase(humansession.CompleteRecoveryDeps{
		RequirePreparedWrite: true, Store: sessions, Completion: observed, Hasher: hasher, Rule: rule,
		Limits: humansession.Limits{AddressAttempts: 50, AddressWindow: time.Hour, SourceAttempts: 500, SourceWindow: time.Hour},
		TTL:    24 * time.Hour, CutoffClock: momentclock.Func(time.Now),
	})
	require.NoError(t, err)
	return func() string {
		out, err := complete.Execute(r.ctx, humansession.CompleteRecoveryInput{
			Email: email, Code: code, NewPassword: "different-correct-horse-battery-7",
		})
		require.NoError(t, observed.err)
		require.NoError(t, err)
		require.Equal(t, subject, observed.target)
		require.Equal(t, 1, observed.callbacks)
		require.Equal(t, subject, out.View.User.ID)
		require.Equal(t, domain.InviteStatusActive, out.View.User.InviteStatus)
		require.True(t, out.View.EmailVerified)

		var project string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT p.id
			FROM ONLY kaname.accounts a JOIN ONLY kaname.projects p ON p.account_id=a.id
			WHERE a.owner_user_id=$1 AND p.name='default'`, subject).Scan(&project))
		require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*)
			FROM ONLY kaname.recovery_completions c
			JOIN ONLY kaname.audit_outbox o ON o.event_payload->>'recovery_jti'=c.recovery_jti AND o.xmin=c.xmin
			JOIN ONLY kaname.projects p ON p.id=$3 AND p.xmin=c.xmin
			WHERE c.user_id=$1 AND o.event_type=$2 AND o.event_payload->>'user_id'=$1`,
			subject, humansession.AuditRecoveryCompleted, project))
		return project
	}
}

func checkProjectInviteActivation(t *testing.T, w sevenCRUDPublicWorld, subject domain.UserID,
	original projectInviteConfirmationMember, project string,
) {
	t.Helper()
	active := readProjectInviteConfirmationMember(t, w.r, subject)
	require.Equal(t, domain.MembershipStateActive, active.state)
	require.Equal(t, original.id, active.id)
	require.Equal(t, original.account, active.account)
	require.Equal(t, original.invitedBy, active.invitedBy)
	require.NotEqual(t, original.xid, active.xid)
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.users u
		JOIN ONLY kaname.accounts a ON a.owner_user_id=u.id AND a.id<>u.account_id AND a.xmin=u.xmin
		JOIN ONLY kaname.projects p ON p.account_id=a.id AND p.xmin=a.xmin
		WHERE u.id=$1 AND u.account_id=$2 AND u.invite_status='ACTIVE' AND isfinite(u.email_verified_at)
		  AND p.id=$3 AND p.name='default' AND p.xmin::text=$4`, subject, original.account, project, active.xid))
}

func checkProjectInviteNetwork(t *testing.T, r protocolRig, subject domain.UserID, network, project string, wantEdges int) (string, int) {
	t.Helper()
	// I05 changes one incoming dependency of a named synthetic network.
	// Read N and its actual parents independently in the same snapshot.
	// The edge must be the only reason for U to gain access to N.
	tx, err := r.admin.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	var mirrorXID, parent string
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT xmin::text, parent_project_id FROM ONLY kaname.resource_mirror
		WHERE object_type='vpc.network' AND object_id=$1`, network).Scan(&mirrorXID, &parent))
	require.Empty(t, parent)
	require.NotEmpty(t, mirrorXID)

	rows, err := tx.Query(r.ctx, `SELECT parent_type,parent_id,depth FROM ONLY kaname.resource_parent_edge
		WHERE object_type='vpc_network' AND object_id=$1`, network)
	require.NoError(t, err)
	type ancestor struct {
		kind, id string
		depth    int
	}
	parents, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ancestor, error) {
		var a ancestor
		err := row.Scan(&a.kind, &a.id, &a.depth)
		return a, err
	})
	require.NoError(t, err)
	require.Len(t, parents, wantEdges)
	if wantEdges != 0 {
		require.NotEmpty(t, project)
		require.Equal(t, []ancestor{{kind: "project", id: project, depth: 1}}, parents)
	}

	var bindings, facts, directGrants int
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM ONLY kaname.object_project_binding b WHERE b.object_type='vpc_network' AND b.object_id=$1),
		(SELECT count(*) FROM ONLY kaname.relation_fact f WHERE f.object_type='vpc_network' AND f.object_id=$1
			AND f.subject='user:'||$2),
		(SELECT count(*) FROM ONLY kaname.access_bindings b
			JOIN ONLY kaname.access_binding_subjects s ON s.binding_id=b.id
			WHERE b.resource_type='vpc_network' AND b.resource_id=$1 AND s.subject_type='user' AND s.subject_id=$2)`,
		network, subject).Scan(&bindings, &facts, &directGrants))
	require.Zero(t, bindings)
	require.Zero(t, facts)
	require.Zero(t, directGrants)
	require.NoError(t, tx.Rollback(r.ctx))
	return mirrorXID, len(parents)
}

func insertProjectInviteNetworkEdge(t *testing.T, r protocolRig, network, project string) {
	t.Helper()
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	// The previously unparented network has no account scope. Enrol the
	// fixture writer before touching the graph under active enforcement.
	intent := kaname.AuthorityWriteIntent{Kind: kaname.AuthorityResource, Bundle: r.bundle}
	intent.Plan.Mode = kaname.AuthorityFenceGlobal
	r.enter(t, tx, intent, "participant")
	tag, err := tx.Exec(r.ctx, `INSERT INTO kaname.resource_parent_edge (object_type,object_id,parent_type,parent_id,depth)
		VALUES ('vpc_network',$1,'project',$2,1)`, network, project)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, tx.Commit(r.ctx))
}

func checkProjectInviteVerb(t *testing.T, r protocolRig, subject domain.UserID, kind, id string, want bool) bool {
	t.Helper()
	tx, err := r.runtime.BeginTx(r.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	var at time.Time
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT clock_timestamp()`).Scan(&at))
	asker := relverdict.NewSemanticTransactionAsker(tx, r.bundle, at)
	allowed, err := asker.Allowed(r.ctx, "user:"+string(subject), kind, id, "v_get", nil)
	require.NoError(t, err)
	require.Equal(t, want, allowed, "v_get on %s", kind)
	require.NoError(t, tx.Rollback(r.ctx))
	return allowed
}
