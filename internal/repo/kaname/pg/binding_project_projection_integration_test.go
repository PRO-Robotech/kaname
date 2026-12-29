// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBindingProjectRejectedProjection(t *testing.T) {
	t.Run("v4_conflicts", func(t *testing.T) {
		stage, _ := historicalMigrationStage(t, "_binding_empty_account.sql")
		require.EqualValues(t, 20261228044335, stage.version)
		f := newProjectProjectionFixture(t, stage)
		for pass, name := range []string{"first", "steady"} {
			require.True(t, t.Run(name, func(t *testing.T) {
				f.checkV4Conflicts(t, pass)
			}))
		}
	})
	t.Run("v5_continues", func(t *testing.T) {
		f := newProjectProjectionFixture(t)
		for pass, name := range []string{"first", "steady"} {
			require.True(t, t.Run(name, func(t *testing.T) {
				f.checkContinuation(t, pass)
			}))
		}
		t.Run("existing_foreign_verification", func(t *testing.T) {
			f.checkExistingVerification(t, f.foreignUser, false)
		})
		t.Run("binding_subject_verification", func(t *testing.T) {
			f.checkExistingVerification(t, f.owner, true)
		})
	})
}

type projectProjectionFixture struct {
	rig         protocolRig
	base        context.Context
	admission   bindingLocalEpochFixture
	registrar   *registration.RegisterUseCase
	owner       registration.Output
	foreignUser registration.Output
	binding     domain.AccessBindingID
	project     string
	tenant      string
	foreign     string
}

type projectProjectionInventory struct {
	coords   []originalBindingCoord
	sources  []originalBindingSource
	rejected [][4]string
	audits   []bindingRejectionAudit
}

func newProjectProjectionFixture(t *testing.T, stages ...migrationStage) projectProjectionFixture {
	t.Helper()
	const pending, projects, registrations = 420, 43, 30
	var f projectProjectionFixture
	world, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) {
		for i := range projects - registrations {
			label := fmt.Sprintf("proj-p%02d", i)
			_, account := kac127SeedUserAndAccount(t, r.ctx, r.admin, label)
			project := kac127SeedProject(t, r.ctx, r.admin, account, label)
			if i == 0 {
				f.foreign = project
			}
		}
		// Use the #1262 population and the same persisted invitation provenance.
		const homes = 6
		for i := range homes {
			const perHome = pending / homes
			inviter, home := kac127SeedUserAndAccount(t, r.ctx, r.admin, fmt.Sprintf("proj-i%02d", i))
			_, err := r.admin.Exec(r.ctx, `WITH invited AS (
				INSERT INTO kaname.users(id,account_id,external_id,email,invite_status,invited_by,invite_expires_at)
				SELECT 'usr'||lpad(n::text,17,'0'),$1,'','projection-pending-'||n||'@example.invalid','PENDING',$2,now()+interval '7 days'
				FROM generate_series($3::integer,$4::integer) n RETURNING id,account_id
			)
			INSERT INTO kaname.fga_outbox(event_type,payload)
			SELECT 'fga.tuple.write',jsonb_build_object('user','account:'||account_id,'relation','account','object','iam_user:'||id)
			FROM invited`, home, inviter, i*perHome, (i+1)*perHome-1)
			require.NoError(t, err)
		}
	}, stages...)
	f.rig, f.base = world.r, context.WithoutCancel(world.ctx)
	r := f.request(t)
	f.admission = bindingLocalEpochFixture{
		sevenCRUDPublicWorld: sevenCRUDPublicWorld{r: r, ctx: r.ctx},
		store:                personalBootstrapRegistrationStore(t, r, seat),
	}
	f.registrar, _, _ = admissionRegistrar(t, r, regStore{inner: f.admission.store})
	for i := range registrations {
		out := registerProjectInviteUser(t, f.request(t), f.registrar, fmt.Sprintf("projection-owner-%d@example.invalid", i))
		require.False(t, out.Invited)
		switch i {
		case 0:
			f.owner = out
		case 1:
			f.foreignUser = out
		}
	}
	for i := range 3 {
		out := registerProjectInviteUser(t, f.request(t), f.registrar, fmt.Sprintf("projection-pending-%d@example.invalid", i))
		require.True(t, out.Invited)
	}
	r = f.request(t)
	var version, pendingCount, projectCount, activeBindings int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::int / 10000,
		(SELECT count(*) FROM kaname.users u JOIN kaname.memberships m ON m.user_id=u.id AND m.account_id=u.account_id
			WHERE u.email LIKE 'projection-pending-%' AND u.invite_status='PENDING' AND m.state='PENDING'),
		(SELECT count(*) FROM kaname.projects),
		(SELECT count(*) FROM kaname.access_bindings WHERE status='ACTIVE')`).Scan(&version, &pendingCount, &projectCount, &activeBindings))
	require.Equal(t, 16, version)
	require.Equal(t, pending, pendingCount)
	require.Equal(t, projects, projectCount)
	require.Equal(t, 65, activeBindings)
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT b.id,p.id,p.account_id
		FROM kaname.access_bindings b JOIN kaname.projects p ON p.id=b.resource_id
		WHERE b.subject_id=$1 AND b.role_id=$2 AND b.resource_type='project'
		  AND b.status='ACTIVE' AND b.target='{"allInScope":true}'::jsonb`,
		f.owner.View.User.ID, domain.ClusterAdminRoleID).Scan(&f.binding, &f.project, &f.tenant))
	inventory := f.inventory(t)
	require.Len(t, inventory.coords, 683)
	require.Len(t, inventory.sources, 1206)
	require.Greater(t, len(inventory.rejected), 650)
	return f
}

func (f projectProjectionFixture) request(t *testing.T) protocolRig {
	t.Helper()
	return bindingFunctionalRequestRig(t, f.rig, f.base)
}

func (f projectProjectionFixture) admissionRequest(t *testing.T) bindingLocalEpochFixture {
	t.Helper()
	a := f.admission
	a.r = f.request(t)
	a.ctx = a.r.ctx
	return a
}

func (f projectProjectionFixture) inventory(t *testing.T) projectProjectionInventory {
	t.Helper()
	coords, sources, rejected, audits := originalBindingInventory(t, f.request(t), f.binding, f.project, f.tenant)
	return projectProjectionInventory{coords, sources, rejected, audits}
}

// The invitees already exist in IAM. Prepare their sessions and verification
// mail before starting the sweep. Confirmation still activates each invite
// between the captured snapshot and the writer's entry.
func (f projectProjectionFixture) prepareInvitedUsers(t *testing.T, first, count int) []registration.Output {
	t.Helper()
	invited := make([]registration.Output, count)
	for i := range invited {
		invited[i] = f.registerInvitedUser(t, first+i)
	}
	return invited
}

func (f projectProjectionFixture) registerInvitedUser(t *testing.T, index int) registration.Output {
	t.Helper()
	out := registerProjectInviteUser(t, f.request(t), f.registrar, fmt.Sprintf("projection-pending-%d@example.invalid", index))
	require.True(t, out.Invited)
	require.Equal(t, domain.InviteStatusPending, out.View.User.InviteStatus)
	return out
}

func (f projectProjectionFixture) activate(t *testing.T, index int, inventory projectProjectionInventory,
	prior []bindingRejectionMember, fresh bool,
) string {
	t.Helper()
	return f.activatePreparedInvite(t, f.registerInvitedUser(t, index), inventory, prior, fresh)
}

func (f projectProjectionFixture) activatePreparedInvite(t *testing.T, out registration.Output, inventory projectProjectionInventory,
	prior []bindingRejectionMember, fresh bool,
) string {
	t.Helper()
	user, home := string(out.View.User.ID), string(out.View.User.AccountID)
	require.NotEqual(t, f.tenant, home)
	require.Contains(t, inventory.coords, originalBindingCoord{"iam.user", user})
	require.Contains(t, inventory.coords, originalBindingCoord{"iam.account", home})
	require.True(t, slices.ContainsFunc(inventory.rejected, func(key [4]string) bool {
		return key[2] == "iam.user" && key[3] == user
	}), "the independent inventory must predict a containment rejection for this existing user")
	require.Equal(t, !fresh, slices.ContainsFunc(prior, func(member bindingRejectionMember) bool {
		return member.Key[2] == "iam.user" && member.Key[3] == user
	}), "steady sweeps must start with the user's rejection already persisted")
	delta := activateProjectInvite(t, f.admissionRequest(t), out, true)
	require.NotContains(t, inventory.coords, originalBindingCoord{"iam.project", delta.project})
	return delta.project
}

func (f projectProjectionFixture) registerAndConfirm(t *testing.T, pass int) projectInviteConfirmationDelta {
	t.Helper()
	return registerAndConfirmProjectInvitePeer(t, f.admissionRequest(t), f.registrar,
		fmt.Sprintf("projection-fresh-%d@example.invalid", pass))
}

func (f projectProjectionFixture) requireCapture(t *testing.T, sweep *verificationSweep, inventory projectProjectionInventory, n int) {
	t.Helper()
	require.Equal(t, n, sweep.censuses)
	require.Len(t, sweep.captures, n)
	checkOriginalClaimCapture(t, sweep.captures[n-1], f.binding, inventory.coords, inventory.sources)
}

func (f projectProjectionFixture) requireRights(t *testing.T, r protocolRig, projects ...string) {
	t.Helper()
	projectIDs := append([]string{f.project}, projects...)
	objects := make([]string, len(projectIDs))
	for i, project := range projectIDs {
		if i != 0 {
			require.NotEqual(t, f.project, project)
		}
		objects[i] = "project:" + project
	}
	subject := "user:" + string(f.owner.View.User.ID)
	tx, err := r.runtime.BeginTx(r.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	lifecycleRollback(t, tx)

	var emitted []string
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT coalesce(array_agg(DISTINCT object), ARRAY[]::text[])
		FROM kaname.access_binding_emitted_tuples
		WHERE binding_id=$1 AND fga_user=$2 AND relation='admin' AND object=ANY($3::text[])`,
		f.binding, subject, objects).Scan(&emitted))
	require.Equal(t, objects[:1], emitted)

	var at time.Time
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT clock_timestamp()`).Scan(&at))
	asker := relverdict.NewSemanticTransactionAsker(tx, r.bundle, at)
	for i, project := range projectIDs {
		allowed, err := asker.Allowed(r.ctx, subject, "project", project, "admin", nil)
		require.NoError(t, err)
		require.Equal(t, i == 0, allowed, "project %s", project)
	}
	require.NoError(t, tx.Rollback(r.ctx))
}

func (f projectProjectionFixture) requireEffects(t *testing.T, inventory projectProjectionInventory, prior []bindingRejectionMember) {
	t.Helper()
	checkOriginalClaimEffects(t, f.request(t), f.binding, f.owner.View.User.ID, f.project, f.foreign,
		inventory.rejected, inventory.audits, prior)
}

func (f projectProjectionFixture) checkV4Conflicts(t *testing.T, pass int) {
	t.Helper()
	const attempts = 4
	invited := f.prepareInvitedUsers(t, 3+pass*attempts, attempts)
	r := f.request(t)
	initialMembers, initialAudits := bindingRejectionEffects(t, r, f.binding)
	if pass == 0 {
		require.Empty(t, initialMembers)
		require.Empty(t, initialAudits)
	} else {
		require.Greater(t, len(initialMembers), 650)
	}
	queue, claim := claimVerificationTarget(t, r, f.binding)
	claim.Observation = &seed.BindingObservation{}
	r = f.request(t)
	sweep := startVerificationSweep(t, r, claim, false, slices.Repeat([]string{verificationEntry}, attempts)...)
	var projects []string
	var inventories [attempts]projectProjectionInventory
	for i, invite := range invited {
		gate := sweep.pause(t)
		require.Equal(t, "global", gate.args[0])
		current := f.inventory(t)
		inventories[i] = current
		r := f.request(t)
		verificationAssertUnapplied(t, r, claim)
		members, audits := bindingRejectionEffects(t, r, f.binding)
		requireOriginalBindingMultiset(t, "rejected binding members and row versions", initialMembers, members)
		requireOriginalBindingAudits(t, initialAudits, audits)
		if i == 2 {
			delta := f.registerAndConfirm(t, pass)
			projects = append(projects, delta.project)
		}
		projects = append(projects, f.activatePreparedInvite(t, invite, current, initialMembers, pass == 0))
		f.requireRights(t, f.request(t), projects...)
		close(gate.resume)
	}
	select {
	case <-sweep.done:
	case <-sweep.ctx.Done():
		t.Fatal(sweep.ctx.Err())
	}
	require.ErrorIs(t, sweep.err, iamerr.ErrAborted)
	require.ErrorIs(t, sweep.err, kaname.ErrBindingStageEpochChanged)
	require.ErrorContains(t, sweep.err, "binding stage retry exhausted")
	require.Equal(t, "binding stage changed", bindingVerificationSQLState(t, sweep.err, "40001").Message)
	require.Equal(t, attempts, sweep.censuses)
	require.Len(t, sweep.captures, attempts)
	// Each writer added a project after its corresponding census. Match
	// the captures in order to the independent inventory at each barrier.
	// Read the trace after the worker exits, including on a slow runner.
	for i, inventory := range inventories {
		checkOriginalClaimCapture(t, sweep.captures[i], f.binding, inventory.coords, inventory.sources)
	}
	require.Equal(t, attempts, sweep.rebases)
	require.Len(t, sweep.conflicts, attempts)
	for _, statement := range sweep.conflicts {
		require.Contains(t, statement, inviteRebaseCall)
	}
	require.Zero(t, sweep.applies)
	r = f.request(t)
	verificationAssertUnapplied(t, r, claim)
	members, audits := bindingRejectionEffects(t, r, f.binding)
	requireOriginalBindingMultiset(t, "rejected binding members and row versions", initialMembers, members)
	requireOriginalBindingAudits(t, initialAudits, audits)
	f.requireRights(t, r, projects...)

	outcome, err := queue.AcknowledgeBinding(r.ctx, claim, seed.BindingConvergeOutcomeFailed)
	require.NoError(t, err)
	require.Equal(t, seed.BindingConvergeOutcomeFailed, outcome)
	var observed int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*)
		FROM kaname.binding_reconcile_observation WHERE binding_id=$1 AND generation=$2
		  AND outcome='failed' AND NOT recovered AND jsonb_array_length(attempts)=$3
		  AND NOT EXISTS (SELECT FROM jsonb_array_elements(attempts) a
		                  WHERE a->>'conflict' IS DISTINCT FROM 'snapshot' OR a ? 'apply_ns')`,
		f.binding, claim.Generation, attempts).Scan(&observed))
	require.Equal(t, 1, observed)
	retryCtx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var due bool
		require.NoError(c, r.runtime.QueryRow(retryCtx, `SELECT requested=$2 AND completed<$2
			AND failures=1 AND lease_token IS NULL AND available_at<=clock_timestamp()
			FROM kaname.binding_reconcile_work WHERE binding_id=$1`, f.binding, claim.Generation).Scan(&due))
		require.True(c, due)
	}, 5*time.Second, 20*time.Millisecond)
	f.finishNextWorker(t, claim, claim.Generation, "v4", f.inventory(t))
	f.requireEffects(t, f.inventory(t), initialMembers)
	f.requireRights(t, f.request(t), projects...)
}

func (f projectProjectionFixture) checkContinuation(t *testing.T, pass int) {
	t.Helper()
	const activations = 4
	invited := f.prepareInvitedUsers(t, 3+pass*activations, activations)
	r := f.request(t)
	old := f.inventory(t)
	prior, priorAudits := bindingRejectionEffects(t, r, f.binding)
	if pass == 0 {
		require.Empty(t, prior)
		require.Empty(t, priorAudits)
	} else {
		require.Greater(t, len(prior), 650)
	}
	queue, claim := claimVerificationTarget(t, r, f.binding)
	claim.Observation = &seed.BindingObservation{}
	r = f.request(t)
	sweep := startVerificationSweep(t, r, claim, false, verificationEntry)
	gate := sweep.pause(t)
	require.Equal(t, "global", gate.args[0])

	before := readProjectInviteConfirmationEpochs(t, f.request(t))
	fresh := f.registerAndConfirm(t, pass)
	require.NotContains(t, old.coords, originalBindingCoord{"iam.project", fresh.project})
	projects := []string{fresh.project}
	for _, invite := range invited {
		project := f.activatePreparedInvite(t, invite, old, prior, pass == 0)
		require.NotContains(t, projects, project)
		projects = append(projects, project)
	}
	after := readProjectInviteConfirmationEpochs(t, f.request(t))
	require.EqualValues(t, activations+1, after.count-before.count)
	require.EqualValues(t, 2*activations+fresh.covered(), after.root-before.root)
	f.requireRights(t, f.request(t), projects...)
	verificationAssertUnapplied(t, f.request(t), claim)
	members, audits := bindingRejectionEffects(t, f.request(t), f.binding)
	requireOriginalBindingMultiset(t, "rejected binding members and row versions", prior, members)
	requireOriginalBindingAudits(t, priorAudits, audits)

	close(gate.resume)
	sweep.finish(t, 1, 1, "")
	f.requireCapture(t, sweep, old, 1)
	require.Equal(t, 1, sweep.rebases)
	require.Len(t, claim.Observation.Attempts, 1)
	require.Equal(t, "v5", claim.Observation.Attempts[0].ProjectVerifier)
	f.requireEffects(t, old, prior)
	f.requireRights(t, f.request(t), projects...)
	verificationFinishClaim(t, f.request(t), queue, claim)
	assertProjectInviteWork(t, f.request(t), claim, claim.Generation+1, claim.Generation)

	current := f.inventory(t)
	for _, project := range projects {
		require.Contains(t, current.coords, originalBindingCoord{"iam.project", project})
	}
	f.finishNextWorker(t, claim, claim.Generation+1, "v5", current)
	f.requireEffects(t, current, prior)
	f.requireRights(t, f.request(t), projects...)
	t.Logf("activations=%d snapshots=%d follow_on=1 old_coordinates=%d current_coordinates=%d",
		activations, sweep.censuses, len(old.coords), len(current.coords))
}

func (f projectProjectionFixture) finishNextWorker(t *testing.T, claim seed.BindingClaim, generation int64,
	verifier string, inventory projectProjectionInventory,
) {
	t.Helper()
	const worker = "project-projection-peer"
	r := f.request(t)
	peer := kanamepg.NewBindingWorkQueue(r.runtime, worker)
	next, err := claimDeltaTarget(t, r, peer, f.binding, time.Minute)
	require.NoError(t, err)
	require.Equal(t, f.binding, next.ID)
	require.Equal(t, generation, next.Generation)
	require.NotEqual(t, claim.Token, next.Token)
	require.Empty(t, next.Applied)
	next.Observation = &seed.BindingObservation{}
	sweep := startVerificationSweep(t, r, next, false)
	sweep.finish(t, 1, 1, "")
	f.requireCapture(t, sweep, inventory, 1)
	require.Equal(t, 1, sweep.rebases)
	require.Len(t, next.Observation.Attempts, 1)
	require.Equal(t, verifier, next.Observation.Attempts[0].ProjectVerifier)
	res := verificationFinishClaim(t, r, peer, next)
	require.Equal(t, worker, res.worker)
	assertProjectInviteWork(t, r, next, generation, generation)
}

func (f projectProjectionFixture) checkExistingVerification(t *testing.T, user registration.Output, dependent bool) {
	t.Helper()
	r := f.request(t)
	inventory := f.inventory(t)
	prior, _ := bindingRejectionEffects(t, r, f.binding)
	subject := string(user.View.User.ID)
	require.Equal(t, dependent, string(user.View.User.AccountID) == f.tenant)
	require.Contains(t, inventory.coords, originalBindingCoord{"iam.user", subject})
	require.True(t, slices.ContainsFunc(prior, func(member bindingRejectionMember) bool {
		return member.Key[2] == "iam.user" && member.Key[3] == subject
	}))
	queue, claim := claimVerificationTarget(t, r, f.binding)
	claim.Observation = &seed.BindingObservation{}
	gates := []string{verificationEntry}
	if dependent {
		gates = append(gates, verificationEntry)
	}
	sweep := startVerificationSweep(t, f.request(t), claim, false, gates...)
	gate := sweep.pause(t)
	require.Equal(t, "global", gate.args[0])
	f.requireCapture(t, sweep, inventory, 1)
	before := readProjectInviteConfirmationEpochs(t, f.request(t))
	confirmProjectInviteUser(t, f.admissionRequest(t), user)
	after := readProjectInviteConfirmationEpochs(t, f.request(t))
	require.Equal(t, before.root+1, after.root)
	require.Equal(t, before.ordinary+1, after.ordinary)
	require.Equal(t, before.sum+1, after.sum)
	require.Equal(t, before.count, after.count)
	require.True(t, maps.Equal(before.scopes, after.scopes))
	require.Equal(t, 1, verificationWitnessCount(t, f.request(t), before.root, after.root))
	verificationAssertUnapplied(t, f.request(t), claim)
	f.requireEffects(t, inventory, prior)
	close(gate.resume)

	if dependent {
		retry := sweep.pause(t)
		require.Equal(t, "global", retry.args[0])
		f.requireCapture(t, sweep, inventory, 2)
		require.Zero(t, sweep.applies)
		verificationAssertUnapplied(t, f.request(t), claim)
		f.requireEffects(t, inventory, prior)
		close(retry.resume)
		sweep.finish(t, 2, 1, projectionRebaseCall)
		require.Equal(t, 2, sweep.rebases)
		require.Len(t, claim.Observation.Attempts, 2)
	} else {
		sweep.finish(t, 1, 1, "")
		require.Equal(t, 1, sweep.rebases)
		require.Len(t, claim.Observation.Attempts, 1)
	}
	require.Equal(t, "v5", claim.Observation.Attempts[len(claim.Observation.Attempts)-1].ProjectVerifier)
	verificationFinishClaim(t, f.request(t), queue, claim)
	assertProjectInviteWork(t, f.request(t), claim, claim.Generation, claim.Generation)
	f.requireEffects(t, inventory, prior)
}
