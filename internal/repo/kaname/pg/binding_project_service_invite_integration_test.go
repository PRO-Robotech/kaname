// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"
	"time"

	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestBindingProjectServiceInviteConfirmationV4(t *testing.T) {
	var target bindingPublicationTarget
	var actor domain.Subject
	w, seat := projectBirthFixture(t, func(r protocolRig) {
		target = seedBindingPublicationTarget(t, r, r.b, "svc_invite", "project")
		fixture := inviteDecisionFixture{r: r, actor: bindingPublicOwner(t, r)}
		admin := grantInviteAccountAdmin(t, fixture)
		actor = seedServiceInviteOriginActor(t, r, bindingRow(t, r, admin).RoleID)
		fixture.actor = string(actor.ID)
		seedInviteAccountHierarchy(t, fixture)
	})
	r := w.r
	f := bindingLocalEpochFixture{sevenCRUDPublicWorld: w, store: personalBootstrapRegistrationStore(t, r, seat)}
	invite, ops := serviceInviteOriginUseCase(t, r, seat)
	const email = "project-sweep-service-invite@example.invalid"
	op, err := invite.CreateMembership(serviceInviteActorContext(r.ctx, actor), membershipapp.CreateInput{
		AccountID: domain.AccountID(r.a),
		Email:     domain.Email(email),
	})
	require.NoError(t, err)
	require.NotNil(t, op)
	require.Nil(t, awaitDelegatedOperation(t, r.ctx, ops, op.ID).Error)

	var user domain.UserID
	var membership string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT u.id,m.id
		FROM ONLY kaname.users u JOIN ONLY kaname.memberships m ON m.user_id=u.id AND m.account_id=u.account_id
		WHERE u.account_id=$1 AND u.email=$2 AND u.invite_status='PENDING'
		  AND u.email_verified_at IS NULL AND u.invited_by IS NULL
		  AND m.state='PENDING' AND m.invited_by IS NULL`, r.a, email).Scan(&user, &membership))
	origin := serviceInviteOriginRow(t, r, user, actor)

	registrar, _, _ := admissionRegistrar(t, r, regStore{inner: f.store})
	started := registerProjectInviteUser(t, r, registrar, email)
	require.True(t, started.Invited)
	require.Equal(t, user, started.View.User.ID)
	require.Equal(t, domain.AccountID(r.a), started.View.User.AccountID)
	require.Equal(t, domain.InviteStatusPending, started.View.User.InviteStatus)

	engine := bindingStageEngine(t, r, nil)
	require.NoError(t, engine.SweepBinding(r.ctx, target.binding))
	queue, claim := claimVerificationTarget(t, r, target.binding)
	claim.Observation = &seed.BindingObservation{}
	sweep := startVerificationSweep(t, r, claim, false, verificationEntry)
	barrier := sweep.pause(t)
	require.Equal(t, "global", barrier.args[0])
	require.Equal(t, 1, sweep.censuses)
	require.Equal(t, string(target.binding), sweep.captureInput(t).Binding)
	var anchorAccount string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT account_id FROM ONLY kaname.projects WHERE id=$1`,
		target.project).Scan(&anchorAccount))
	require.Equal(t, r.b, anchorAccount)
	require.NotEqual(t, r.a, anchorAccount)

	activated := activateProjectInvite(t, f, started, true)
	require.Equal(t, origin, serviceInviteOriginRow(t, r, user, actor))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*)
		FROM ONLY kaname.users u JOIN ONLY kaname.memberships m ON m.user_id=u.id AND m.account_id=u.account_id
		WHERE u.id=$1 AND m.id=$2 AND u.account_id=$3 AND u.invite_status='ACTIVE'
		  AND u.email_verified_at IS NOT NULL AND u.invited_by IS NULL
		  AND m.state='ACTIVE' AND m.invited_by IS NULL`, user, membership, r.a))
	checkProjectBirthDecision(t, r, target, activated.project, 0)
	verificationAssertUnapplied(t, r, claim)
	close(barrier.resume)

	sweep.finish(t, 1, 1, "")
	require.Equal(t, 1, sweep.rebases)
	require.Len(t, claim.Observation.Attempts, 1)
	require.Equal(t, "v4", claim.Observation.Attempts[0].ProjectVerifier)
	checkProjectBirthDecision(t, r, target, activated.project, 0)
	verificationFinishClaim(t, r, queue, claim)
	assertProjectInviteWork(t, r, claim, claim.Generation+1, claim.Generation)

	nextWorker := kanamepg.NewBindingWorkQueue(r.runtime, "service-invite-confirmation-follow-on")
	next, err := claimDeltaTarget(t, r, nextWorker, target.binding, time.Minute)
	require.NoError(t, err)
	require.Equal(t, target.binding, next.ID)
	require.Equal(t, claim.Generation+1, next.Generation)
	require.NotEqual(t, claim.Token, next.Token)
	require.NoError(t, engine.SweepBinding(seed.WithBindingClaim(r.ctx, next), next.ID))
	verificationFinishClaim(t, r, nextWorker, next)
	assertProjectInviteWork(t, r, next, next.Generation, next.Generation)
	checkProjectBirthDecision(t, r, target, activated.project, 1)
	require.Equal(t, origin, serviceInviteOriginRow(t, r, user, actor))
}
