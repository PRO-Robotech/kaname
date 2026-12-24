// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// Hold only the asynchronous claim. Admission, writer selection, the
// decision and the terminal receipt use their regular PostgreSQL paths.
type delayedMemberClaim struct {
	*pg.OperationRepo
	once    sync.Once
	ready   chan struct{}
	release chan struct{}
}

func (d *delayedMemberClaim) ClaimForExecution(ctx context.Context, id string) (bool, error) {
	d.once.Do(func() { close(d.ready) })
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-d.release:
		return d.OperationRepo.ClaimForExecution(ctx, id)
	}
}

func TestMembershipExecutionRequiresAdmittedLogin(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	f := newInviteDecisionFixture(t)
	r := f.r
	grantInviteAccountAdmin(t, f)
	ctx := r.ctx
	login := twoOperationLogins(t, r.admin)
	login.a, login.b = domain.AccountID(r.a), domain.AccountID(r.b)
	uid := domain.UserID(f.actor)
	seedMembership(t, ctx, r.admin, uid, login.b, "ACTIVE")
	lmTOTP(t, pg.NewLoginMethodRepo(r.admin), uid, "synthetic-deferred-member-factor", domain.LoginMethodStateActive)
	scene := login.first.ctx
	scene.UserID = f.actor
	login.first = sharedMembershipRefusalLogin(t, r, login, scene, login.a, "mexec1", 0x5c20)
	login.second = sharedMembershipRefusalLogin(t, r, login, scene, login.b, "mexec2", 0x5c30)
	caller := login.presented(t, login.first)
	ops, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	ops.WithMembershipAuthority(func(context.Context) (*granteffect.Bundle, *pg.FullWriterContract, error) { return r.bundle, nil, nil })
	identity, err := pg.NewHumanAdmissionParticipant(ctx, r.repo, r.bundle)
	require.NoError(t, err)
	const pending domain.Email = "delayed-receiver@example.org"
	const fresh domain.Email = "delayed-member@example.org"
	seedPendingInviteMembership(t, r, pending)
	var person domain.UserID
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT id FROM ONLY kaname.users WHERE email=$1`, pending).Scan(&person))
	original, newPerson := inviteArtifacts(t, r, pending), inviteArtifacts(t, r, fresh)
	mail := outboxtypes.InviteMailRateLimit{MaxPerWindow: 5, Window: time.Hour}
	door := delegationNativeDoor{r: r}
	begin := func(start func(*delayedMemberClaim) (*operations.Operation, error)) (string, func()) {
		t.Helper()
		d := &delayedMemberClaim{OperationRepo: ops, ready: make(chan struct{}), release: make(chan struct{})}
		release := sync.OnceFunc(func() { close(d.release) })
		t.Cleanup(release)
		op, err := start(d)
		require.NoError(t, err)
		select {
		case <-d.ready:
		case <-time.After(5 * time.Second):
			t.Fatal("worker never reached claim")
		}
		return op.ID, release
	}
	create := func(d *delayedMemberClaim) (*operations.Operation, error) {
		return user.NewInviteUserUseCase(r.repo, d, door).WithInviteDecisions(f.runner).WithInviteTTL(time.Hour).
			WithInviteMailRateLimit(mail, nil).CreateMembership(caller, membershipapp.CreateInput{AccountID: login.a, Email: fresh})
	}
	resend := func(d *delayedMemberClaim) (*operations.Operation, error) {
		return user.NewResendInviteUseCase(r.repo, d, door, mail, nil).Execute(caller, person, login.a)
	}
	remove := func(d *delayedMemberClaim) (*operations.Operation, error) {
		return user.NewRemoveFromAccountUseCase(r.repo, d).WithIdentityLifecycleWriter(identity).Execute(caller, person, login.a)
	}
	requireRefused := func(id string) {
		t.Helper()
		done := awaitOperation(t, ctx, ops, id)
		require.Nil(t, done.Response)
		require.Equal(t, int32(codes.PermissionDenied), done.Error.GetCode(), "%v", done.Error)
		require.Equal(t, original, inviteArtifacts(t, r, pending))
		require.Equal(t, newPerson, inviteArtifacts(t, r, fresh))
	}
	sid := domain.HumanSessionID(login.first.ctx.SessionID)
	for _, run := range []func(*delayedMemberClaim) (*operations.Operation, error){create, resend, remove} {
		id, goOn := begin(run)
		refreshSuspensionFactor(t, r, sid, false)
		goOn()
		requireRefused(id)
		refreshSuspensionFactor(t, r, sid, true)
	}
	// Recreating the pair preserves its public ID but changes the
	// incarnation. Neither an old resend nor an old removal may reach it.
	oldResend, releaseResend := begin(resend)
	oldRemoval, releaseRemoval := begin(remove)
	tag, err := r.admin.Exec(ctx, "DELETE FROM ONLY kaname.memberships WHERE user_id=$1 AND account_id=$2", person, r.a)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	seedMembership(t, ctx, r.admin, person, login.a, "PENDING")
	original = inviteArtifacts(t, r, pending)
	releaseResend()
	releaseRemoval()
	for _, id := range []string{oldResend, oldRemoval} {
		done := awaitOperation(t, ctx, ops, id)
		require.Nil(t, done.Response)
		require.Equal(t, int32(codes.FailedPrecondition), done.Error.GetCode(), "%v", done.Error)
		require.Equal(t, original, inviteArtifacts(t, r, pending))
	}
	a, runA := begin(create)
	b, runB := begin(resend)
	c, runC := begin(remove)
	w, err := pg.NewHumanSessionRepo(r.admin).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	ended, err := w.EndSession(ctx, sid, time.Now().UTC(), domain.RevokeReasonLogout)
	require.NoError(t, err)
	require.True(t, ended)
	require.NoError(t, w.Commit(ctx))
	// The package waits for all workers, release the full wave first.
	runA()
	runB()
	runC()
	for _, id := range []string{a, b, c} {
		requireRefused(id)
	}
}
