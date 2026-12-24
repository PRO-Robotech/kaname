// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/principalwire"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestGlobalUserAndAccountRestorationAreIndependent(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	t.Run("unblock_user_while_account_is_suspended", func(t *testing.T) {
		checkGlobalUserAndAccountRestoration(t, true)
	})
	t.Run("resume_account_while_user_is_blocked", func(t *testing.T) {
		checkGlobalUserAndAccountRestoration(t, false)
	})
}

func checkGlobalUserAndAccountRestoration(t *testing.T, userFirst bool) {
	t.Helper()
	f := newClusterParticipantFixture(t, false)
	r := f.r
	ctx := r.ctx
	owner := lifecycleOwner(r)
	a, b := domain.AccountID(r.a), domain.AccountID(r.b)
	person := domain.UserID(seedMemberUser(t, ctx, r.admin, r.a, "restore-person"))
	bystander := domain.UserID(f.target)
	seedMembership(t, ctx, r.admin, person, a, "ACTIVE")
	seedMembership(t, ctx, r.admin, person, b, "ACTIVE")
	seedMembership(t, ctx, r.admin, bystander, b, "ACTIVE")
	projectA := seedProject(t, ctx, owner, a, "restore-a")
	projectB := seedProject(t, ctx, owner, b, "restore-b")
	_, err := r.admin.Exec(ctx, "UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1", person)
	require.NoError(t, err)
	// Use the same structural facts as Project.Create. Account-scoped
	// project grants are selected through the account parent of each project.
	tuples := []service.RelationTuple{
		{User: "account:" + r.a, Relation: "account", Object: "iam_user:" + string(person)},
		{User: "user:" + string(person), Relation: "subject", Object: "iam_user:" + string(person)},
		{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.a},
		{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.b},
	}
	for _, project := range []domain.Project{projectA, projectB} {
		for _, fact := range project.StructuralFacts() {
			tuples = append(tuples, service.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
		}
	}
	tx := mustBeginTx(t, ctx, r.admin)
	defer func() { _ = tx.Rollback(ctx) }()
	require.NoError(t, pg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, tuples))
	require.NoError(t, tx.Commit(ctx))
	for _, project := range []domain.Project{projectA, projectB} {
		var parent domain.AccountID
		require.NoError(t, r.runtime.QueryRow(ctx, `SELECT parent_id FROM kaname.resource_scope_edge
			WHERE object_type='project' AND object_id=$1 AND parent_type='account'`, project.ID).Scan(&parent))
		require.Equal(t, project.AccountID, parent, "project authorization uses its structural account")
	}

	// Signed Unblock checks the source of each restored project grant.
	// Use a role and its reconciled binding so the grant has its own ledger.
	reconciler := bindingStageEngine(t, r, nil)
	for _, grant := range []struct {
		who     domain.UserID
		project domain.Project
		role    string
	}{
		{person, projectA, "restore_read_a"},
		{person, projectB, "restore_read_b"},
		{bystander, projectB, "restore_other_read_b"},
	} {
		binding := groupLifecycleBinding(t, r, string(grant.project.AccountID), string(grant.who), grant.role, domain.Rule{
			Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"},
			ResourceNames: []string{string(grant.project.ID)},
		})
		require.NoError(t, reconciler.ReconcileBindingForward(ctx, binding))
		require.True(t, ledgerHasTuple(t, ctx, r.runtime, binding, "user:"+string(grant.who), "v_get", "project:"+string(grant.project.ID)),
			"project read grant must have a materialized producer")
	}

	seat, seatName, _ := roleActorFiniteLogin(t, r)
	require.NoError(t, owner.ActivateAuthorityBundle(ctx, r.bundle))
	identity := r.bundle.Identity()
	_, err = r.admin.Exec(ctx, `SELECT kaname.authority_user_unblock_gen1_effects_install_v1($1::regrole,$2::regrole,$3,$4,$5)`,
		r.role, seatName, identity.ModelID, identity.CatalogID, identity.ProjectorVersion)
	require.NoError(t, err)
	control, ops := suspensionControl(t, r)
	admission, err := pg.NewHumanAdmissionParticipant(ctx, r.repo, r.bundle)
	require.NoError(t, err)
	unblockWriter, err := pg.NewStagedUserUnblockWriter(ctx, r.repo, pg.New(seat, nil), r.bundle)
	require.NoError(t, err)
	block := userapp.NewBlockUserUseCase(r.repo, ops).WithIdentityLifecycleWriter(admission)
	users := userapp.NewHandler(nil, nil, nil, nil, block, nil, nil).
		WithSignedUnblockWriter(r.repo, ops, func(context.Context) (userapp.SignedUserUnblockWriter, error) {
			return unblockWriter, nil
		})
	accounts := accountapp.NewHandler(nil, nil, nil, nil, nil).WithSuspensionControl(control)
	operator, _ := suspensionLogin(t, r, f.keeper, "grs01")

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := pg.NewPrimaryAccountDecisions(r.runtime, plans)
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: primary, ObjectDecisions: primary})
	require.NoError(t, err)
	views := primary.PublicViews(r.repo)
	get := projectapp.NewGetProjectUseCase(views).WithRelationStore(unusedPageRelations{t})
	projects := projectapp.NewHandler(nil, nil, nil, get, nil)

	issue := func(id domain.UserID, home, scope domain.AccountID) domain.HumanSession {
		t.Helper()
		w, err := pg.NewHumanSessionRepo(r.admin).Writer(ctx)
		require.NoError(t, err)
		defer func() { _ = w.Rollback(ctx) }()
		var at time.Time
		require.NoError(t, r.admin.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&at))
		s, _, err := humansession.IssueSession(ctx, w, humansession.IssueInput{
			User: domain.User{ID: id, AccountID: home}, OperationAccountID: scope,
			Presented: []assurance.Presentation{assurance.PasswordPresented()}, At: at, TTL: time.Hour,
		})
		require.NoError(t, err)
		require.NoError(t, w.Commit(ctx))
		return s
	}
	info := &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_Get_FullMethodName}
	readProject := grpc.UnaryHandler(func(c context.Context, req any) (any, error) {
		return projects.Get(c, req.(*iamv1.GetProjectRequest))
	})
	chain := append(grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders()), edgecredential.Unary())
	for i := len(chain) - 1; i >= 0; i-- {
		next, interceptor := readProject, chain[i]
		readProject = func(c context.Context, req any) (any, error) { return interceptor(c, req, info, next) }
	}
	checkProject := func(s domain.HumanSession, p domain.Project, want codes.Code) {
		t.Helper()
		bound := metadata.NewIncomingContext(ctx, metadata.Pairs(
			principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, string(s.UserID),
			edgecredential.MetaSessionID, string(s.ID),
		))
		response, err := readProject(bound, &iamv1.GetProjectRequest{ProjectId: string(p.ID)})
		if status.Code(err) != want {
			_, resolvedScope, live, sessionErr := pg.NewHumanSessionRepo(r.runtime).OperationSession(ctx, s.UserID, s.ID, "")
			allowed, checkErr := primary.Check(ctx, "user:"+string(s.UserID), "v_get", "project:"+string(p.ID))
			var active, attached bool
			scopeErr := r.runtime.QueryRow(ctx, `SELECT
				EXISTS (SELECT FROM kaname.active_account_ids WHERE account_id=$1),
				EXISTS (SELECT FROM kaname.resource_scope_edge
					WHERE object_type='project' AND object_id=$2 AND parent_type='account' AND parent_id=$1)`,
				p.AccountID, p.ID).Scan(&active, &attached)
			t.Logf("project %s account %s: active=%t attached=%t (%v), login live=%t scope=%+v (%v), v_get=%t (%v)",
				p.ID, p.AccountID, active, attached, scopeErr, live, resolvedScope, sessionErr, allowed, checkErr)
		}
		require.Equalf(t, want, status.Code(err), "project %s for session %s: %v", p.ID, s.ID, err)
		if want == codes.OK {
			out := response.(*iamv1.Project)
			require.Equal(t, string(p.ID), out.GetId())
			require.Equal(t, string(p.AccountID), out.GetAccountId())
		} else {
			require.Nil(t, response)
		}
	}
	checkUserStatus := func(want domain.InviteStatus) {
		t.Helper()
		var got domain.InviteStatus
		require.NoError(t, r.admin.QueryRow(ctx, "SELECT invite_status FROM kaname.users WHERE id=$1", person).Scan(&got))
		require.Equal(t, want, got)
	}
	changeUser := func(blocked bool) {
		t.Helper()
		method := iamv1.UserService_Unblock_FullMethodName
		var request any = &iamv1.UnblockUserRequest{UserId: string(person)}
		call := func(c context.Context, req any) (any, error) {
			return users.Unblock(c, req.(*iamv1.UnblockUserRequest))
		}
		want := iamv1.User_ACTIVE
		if blocked {
			method = iamv1.UserService_Block_FullMethodName
			request = &iamv1.BlockUserRequest{UserId: string(person)}
			call = func(c context.Context, req any) (any, error) {
				return users.Block(c, req.(*iamv1.BlockUserRequest))
			}
			want = iamv1.User_BLOCKED
		}
		out, err := door.Unary()(operator, request, &grpc.UnaryServerInfo{FullMethod: method}, call)
		require.NoErrorf(t, err, "%s", method)
		op := awaitOperation(t, ctx, ops, out.(*operationpb.Operation).GetId())
		require.NoErrorf(t, status.ErrorProto(op.Error), "%s", method)
		require.NotNilf(t, op.Response, "%s", method)
		var result iamv1.User
		require.NoError(t, op.Response.UnmarshalTo(&result))
		require.Equal(t, string(person), result.GetId())
		require.Equalf(t, want, result.GetInviteStatus(), "%s", method)
		var states []string
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT array_agg(state ORDER BY account_id)
		     FROM kaname.memberships WHERE user_id=$1 AND account_id IN ($2,$3)`, person, a, b).Scan(&states))
		require.Equal(t, []string{"ACTIVE", "ACTIVE"}, states)
	}
	checkAccount := func(suspended bool, revision int64) {
		t.Helper()
		got, err := accounts.GetSuspensionStatus(operator, &iamv1.GetAccountSuspensionStatusRequest{AccountId: r.a})
		require.NoError(t, err)
		require.Equal(t, revision, got.GetRevision())
		require.Equal(t, suspended, got.GetSuspended())
		other, err := accounts.GetSuspensionStatus(operator, &iamv1.GetAccountSuspensionStatusRequest{AccountId: r.b})
		require.NoError(t, err)
		require.Zero(t, other.GetRevision())
		require.False(t, other.GetSuspended())
	}
	suspend := func() {
		t.Helper()
		op, err := accounts.Suspend(operator, &iamv1.SuspendAccountRequest{
			AccountId: r.a, Reason: iamv1.SuspendAccountRequest_REASON_ABUSE, IdempotencyKey: "restore-suspend-a",
		})
		require.NoError(t, err)
		require.True(t, op.GetDone())
		require.Nil(t, op.GetError())
		checkAccount(true, 1)
	}
	resume := func() {
		t.Helper()
		op, err := accounts.Resume(operator, &iamv1.ResumeAccountRequest{
			AccountId: r.a, Reason: iamv1.ResumeAccountRequest_REASON_ABUSE_RESOLVED, IdempotencyKey: "restore-resume-a", ExpectedRevision: 1,
		})
		require.NoError(t, err)
		require.True(t, op.GetDone())
		require.Nil(t, op.GetError())
		checkAccount(false, 2)
	}

	oldGlobal := issue(person, a, "")
	oldA := issue(person, a, a)
	oldB := issue(person, a, b)
	otherB := issue(bystander, b, b)
	checkProject(oldGlobal, projectA, codes.OK)
	checkProject(oldGlobal, projectB, codes.OK)
	checkProject(oldA, projectA, codes.OK)
	checkProject(oldB, projectB, codes.OK)
	checkProject(otherB, projectB, codes.OK)
	checkAccount(false, 0)
	if userFirst {
		suspend()
		checkUserStatus(domain.InviteStatusActive)
		checkProject(oldGlobal, projectA, codes.NotFound)
		checkProject(oldB, projectB, codes.OK)
		changeUser(true)
	} else {
		changeUser(true)
		checkAccount(false, 0)
		checkProject(oldGlobal, projectA, codes.NotFound)
		checkProject(oldB, projectB, codes.NotFound)
		suspend()
	}
	cutoff := identityLifecycleCutoff(t, r, person)
	require.False(t, cutoff.Before(oldB.AuthenticatedAt))
	checkProject(oldGlobal, projectA, codes.NotFound)
	checkProject(oldGlobal, projectB, codes.NotFound)
	checkProject(oldB, projectB, codes.NotFound)
	checkProject(otherB, projectB, codes.OK)

	var fresh domain.HumanSession
	if userFirst {
		changeUser(false)
		checkAccount(true, 1)
		fresh = issue(person, a, "")
		require.True(t, fresh.AuthenticatedAt.After(cutoff))
		checkProject(fresh, projectA, codes.NotFound)
		checkProject(fresh, projectB, codes.OK)
		checkProject(oldB, projectB, codes.NotFound)
		checkProject(otherB, projectB, codes.OK)
		resume()
	} else {
		resume()
		checkUserStatus(domain.InviteStatusBlocked)
		checkProject(oldGlobal, projectA, codes.NotFound)
		checkProject(oldGlobal, projectB, codes.NotFound)
		checkProject(otherB, projectB, codes.OK)
		changeUser(false)
		fresh = issue(person, a, "")
		require.True(t, fresh.AuthenticatedAt.After(cutoff))
	}
	checkAccount(false, 2)
	require.True(t, cutoff.Equal(identityLifecycleCutoff(t, r, person)))
	checkProject(fresh, projectA, codes.OK)
	checkProject(fresh, projectB, codes.OK)
	checkProject(oldGlobal, projectA, codes.NotFound)
	checkProject(oldGlobal, projectB, codes.NotFound)
	checkProject(oldA, projectA, codes.NotFound)
	checkProject(oldB, projectB, codes.NotFound)
	checkProject(otherB, projectB, codes.OK)
}
