// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestReinvitedMembershipRequiresNewLoginAndHistoryGrant(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	logins := twoOperationLogins(t, pool)
	person := logins.first.ctx.UserID
	loginA := logins.presented(t, logins.first)
	oldLoginB := logins.presented(t, logins.second)
	global := globalOperationLogin(t, ctx, pool, pool, person, "mge821")
	repo := pg.New(pool, nil)
	projectA := seedProject(t, ctx, repo, logins.a, "membership-login-a")
	projectB := seedProject(t, ctx, repo, logins.b, "membership-login-b")
	_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
		VALUES ('project',$1,'v_get',$3),('project',$2,'v_get',$3)`,
		projectA.ID, projectB.ID, "user:"+person)
	require.NoError(t, err)

	var ownerB string
	require.NoError(t, pool.QueryRow(ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, logins.b).Scan(&ownerB))
	require.NotEqual(t, person, ownerB)
	author := globalOperationLogin(t, ctx, pool, pool, ownerB, "mge822")
	ops, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	op := operationFor(t, author, &iamv1.UpdateProjectMetadata{ProjectId: string(projectB.ID), AccountId: string(logins.b)})
	require.NoError(t, ops.Create(author, op))

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	get := projectapp.NewGetProjectUseCase(views).WithRelationStore(unusedPageRelations{t})
	handler := projectapp.NewHandler(nil, nil, nil, get, nil).
		WithListOperations(shared.NewResourceOperationsUseCase(ops, "iam.project", shared.OperationListOnSnapshot{}))
	checkProject := func(c context.Context, id domain.ProjectID, account domain.AccountID, code codes.Code) {
		t.Helper()
		got, err := handler.Get(c, &iamv1.GetProjectRequest{ProjectId: string(id)})
		require.Equal(t, code, status.Code(err), "%v", err)
		if code == codes.OK {
			require.Equal(t, string(id), got.GetId())
			require.Equal(t, string(account), got.GetAccountId())
		} else {
			require.Nil(t, got)
		}
	}
	checkHistory := func(c context.Context, code codes.Code) {
		t.Helper()
		got, err := handler.ListOperations(c, &iamv1.ListProjectOperationsRequest{ProjectId: string(projectB.ID), AllAuthors: true})
		require.Equal(t, code, status.Code(err), "%v", err)
		if code == codes.OK {
			require.Len(t, got.GetOperations(), 1)
			require.Equal(t, op.ID, got.GetOperations()[0].GetId())
			require.Empty(t, got.GetNextPageToken())
		} else {
			require.Nil(t, got)
		}
	}
	checkOtherLogins := func() {
		t.Helper()
		checkProject(loginA, projectA.ID, logins.a, codes.OK)
		checkProject(global, projectA.ID, logins.a, codes.OK)
	}

	member := domain.UserID(person)
	var membershipID string
	require.NoError(t, pool.QueryRow(ctx, `SELECT id FROM kaname.memberships
		WHERE user_id=$1 AND account_id=$2 AND state='ACTIVE'`, member, logins.b).Scan(&membershipID))
	operator := historyMaintenance(t, pool, string(logins.b))
	originalGrant := issueObservation(t, operator, observerProposal(t, operator, "iam.project", string(projectB.ID), person))
	checkProject(oldLoginB, projectB.ID, logins.b, codes.OK)
	checkProject(global, projectB.ID, logins.b, codes.OK)
	checkHistory(oldLoginB, codes.OK)
	checkHistory(global, codes.OK)
	checkOtherLogins()

	tag, err := pool.Exec(ctx, `DELETE FROM kaname.memberships WHERE id=$1 AND user_id=$2 AND account_id=$3`,
		membershipID, member, logins.b)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	checkProject(oldLoginB, projectB.ID, logins.b, codes.NotFound)
	checkHistory(oldLoginB, codes.PermissionDenied)
	checkHistory(global, codes.PermissionDenied)
	checkOtherLogins()

	seedMembership(t, ctx, pool, member, logins.b, "PENDING")
	var invitedID string
	require.NoError(t, pool.QueryRow(ctx, `SELECT id FROM kaname.memberships
		WHERE user_id=$1 AND account_id=$2 AND state='PENDING'`, member, logins.b).Scan(&invitedID))
	require.Equal(t, membershipID, invitedID)
	checkProject(oldLoginB, projectB.ID, logins.b, codes.NotFound)
	checkHistory(global, codes.PermissionDenied)

	tag, err = pool.Exec(ctx, `UPDATE kaname.memberships SET state='ACTIVE'
		WHERE id=$1 AND user_id=$2 AND account_id=$3 AND state='PENDING'`, invitedID, member, logins.b)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	checkProject(oldLoginB, projectB.ID, logins.b, codes.NotFound)
	checkHistory(oldLoginB, codes.PermissionDenied)
	checkHistory(global, codes.PermissionDenied)

	writer, err := pg.NewHumanSessionRepo(pool).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(ctx) }()
	session, _, err := humansession.IssueSession(ctx, writer, humansession.IssueInput{
		User: domain.User{ID: member, AccountID: logins.a}, Presented: []assurance.Presentation{assurance.PasswordPresented()},
		At: time.Now().UTC().Add(-time.Minute), TTL: time.Hour, OperationAccountID: logins.b,
	})
	require.NoError(t, err)
	require.NoError(t, writer.Commit(ctx))
	require.NotEqual(t, logins.second.ctx.SessionID, string(session.ID))
	scene := siblingOf(logins.second.ctx, "mge823")
	scene.SessionID = string(session.ID)
	freshLoginB := logins.presented(t, logins.rig.exchangeIn(t, scene, 0x6a50))
	checkProject(freshLoginB, projectB.ID, logins.b, codes.OK)
	checkProject(global, projectB.ID, logins.b, codes.OK)
	checkHistory(freshLoginB, codes.PermissionDenied)

	newGrant := issueObservation(t, operator, observerProposal(t, operator, "iam.project", string(projectB.ID), person))
	require.NotEqual(t, originalGrant, newGrant)
	checkHistory(freshLoginB, codes.OK)
	checkHistory(global, codes.OK)
	checkHistory(oldLoginB, codes.PermissionDenied)
	checkOtherLogins()
}
