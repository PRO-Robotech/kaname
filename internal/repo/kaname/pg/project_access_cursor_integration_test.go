// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestProjectListCursorTracksAccessChangesInTheSelectedAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool := hsPool(t)
	logins := operationLoginsWithScope(t, pool, true)
	caller := logins.presented(t, logins.first)
	person := domain.UserID(logins.first.ctx.UserID)
	subject := "user:" + string(person)
	repo := pg.New(pool, nil)

	// Use two accounts where the caller is a member. The ownership rule
	// applies to the caller's separate home account.
	accountA := logins.b
	var ownerA domain.UserID
	require.NoError(t, pool.QueryRow(ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", accountA).Scan(&ownerA))
	ownerB := mustSeedUser(t, ctx, pool, "project-access-cursor")
	accountB := seedAccount(t, ctx, repo, "project-access-cursor-b", ownerB).ID
	seedMembership(t, ctx, pool, person, accountB, "ACTIVE")

	grant := func(project domain.ProjectID, grantor domain.UserID) domain.AccessBindingID {
		t.Helper()
		binding := insertAB(t, ctx, repo, domain.AccessBinding{
			SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(person),
			RoleID: domain.SystemViewerRoleID, ResourceType: "project", ResourceID: string(project),
			GrantedByUserID: grantor,
		})
		_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
			VALUES ('project',$1,'v_get',$2)`, project, subject)
		require.NoError(t, err, "materialize view access to project %s", project)
		return binding.ID
	}
	a1 := seedProject(t, ctx, repo, accountA, "cursor-project-a-one").ID
	a2 := seedProject(t, ctx, repo, accountA, "cursor-project-a-two").ID
	b1 := seedProject(t, ctx, repo, accountB, "cursor-project-b-one").ID
	b2 := seedProject(t, ctx, repo, accountB, "cursor-project-b-two").ID
	a1Binding := grant(a1, ownerA)
	grant(a2, ownerA)
	grant(b1, ownerB)
	grant(b2, ownerB)

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	get := projectapp.NewGetProjectUseCase(views).WithRelationStore(unusedPageRelations{t})
	list := projectapp.NewListProjectsUseCase(views).WithRelationStore(unusedPageRelations{t})
	h := projectapp.NewHandler(nil, nil, nil, get, list)
	readPage := func(account domain.AccountID, token string, want domain.ProjectID) string {
		t.Helper()
		page, err := h.List(caller, &iamv1.ListProjectsRequest{
			AccountId: string(account), PageSize: 1, PageToken: token,
		})
		require.NoError(t, err)
		require.Len(t, page.GetProjects(), 1)
		row := page.GetProjects()[0]
		require.Equal(t, string(want), row.GetId())
		require.Equal(t, string(account), row.GetAccountId())
		return page.GetNextPageToken()
	}
	rejectOldA := func(token string) {
		t.Helper()
		page, err := h.List(caller, &iamv1.ListProjectsRequest{
			AccountId: string(accountA), PageSize: 1, PageToken: token,
		})
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Nil(t, page)
	}

	oldA := readPage(accountA, "", a1)
	oldB := readPage(accountB, "", b1)
	require.NotEmpty(t, oldA)
	require.NotEmpty(t, oldB)

	// Revoke the binding and reflect the withdrawal in the materialized model.
	w, err := repo.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	revoked, err := w.AccessBindingsW().RevokeGuarded(ctx, a1Binding, ownerA)
	require.NoError(t, err)
	require.Equal(t, domain.AccessBindingStatusRevoked, revoked.Status)
	require.NoError(t, w.Commit(ctx))
	changed, err := pool.Exec(ctx, `DELETE FROM kaname.relation_fact
		WHERE object_type='project' AND object_id=$1 AND relation='v_get' AND subject=$2`, a1, subject)
	require.NoError(t, err)
	require.EqualValues(t, 1, changed.RowsAffected())

	_, err = h.Get(caller, &iamv1.GetProjectRequest{ProjectId: string(a1)})
	require.Equal(t, codes.NotFound, status.Code(err), "the caller no longer has view access to the first project in A")
	rejectOldA(oldA)
	require.Empty(t, readPage(accountA, "", a2), "fresh traversal sees the remaining project in A")
	require.Empty(t, readPage(accountB, oldB, b2), "the older B continuation is still usable")

	require.NotEqual(t, a1Binding, grant(a1, ownerA), "renewing access creates a new binding")
	rejectOldA(oldA)
	freshA := readPage(accountA, "", a1)
	require.NotEmpty(t, freshA)
	require.Empty(t, readPage(accountA, freshA, a2))
	require.Empty(t, readPage(accountB, oldB, b2), "renewing access in A does not restart B")
}
