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
	"google.golang.org/protobuf/proto"

	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// The same person is an administrator in both accounts. Account-bound logins
// may still read grants there, but do not disclose the cluster roster.
func TestBindingListRespectsTheIssuedAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	person := logins.first.ctx.UserID
	repo := pg.New(pool, nil)
	// A fresh installation also has system grants. The global reader must
	// keep those alongside the six grants introduced by this scenario.
	var initial []string
	require.NoError(t, pool.QueryRow(ctx, `SELECT ARRAY(
		SELECT id FROM kaname.access_bindings WHERE status = 'ACTIVE'
	)`).Scan(&initial))
	type area struct {
		account              domain.AccountID
		project              domain.ProjectID
		group                domain.GroupID
		first, second, third domain.AccessBindingID
	}
	seedArea := func(account domain.AccountID, name string) area {
		t.Helper()
		project := seedProject(t, ctx, repo, account, "binding-project-"+name).ID
		group := seedGroup(t, ctx, repo, account, "binding-group-"+name).ID
		_, err := pool.Exec(ctx, `INSERT INTO kaname.group_members(group_id,member_type,member_id) VALUES($1,'user',$2)`, group, person)
		require.NoError(t, err)
		first := insertAB(t, ctx, repo, domain.AccessBinding{
			SubjectType: domain.SubjectTypeGroup, SubjectID: domain.SubjectID(group), RoleID: domain.SystemViewerRoleID,
			Scope: domain.ScopeAccount, ResourceType: "account", ResourceID: string(account),
		})
		second := insertAB(t, ctx, repo, domain.AccessBinding{
			SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(person), RoleID: domain.SystemViewerRoleID,
			Scope: domain.ScopeProject, ResourceType: "project", ResourceID: string(project),
		})
		return area{account: account, project: project, group: group, first: first.ID, second: second.ID}
	}
	a, b := seedArea(logins.a, "a"), seedArea(logins.b, "b")
	third := func(area area, other domain.GroupID, name string) domain.AccessBindingID {
		t.Helper()
		project := seedProject(t, ctx, repo, area.account, name)
		return insertAB(t, ctx, repo, domain.AccessBinding{
			SubjectType: domain.SubjectTypeGroup, SubjectID: domain.SubjectID(other), RoleID: domain.SystemViewerRoleID,
			Scope: domain.ScopeProject, ResourceType: "project", ResourceID: string(project.ID),
		}).ID
	}
	a.third = third(a, b.group, "second-project-a")
	b.third = third(b, a.group, "second-project-b")
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	uc := bindingapp.NewListUseCase(views).WithRelationStore(unusedPageRelations{t}).WithRelationQueries(unusedPageRelations{t}).WithClusterAdmins(unusedBindingAdmins{t})
	h := bindingapp.NewHandler(nil, nil, nil, nil, nil, nil, nil).WithList(uc)
	// Both accounts have candidates. Only two objects in each have v_get.
	for _, id := range []domain.AccessBindingID{a.first, a.second, b.first, b.second} {
		_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
			VALUES ('iam_access_binding',$1,'v_get',$2)`, id, "user:"+person)
		require.NoError(t, err)
	}
	for _, tc := range []struct {
		login codeScene
		own   area
	}{{logins.first, a}, {logins.second, b}} {
		caller := logins.presented(t, tc.login)
		page, err := h.List(caller, &iamv1.ListAccessBindingsRequest{PageSize: 1})
		require.NoError(t, err)
		require.Len(t, page.GetAccessBindings(), 1)
		require.Equal(t, string(tc.own.first), page.GetAccessBindings()[0].GetId())
		require.NotEmpty(t, page.GetNextPageToken())
		require.Len(t, page.GetRecords(), 2)
		page, err = h.List(caller, &iamv1.ListAccessBindingsRequest{PageToken: page.GetNextPageToken(), PageSize: 1})
		require.NoError(t, err)
		require.Len(t, page.GetAccessBindings(), 1)
		require.Equal(t, string(tc.own.second), page.GetAccessBindings()[0].GetId())
		require.Empty(t, page.GetNextPageToken())
		require.Len(t, page.GetRecords(), 1)
	}
	tx := mustBeginTx(t, ctx, pool)
	_, created, err := pg.NewClusterAdminGrantWriter(pool).Grant(ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(person), person)
	require.NoError(t, err)
	require.True(t, created)
	_, err = tx.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
		VALUES ('cluster',$1,'system_admin',$2)`, domain.ClusterSingletonID, "user:"+person)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
	for _, tc := range []struct {
		name      string
		login     codeScene
		own, peer area
	}{
		{"account-a", logins.first, a, b},
		{"account-b", logins.second, b, a},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := logins.presented(t, tc.login)
			first, err := h.List(caller, &iamv1.ListAccessBindingsRequest{PageSize: 1})
			require.NoError(t, err)
			require.Len(t, first.GetAccessBindings(), 1)
			require.Equal(t, string(tc.own.first), first.GetAccessBindings()[0].GetId())
			require.NotEmpty(t, first.GetNextPageToken())
			require.Len(t, first.GetRecords(), 2)
			require.Empty(t, first.GetIncompleteMembershipGroupIds())
			var groupIDs []string
			for _, record := range first.GetRecords() {
				require.Nil(t, record.GetClusterAdmin())
				if member := record.GetGroupMembership(); member != nil {
					groupIDs = append(groupIDs, member.GetGroupId())
					require.Equal(t, person, member.GetMemberId())
				} else {
					require.True(t, proto.Equal(first.GetAccessBindings()[0], record.GetBinding()))
				}
			}
			require.Equal(t, []string{string(tc.own.group)}, groupIDs)
			req := &iamv1.ListAccessBindingsRequest{PageSize: 2, PageToken: first.GetNextPageToken()}
			result := callForwardedProjectRead(t, membershipForwardedSession(ctx, tc.login), iamv1.AccessBindingService_List_FullMethodName, req,
				func(c context.Context, req any) (any, error) {
					return h.List(c, req.(*iamv1.ListAccessBindingsRequest))
				})
			second := result.(*iamv1.ListAccessBindingsResponse)
			require.Len(t, second.GetAccessBindings(), 2)
			require.Equal(t, string(tc.own.second), second.GetAccessBindings()[0].GetId())
			require.Equal(t, string(tc.own.third), second.GetAccessBindings()[1].GetId())
			require.Equal(t, string(tc.own.project), second.GetAccessBindings()[0].GetScopeId())
			require.Empty(t, second.GetNextPageToken())
			require.Len(t, second.GetRecords(), 2)
			require.Empty(t, second.GetIncompleteMembershipGroupIds())
			require.True(t, proto.Equal(second.GetAccessBindings()[0], second.GetRecords()[0].GetBinding()))
			require.True(t, proto.Equal(second.GetAccessBindings()[1], second.GetRecords()[1].GetBinding()))
			for _, changed := range []*iamv1.ListAccessBindingsRequest{
				{IncludeRevoked: true}, {AccountId: string(tc.own.account)}, {Filter: `scope="iam.account"`},
			} {
				changed.PageToken = first.GetNextPageToken()
				_, err = h.List(caller, changed)
				require.Equal(t, codes.InvalidArgument, status.Code(err))
			}
			page, err := h.List(caller, &iamv1.ListAccessBindingsRequest{AccountId: string(tc.peer.account)})
			require.NoError(t, err)
			require.Empty(t, page.GetAccessBindings())
			require.Empty(t, page.GetRecords())
			require.Empty(t, page.GetNextPageToken())
			require.Empty(t, page.GetIncompleteMembershipGroupIds())
		})
	}
	t.Run("global", func(t *testing.T) {
		session := hsSession(domain.UserID(person), ceremonyPad("bndwd"), time.Now().UTC().Add(-time.Minute))
		session.OperationScope = domain.OperationScope{Global: true}
		hsIssue(t, pg.NewHumanSessionRepo(pool), session)
		creds := siblingOf(logins.first.ctx, "bndwd")
		creds.SessionID = string(session.ID)
		caller := logins.presented(t, logins.rig.exchangeIn(t, creds, 0x4595))
		all, err := h.List(caller, &iamv1.ListAccessBindingsRequest{})
		require.NoError(t, err)
		var grants, admins, groups []string
		for _, row := range all.GetAccessBindings() {
			grants = append(grants, row.GetId())
		}
		for _, record := range all.GetRecords() {
			if admin := record.GetClusterAdmin(); admin != nil {
				admins = append(admins, admin.GetSubjectId())
			}
			if member := record.GetGroupMembership(); member != nil {
				groups = append(groups, member.GetGroupId())
			}
		}
		require.Empty(t, all.GetNextPageToken())
		require.ElementsMatch(t, append(initial, string(a.first), string(a.second), string(a.third), string(b.first), string(b.second), string(b.third)), grants)
		require.ElementsMatch(t, []string{string(a.group), string(b.group)}, groups)
		require.Contains(t, admins, person)
		selected, err := h.List(caller, &iamv1.ListAccessBindingsRequest{AccountId: string(a.account)})
		require.NoError(t, err)
		require.Len(t, selected.GetAccessBindings(), 3)
		groups = nil
		for _, record := range selected.GetRecords() {
			if member := record.GetGroupMembership(); member != nil {
				groups = append(groups, member.GetGroupId())
			}
		}
		require.ElementsMatch(t, []string{string(a.group), string(b.group)}, groups)
	})
}

type unusedBindingAdmins struct{ t *testing.T }

func (outside unusedBindingAdmins) ListActive(context.Context) ([]domain.ClusterAdminEntry, error) {
	outside.t.Fatal("cluster roster must come from the binding page snapshot")
	return nil, nil
}
