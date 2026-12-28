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

	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	reporole "github.com/PRO-Robotech/kaname/internal/repo/kaname/role"
	"github.com/PRO-Robotech/kaname/internal/testsupport/catalogfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestRoleReadsRespectTheIssuedAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	person := logins.first.ctx.UserID
	require.Equal(t, person, logins.second.ctx.UserID)
	repo := pg.New(pool, nil)

	seed := func(account domain.AccountID, name string) [3]domain.RoleID {
		t.Helper()
		firstProject := seedProject(t, ctx, repo, account, "project-"+string(account))
		secondProject := seedProject(t, ctx, repo, account, "project-"+string(account)+"-two")
		accountRole := seedCustomRole(t, ctx, repo, account, name+"_account")
		firstProjectRole := seedProjectRole(t, ctx, pool, firstProject.ID, name+"_project")
		secondProjectRole := seedProjectRole(t, ctx, pool, secondProject.ID, name+"_project_two")
		binding := insertAB(t, ctx, repo, domain.AccessBinding{
			SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(person),
			RoleID: domain.SystemViewerRoleID, ResourceType: "account", ResourceID: string(account),
		})
		_, err := pool.Exec(ctx, `INSERT INTO kaname.access_binding_target_members
 (binding_id, role_id, rule_fp, object_type, object_id, verification_status, created_at, updated_at)
 VALUES ($1, $2, 'role-login-read', 'iam.role', $3, 'ACTIVE', now(), now()),
        ($1, $2, 'role-login-read', 'iam.role', $4, 'ACTIVE', now(), now())`,
			binding.ID, binding.RoleID, firstProjectRole, secondProjectRole)
		require.NoError(t, err, "materialize both project roles in the binding's candidate set")
		_, err = pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES ('iam_role',$1,'viewer',$4),('iam_role',$2,'v_list',$4),('iam_role',$3,'v_list',$4)`,
			accountRole.ID, firstProjectRole, secondProjectRole, "user:"+person)
		require.NoError(t, err, "grant the account role and both project roles through the role read model")
		return [3]domain.RoleID{accountRole.ID, firstProjectRole, secondProjectRole}
	}
	a := seed(logins.a, "login_read_a")
	b := seed(logins.b, "login_read_b")
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	get := roleapp.NewGetRoleUseCase(views, catalogfixture.Source()).WithRelationStore(unusedPageRelations{t})
	list := roleapp.NewListRolesUseCase(views, catalogfixture.Source()).WithRelationStore(unusedPageRelations{t})
	handler := roleapp.NewHandler(nil, nil, nil, get, list)
	_, err = handler.Get(ctx, &iamv1.GetRoleRequest{RoleId: domain.SystemViewerRoleID})
	require.Equal(t, codes.NotFound, status.Code(err), "the system catalog requires an admitted subject")

	for _, tc := range []struct {
		name        string
		login       codeScene
		want, other [3]domain.RoleID
		foreign     domain.AccountID
	}{
		{"account-a", logins.first, a, b, logins.b},
		{"account-b", logins.second, b, a, logins.a},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := logins.presented(t, tc.login)
			for _, id := range tc.other {
				_, err := handler.Get(caller, &iamv1.GetRoleRequest{RoleId: string(id)})
				require.Equal(t, codes.NotFound, status.Code(err), "foreign role %s", id)
			}
			custom := false
			filter := reporole.ListFilter{PageSize: 1, IsSystem: &custom}
			for i, id := range tc.want {
				rows, token, err := list.Execute(caller, filter)
				require.NoError(t, err)
				require.Len(t, rows, 1)
				row, err := get.Execute(caller, id)
				require.NoError(t, err)
				// TypeVerbs is a function. Its result is checked on the wire
				// below, alongside the complete public role projection.
				require.NotNil(t, row.TypeVerbs)
				require.NotNil(t, rows[0].TypeVerbs)
				row.TypeVerbs, rows[0].TypeVerbs = nil, nil
				require.Equal(t, row, rows[0], "custom page agrees with Get for %s", id)
				if i < len(tc.want)-1 {
					require.NotEmpty(t, token, "custom page for %s has a continuation", id)
				}
				if i == 0 {
					_, _, err = list.Execute(caller, reporole.ListFilter{PageToken: token})
					require.Equal(t, codes.InvalidArgument, status.Code(err), "cursor binds the system-role filter")
				}
				filter.PageToken = token
			}
			require.Empty(t, filter.PageToken)

			foreign, err := handler.List(caller, &iamv1.ListRolesRequest{AccountId: string(tc.foreign), PageSize: 1000})
			require.NoError(t, err)
			require.Empty(t, foreign.GetNextPageToken())
			require.NotEmpty(t, foreign.GetRoles(), "foreign selector retains the shared catalog")
			system, err := handler.Get(caller, &iamv1.GetRoleRequest{RoleId: domain.SystemViewerRoleID})
			require.NoError(t, err)
			require.True(t, system.GetIsSystem())
			var catalogViewer bool
			for _, role := range foreign.GetRoles() {
				require.True(t, role.GetIsSystem(), "foreign selector returned custom role %s", role.GetId())
				if role.GetId() == system.GetId() {
					catalogViewer = proto.Equal(system, role)
				}
			}
			require.True(t, catalogViewer, "system List and Get agree under the scoped login")

			first, err := handler.List(caller, &iamv1.ListRolesRequest{PageSize: 1})
			require.NoError(t, err)
			require.Len(t, first.GetRoles(), 1)
			require.NotEmpty(t, first.GetNextPageToken())
			_, err = handler.List(caller, &iamv1.ListRolesRequest{
				PageToken: first.GetNextPageToken(), AccountId: string(tc.foreign),
			})
			require.Equal(t, codes.InvalidArgument, status.Code(err), "cursor binds the requested account selector")
			_, err = handler.List(caller, &iamv1.ListRolesRequest{
				PageToken: first.GetNextPageToken(), Filter: `name="login_read_a_account"`,
			})
			require.Equal(t, codes.InvalidArgument, status.Code(err), "cursor binds the requested filter")
			forwarded := membershipForwardedSession(ctx, tc.login)
			result := callForwardedProjectRead(t, forwarded, iamv1.RoleService_List_FullMethodName,
				&iamv1.ListRolesRequest{PageSize: 1000, PageToken: first.GetNextPageToken()},
				func(c context.Context, req any) (any, error) {
					return handler.List(c, req.(*iamv1.ListRolesRequest))
				})
			next := result.(*iamv1.ListRolesResponse)
			require.Empty(t, next.GetNextPageToken())
			var customIDs []domain.RoleID
			for _, role := range next.GetRoles() {
				require.NotEqual(t, first.GetRoles()[0].GetId(), role.GetId(), "continuation repeated its boundary")
				if !role.GetIsSystem() {
					customIDs = append(customIDs, domain.RoleID(role.GetId()))
					row := callForwardedProjectRead(t, forwarded, iamv1.RoleService_Get_FullMethodName,
						&iamv1.GetRoleRequest{RoleId: role.GetId()}, func(c context.Context, req any) (any, error) {
							return handler.Get(c, req.(*iamv1.GetRoleRequest))
						})
					require.True(t, proto.Equal(role, row.(*iamv1.Role)), "forwarded List and Get agree for %s", role.GetId())
				}
			}
			require.ElementsMatch(t, tc.want[:], customIDs, "the trusted SID continues the same account traversal")
		})
	}

	t.Run("global", func(t *testing.T) {
		session := hsSession(domain.UserID(person), ceremonyPad("r7cdw"), time.Now().UTC().Add(-time.Minute))
		session.OperationScope = domain.OperationScope{Global: true}
		hsIssue(t, pg.NewHumanSessionRepo(pool), session)
		scene := siblingOf(logins.first.ctx, "r7cdw")
		scene.SessionID = string(session.ID)
		caller := logins.presented(t, logins.rig.exchangeIn(t, scene, 0x4610))
		page, err := handler.List(caller, &iamv1.ListRolesRequest{PageSize: 1000})
		require.NoError(t, err)
		require.Empty(t, page.GetNextPageToken())
		listed := make(map[string]*iamv1.Role, len(page.GetRoles()))
		for _, role := range page.GetRoles() {
			listed[role.GetId()] = role
		}
		ids := []domain.RoleID{domain.SystemViewerRoleID}
		ids = append(ids, a[:]...)
		ids = append(ids, b[:]...)
		for _, id := range ids {
			row, err := handler.Get(caller, &iamv1.GetRoleRequest{RoleId: string(id)})
			require.NoError(t, err)
			require.True(t, proto.Equal(row, listed[string(id)]), "global List and Get agree for %s", id)
		}
		selected, err := handler.List(caller, &iamv1.ListRolesRequest{AccountId: string(logins.b), PageSize: 1000})
		require.NoError(t, err)
		require.Empty(t, selected.GetNextPageToken())
		var customIDs []domain.RoleID
		for _, role := range selected.GetRoles() {
			if !role.GetIsSystem() {
				customIDs = append(customIDs, domain.RoleID(role.GetId()))
			}
		}
		require.Equal(t, []domain.RoleID{b[0]}, customIDs, "the explicit selector matches account roles and the shared catalog")
	})
}
