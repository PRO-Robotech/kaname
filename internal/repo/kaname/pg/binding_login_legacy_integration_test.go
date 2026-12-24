// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestLegacyBindingPagesRespectTheIssuedAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	person := logins.first.ctx.UserID
	repo := pg.New(pool, nil)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := pg.NewPrimaryAccountDecisions(pool, plans)
	views := primary.PublicViews(repo)
	outside := unusedPageRelations{t}
	h := bindingapp.NewHandler(nil, nil, nil,
		bindingapp.NewListByScopeUseCase(views).WithRelationStore(outside, nil).WithRelationQueries(outside),
		bindingapp.NewListBySubjectUseCase(views).WithRelationStore(outside, nil).WithRelationQueries(outside),
		bindingapp.NewListByAccountUseCase(views).WithRelationStore(outside, nil).WithRelationQueries(outside),
		nil).WithListByRole(bindingapp.NewListByRoleUseCase(views).WithRelationStore(outside, nil))
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: outside, ObjectDecisions: primary})
	require.NoError(t, err)
	type area struct {
		account                        domain.AccountID
		project                        domain.ProjectID
		direct, first, second, sibling string
	}
	seed := func(account domain.AccountID, name string) area {
		t.Helper()
		p := seedProject(t, ctx, repo, account, name+"-one")
		q := seedProject(t, ctx, repo, account, name+"-two")
		grant := func(kind domain.ResourceType, id string, role domain.RoleID) string {
			t.Helper()
			row := insertAB(t, ctx, repo, domain.AccessBinding{
				SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(person),
				RoleID: role, ResourceType: kind, ResourceID: id,
			})
			return string(row.ID)
		}
		direct := grant("account", string(account), domain.SystemViewerRoleID)
		first := grant("project", string(p.ID), domain.SystemViewerRoleID)
		second := grant("project", string(p.ID), systemRoleID("edit"))
		sibling := grant("project", string(q.ID), domain.SystemViewerRoleID)
		return area{account, p.ID, direct, first, second, sibling}
	}
	a, b := seed(logins.a, "audit-a"), seed(logins.b, "audit-b")
	_, err = pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
		VALUES ('cluster',$1,'system_admin',$2)`, domain.ClusterSingletonID, "user:"+person)
	require.NoError(t, err)
	listScope := func(c context.Context, req *iamv1.ListAccessBindingsByScopeRequest) (*iamv1.ListAccessBindingsResponse, error) {
		info := &grpc.UnaryServerInfo{FullMethod: iamv1.AccessBindingService_ListByScope_FullMethodName}
		out, err := door.Unary()(c, req, info, func(ctx context.Context, arg any) (any, error) {
			return h.ListByScope(ctx, arg.(*iamv1.ListAccessBindingsByScopeRequest))
		})
		if err != nil {
			return nil, err
		}
		return out.(*iamv1.ListAccessBindingsResponse), nil
	}
	listAccount := func(c context.Context, req *iamv1.ListAccessBindingsByAccountRequest) (*iamv1.ListAccessBindingsResponse, error) {
		info := &grpc.UnaryServerInfo{FullMethod: iamv1.AccessBindingService_ListByAccount_FullMethodName}
		out, err := door.Unary()(c, req, info, func(ctx context.Context, arg any) (any, error) {
			return h.ListByAccount(ctx, arg.(*iamv1.ListAccessBindingsByAccountRequest))
		})
		if err != nil {
			return nil, err
		}
		return out.(*iamv1.ListAccessBindingsResponse), nil
	}
	ids := func(result *iamv1.ListAccessBindingsResponse) []string {
		t.Helper()
		require.Empty(t, result.GetRecords())
		require.Empty(t, result.GetIncompleteMembershipGroupIds())
		var got []string
		for _, row := range result.GetAccessBindings() {
			got = append(got, row.GetId())
		}
		return got
	}
	for _, tc := range []struct {
		name             string
		login, peerLogin codeScene
		own, peer        area
	}{
		{"account-a", logins.first, logins.second, a, b},
		{"account-b", logins.second, logins.first, b, a},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := logins.presented(t, tc.login)
			own := tc.own
			byRole := &iamv1.ListAccessBindingsByRoleRequest{RoleId: domain.SystemViewerRoleID, PageSize: 1}
			page, err := h.ListByRole(caller, byRole)
			require.NoError(t, err)
			require.Equal(t, []string{own.direct}, ids(page))
			require.NotEmpty(t, page.GetNextPageToken())
			byRole.PageToken = page.GetNextPageToken()
			byRole.PageSize = 10
			_, err = h.ListByRole(logins.presented(t, tc.peerLogin), byRole)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			byRole.IncludeRevoked = true
			_, err = h.ListByRole(caller, byRole)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			byRole.IncludeRevoked = false
			result := callForwardedProjectRead(t, membershipForwardedSession(ctx, tc.login),
				iamv1.AccessBindingService_ListByRole_FullMethodName, byRole,
				func(c context.Context, arg any) (any, error) {
					return h.ListByRole(c, arg.(*iamv1.ListAccessBindingsByRoleRequest))
				})
			page = result.(*iamv1.ListAccessBindingsResponse)
			require.Equal(t, []string{own.first, own.sibling}, ids(page))
			require.Empty(t, page.GetNextPageToken())

			bySubject := &iamv1.ListAccessBindingsBySubjectRequest{SubjectType: "user", SubjectId: person, PageSize: 2}
			page, err = h.ListBySubject(caller, bySubject)
			require.NoError(t, err)
			require.Equal(t, []string{own.direct, own.first}, ids(page))
			require.NotEmpty(t, page.GetNextPageToken())
			bySubject.PageToken = page.GetNextPageToken()
			page, err = h.ListBySubject(caller, bySubject)
			require.NoError(t, err)
			require.Equal(t, []string{own.second, own.sibling}, ids(page))
			require.Empty(t, page.GetNextPageToken())
			bySubject.PageToken = byRole.PageToken
			_, err = h.ListBySubject(caller, bySubject)
			require.Equal(t, codes.InvalidArgument, status.Code(err))

			byAccount := &iamv1.ListAccessBindingsByAccountRequest{AccountId: string(own.account), PageSize: 2}
			page, err = listAccount(caller, byAccount)
			require.NoError(t, err)
			require.Equal(t, []string{own.sibling, own.second}, ids(page))
			require.NotEmpty(t, page.GetNextPageToken())
			byAccount.PageToken = page.GetNextPageToken()
			byAccount.SubjectTypeFilter = "user"
			_, err = listAccount(caller, byAccount)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			byAccount.SubjectTypeFilter = ""
			page, err = listAccount(caller, byAccount)
			require.NoError(t, err)
			require.Equal(t, []string{own.first, own.direct}, ids(page))
			require.Empty(t, page.GetNextPageToken())
			peerAccount := &iamv1.ListAccessBindingsByAccountRequest{AccountId: string(tc.peer.account)}
			_, err = h.ListByAccount(caller, peerAccount)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			_, err = listAccount(caller, peerAccount)
			require.Equal(t, codes.PermissionDenied, status.Code(err))

			dotted := &iamv1.ListAccessBindingsByScopeRequest{ScopeType: "iam.project", ScopeId: string(own.project), PageSize: 1}
			bare := &iamv1.ListAccessBindingsByScopeRequest{ResourceType: "project", ResourceId: string(own.project), PageSize: 1}
			page, err = listScope(caller, dotted)
			require.NoError(t, err)
			require.Equal(t, []string{own.first}, ids(page))
			require.NotEmpty(t, page.GetNextPageToken())
			same, err := listScope(caller, bare)
			require.NoError(t, err)
			require.True(t, proto.Equal(page, same))
			bare.PageToken = page.GetNextPageToken()
			page, err = listScope(caller, bare)
			require.NoError(t, err)
			require.Equal(t, []string{own.second}, ids(page))
			require.Empty(t, page.GetNextPageToken())
			dotted.ScopeId = string(tc.peer.project)
			_, err = h.ListByScope(caller, dotted)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			_, err = listScope(caller, dotted)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}
	t.Run("administrator audits a different recipient", func(t *testing.T) {
		member := lmPeople(t, pool, "audr", 2)[1]
		grants := make(map[domain.AccountID]string)
		for _, owner := range []area{a, b} {
			seedMembership(t, ctx, pool, member, owner.account, "ACTIVE")
			row := insertAB(t, ctx, repo, domain.AccessBinding{
				SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(member),
				RoleID: systemRoleID("edit"), ResourceType: "account", ResourceID: string(owner.account),
			})
			grants[owner.account] = string(row.ID)
		}
		for _, tc := range []struct {
			login codeScene
			own   area
		}{{logins.first, a}, {logins.second, b}} {
			caller := logins.presented(t, tc.login)
			page, err := h.ListBySubject(caller, &iamv1.ListAccessBindingsBySubjectRequest{SubjectType: "user", SubjectId: string(member)})
			require.NoError(t, err)
			require.Equal(t, []string{grants[tc.own.account]}, ids(page))
			page, err = h.ListByRole(caller, &iamv1.ListAccessBindingsByRoleRequest{RoleId: string(systemRoleID("edit"))})
			require.NoError(t, err)
			require.Equal(t, []string{tc.own.second, grants[tc.own.account]}, ids(page))
			require.Empty(t, page.GetNextPageToken())
		}
	})
	t.Run("global", func(t *testing.T) {
		session := hsSession(domain.UserID(person), ceremonyPad("bnd9w"), time.Now().UTC().Add(-time.Minute))
		session.OperationScope = domain.OperationScope{Global: true}
		hsIssue(t, pg.NewHumanSessionRepo(pool), session)
		scene := siblingOf(logins.first.ctx, "bnd9w")
		scene.SessionID = string(session.ID)
		caller := logins.presented(t, logins.rig.exchangeIn(t, scene, 0x4654))
		all, err := h.ListBySubject(caller, &iamv1.ListAccessBindingsBySubjectRequest{SubjectType: "user", SubjectId: person})
		require.NoError(t, err)
		require.Equal(t, []string{a.direct, a.first, a.second, a.sibling, b.direct, b.first, b.second, b.sibling}, ids(all))
		require.Empty(t, all.GetNextPageToken())
	})
}
