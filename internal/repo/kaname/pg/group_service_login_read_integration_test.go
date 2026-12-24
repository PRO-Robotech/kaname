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
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/principalwire"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestGroupAndServiceAccountReadsRespectTheIssuedAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	person := logins.first.ctx.UserID
	require.Equal(t, person, logins.second.ctx.UserID)
	repo := pg.New(pool, nil)
	insertAB(t, ctx, repo, domain.AccessBinding{
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(person),
		RoleID: domain.SystemViewerRoleID, ResourceType: "account", ResourceID: string(logins.b),
	})
	session := hsSession(domain.UserID(person), ceremonyPad("grp5a"), time.Now().UTC().Add(-time.Minute))
	session.OperationScope = domain.OperationScope{Global: true}
	hsIssue(t, pg.NewHumanSessionRepo(pool), session)
	ceremony := siblingOf(logins.first.ctx, "grp5a")
	ceremony.SessionID = string(session.ID)
	global := logins.rig.exchangeIn(t, ceremony, 0x4560)

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	groups := groupapp.NewHandler(nil, nil, nil,
		groupapp.NewGetGroupUseCase(views).WithRelationStore(unusedPageRelations{t}),
		groupapp.NewListGroupsUseCase(views).WithRelationStore(unusedPageRelations{t}), nil, nil, nil)
	serviceAccounts := saapp.NewHandler(nil, nil, nil,
		saapp.NewGetServiceAccountUseCase(views).WithRelationStore(unusedPageRelations{t}),
		saapp.NewListServiceAccountsUseCase(views).WithRelationStore(unusedPageRelations{t}), nil, nil)

	type row struct{ id, account string }
	type page struct {
		rows []row
		next string
	}
	for _, surface := range []struct {
		kind, getMethod, listMethod string
		seed                        func(*testing.T, domain.AccountID, string) string
		get                         func(context.Context, string) (row, error)
		list                        func(context.Context, string, string, string) (page, error)
	}{
		{
			kind: "iam_group", getMethod: iamv1.GroupService_Get_FullMethodName, listMethod: iamv1.GroupService_List_FullMethodName,
			seed: func(t *testing.T, account domain.AccountID, name string) string {
				return string(seedGroup(t, ctx, repo, account, name).ID)
			},
			get: func(ctx context.Context, id string) (row, error) {
				got, err := groups.Get(ctx, &iamv1.GetGroupRequest{GroupId: id})
				return row{got.GetId(), got.GetAccountId()}, err
			},
			list: func(ctx context.Context, account, filter, token string) (page, error) {
				got, err := groups.List(ctx, &iamv1.ListGroupsRequest{AccountId: account, Filter: filter, PageToken: token, PageSize: 1})
				out := page{next: got.GetNextPageToken()}
				for _, item := range got.GetGroups() {
					out.rows = append(out.rows, row{item.GetId(), item.GetAccountId()})
				}
				return out, err
			},
		},
		{
			kind: "iam_service_account", getMethod: iamv1.ServiceAccountService_Get_FullMethodName, listMethod: iamv1.ServiceAccountService_List_FullMethodName,
			seed: func(t *testing.T, account domain.AccountID, name string) string {
				return string(seedSA(t, ctx, repo, account, name).ID)
			},
			get: func(ctx context.Context, id string) (row, error) {
				got, err := serviceAccounts.Get(ctx, &iamv1.GetServiceAccountRequest{ServiceAccountId: id})
				return row{got.GetId(), got.GetAccountId()}, err
			},
			list: func(ctx context.Context, account, filter, token string) (page, error) {
				got, err := serviceAccounts.List(ctx, &iamv1.ListServiceAccountsRequest{AccountId: account, Filter: filter, PageToken: token, PageSize: 1})
				out := page{next: got.GetNextPageToken()}
				for _, item := range got.GetServiceAccounts() {
					out.rows = append(out.rows, row{item.GetId(), item.GetAccountId()})
				}
				return out, err
			},
		},
	} {
		t.Run(surface.kind, func(t *testing.T) {
			seed := func(account domain.AccountID, name string) row {
				t.Helper()
				id := surface.seed(t, account, name)
				_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
					VALUES ($1,$2,'v_get',$3), ($1,$2,'v_list',$3)`, surface.kind, id, "user:"+person)
				require.NoError(t, err)
				return row{id, string(account)}
			}
			a1, b1 := seed(logins.a, "login-a-one"), seed(logins.b, "login-b-one")
			a2, b2 := seed(logins.a, "login-a-two"), seed(logins.b, "login-b-two")
			for _, test := range []struct {
				name    string
				login   codeScene
				want    []row
				sibling row
			}{
				{"account-a", logins.first, []row{a1, a2}, b1},
				{"account-b", logins.second, []row{b1, b2}, a1},
				{"global", global, []row{a1, b1, a2, b2}, row{}},
			} {
				t.Run(test.name, func(t *testing.T) {
					caller := logins.presented(t, test.login)
					forwarded := metadata.NewIncomingContext(ctx, metadata.Pairs(
						principalwire.MetaPrincipalType, "user",
						principalwire.MetaPrincipalID, person,
						edgecredential.MetaSessionID, test.login.ctx.SessionID,
					))
					token := ""
					for i, want := range test.want {
						got, err := surface.get(caller, want.id)
						require.NoError(t, err)
						require.Equal(t, want, got)
						var result page
						if i == 1 {
							forwardedRow := callForwardedProjectRead(t, forwarded, surface.getMethod, nil,
								func(c context.Context, _ any) (any, error) { return surface.get(c, want.id) })
							require.Equal(t, got, forwardedRow)
							result = callForwardedProjectRead(t, forwarded, surface.listMethod, nil,
								func(c context.Context, _ any) (any, error) { return surface.list(c, "", "", token) }).(page)
						} else {
							result, err = surface.list(caller, "", "", token)
							require.NoError(t, err)
						}
						require.Equal(t, []row{got}, result.rows)
						token = result.next
						if i == 0 {
							require.NotEmpty(t, token)
							_, err = surface.list(caller, want.account, "", token)
							require.Equal(t, codes.InvalidArgument, status.Code(err))
							_, err = surface.list(caller, "", `name = "login-a-one"`, token)
							require.Equal(t, codes.InvalidArgument, status.Code(err))
						}
					}
					require.Empty(t, token)
					if test.sibling.id != "" {
						_, err := surface.get(caller, test.sibling.id)
						require.Equal(t, codes.NotFound, status.Code(err))
						page, err := surface.list(caller, test.sibling.account, "", "")
						require.NoError(t, err)
						require.Empty(t, page.rows)
						require.Empty(t, page.next)
					}
				})
			}
		})
	}
}
