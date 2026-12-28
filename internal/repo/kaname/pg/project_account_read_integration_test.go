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
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/principalwire"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// The same person has a grant in both accounts. List and Get must agree
// for logins issued to one account and for a global login.
func TestProjectReadsRespectTheIssuedAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	person := logins.first.ctx.UserID
	require.Equal(t, person, logins.second.ctx.UserID)
	repo := pg.New(pool, nil)
	seed := func(account domain.AccountID, name string) domain.ProjectID {
		t.Helper()
		p := seedProject(t, ctx, repo, account, name)
		_, err := pool.Exec(ctx, "INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES ('project',$1,'v_get',$2)", string(p.ID), "user:"+person)
		require.NoError(t, err)
		return p.ID
	}
	insertAB(t, ctx, repo, domain.AccessBinding{SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(person), RoleID: domain.SystemViewerRoleID, ResourceType: "account", ResourceID: string(logins.b)})
	a1 := seed(logins.a, "app-a-one")
	b1 := seed(logins.b, "app-b-one")
	a2 := seed(logins.a, "app-a-two")
	b2 := seed(logins.b, "app-b-two")
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	get := projectapp.NewGetProjectUseCase(views).WithRelationStore(unusedPageRelations{t})
	list := projectapp.NewListProjectsUseCase(views).WithRelationStore(unusedPageRelations{t})
	handler := projectapp.NewHandler(nil, nil, nil, get, list)
	for _, tc := range []struct {
		name                   string
		login                  codeScene
		account, other         domain.AccountID
		first, second, sibling domain.ProjectID
	}{
		{"first", logins.first, logins.a, logins.b, a1, a2, b1},
		{"second", logins.second, logins.b, logins.a, b1, b2, a1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := logins.presented(t, tc.login)
			token := ""
			firstPageToken := ""
			for i, id := range []domain.ProjectID{tc.first, tc.second} {
				row, err := get.Execute(caller, id)
				require.NoError(t, err)
				require.Equal(t, tc.account, row.AccountID)
				page, next, err := list.Execute(caller, project.ListFilter{PageSize: 1, PageToken: token})
				require.NoError(t, err)
				require.Len(t, page, 1)
				require.Equal(t, row, page[0])
				if i == 0 {
					require.NotEmpty(t, next)
					firstPageToken = next
					// A new issuance in this login keeps the same traversal.
					renewed := tc.login
					renewed.at = logins.rig.issueIn(t, tc.login.ctx)
					require.NotEqual(t, tc.login.at.JTI, renewed.at.JTI)
					caller = logins.presented(t, renewed)
				}
				token = next
			}
			require.Empty(t, token)
			page, next, err := list.Execute(caller, project.ListFilter{AccountID: tc.other})
			require.NoError(t, err)
			require.Empty(t, page)
			require.Empty(t, next)
			_, err = get.Execute(caller, tc.sibling)
			require.Equal(t, codes.NotFound, status.Code(err))

			for _, ref := range []struct{ name, key, value string }{
				{"forwarded_session", edgecredential.MetaSessionID, tc.login.ctx.SessionID},
				{"forwarded_issuance", principalwire.MetaTokenJti, tc.login.at.JTI},
			} {
				t.Run(ref.name, func(t *testing.T) {
					forwarded := metadata.NewIncomingContext(ctx, metadata.Pairs(
						principalwire.MetaPrincipalType, "user",
						principalwire.MetaPrincipalID, tc.login.ctx.UserID,
						ref.key, ref.value,
					))
					for _, want := range []struct {
						id    domain.ProjectID
						token string
					}{
						{id: tc.first},
						{id: tc.second, token: firstPageToken},
					} {
						getReq := &iamv1.GetProjectRequest{ProjectId: string(want.id)}
						getResult := callForwardedProjectRead(t, forwarded, iamv1.ProjectService_Get_FullMethodName, getReq,
							func(c context.Context, req any) (any, error) {
								return handler.Get(c, req.(*iamv1.GetProjectRequest))
							})
						got := getResult.(*iamv1.Project)
						require.Equal(t, string(want.id), got.GetId())
						require.Equal(t, string(tc.account), got.GetAccountId(), "forwarded Get reports the session's account")

						listReq := &iamv1.ListProjectsRequest{PageSize: 1, PageToken: want.token}
						listResult := callForwardedProjectRead(t, forwarded, iamv1.ProjectService_List_FullMethodName, listReq,
							func(c context.Context, req any) (any, error) {
								return handler.List(c, req.(*iamv1.ListProjectsRequest))
							})
						page := listResult.(*iamv1.ListProjectsResponse)
						require.Len(t, page.GetProjects(), 1)
						require.True(t, proto.Equal(got, page.GetProjects()[0]), "forwarded Get and List agree on project %s", want.id)
						if want.token == "" {
							require.NotEmpty(t, page.GetNextPageToken())
						} else {
							require.Empty(t, page.GetNextPageToken(), "the forwarded session completes the traversal begun by the direct caller")
						}
					}
				})
			}
		})
	}
	t.Run("forwarded_principal", func(t *testing.T) {
		// The current Basic gateway wire carries the verified user and ACR.
		// This exercises the Kaname listener, not the external gateway.
		forwarded := metadata.NewIncomingContext(ctx, metadata.Pairs(
			principalwire.MetaPrincipalType, "user",
			principalwire.MetaPrincipalID, person,
			principalwire.MetaTokenACR, "1",
		))
		result := callForwardedProjectRead(t, forwarded, iamv1.ProjectService_List_FullMethodName,
			&iamv1.ListProjectsRequest{PageSize: 4}, func(c context.Context, req any) (any, error) {
				return handler.List(c, req.(*iamv1.ListProjectsRequest))
			})
		page := result.(*iamv1.ListProjectsResponse)
		require.Len(t, page.GetProjects(), 4)
		require.Empty(t, page.GetNextPageToken())
		for i, id := range []domain.ProjectID{a1, b1, a2, b2} {
			got := callForwardedProjectRead(t, forwarded, iamv1.ProjectService_Get_FullMethodName,
				&iamv1.GetProjectRequest{ProjectId: string(id)}, func(c context.Context, req any) (any, error) {
					return handler.Get(c, req.(*iamv1.GetProjectRequest))
				})
			require.True(t, proto.Equal(got.(*iamv1.Project), page.GetProjects()[i]))
		}
	})
	t.Run("global", func(t *testing.T) {
		session := hsSession(domain.UserID(person), ceremonyPad("prjwd"), time.Now().UTC().Add(-time.Minute))
		session.OperationScope = domain.OperationScope{Global: true}
		hsIssue(t, pg.NewHumanSessionRepo(pool), session)
		ceremony := siblingOf(logins.first.ctx, "prjwd")
		ceremony.SessionID = string(session.ID)
		login := logins.rig.exchangeIn(t, ceremony, 0x4510)
		caller := logins.presented(t, login)

		accounts := []domain.AccountID{logins.a, logins.b}
		token := ""
		for i, ids := range [][2]domain.ProjectID{{a1, b1}, {a2, b2}} {
			page, next, err := list.Execute(caller, project.ListFilter{PageSize: 2, PageToken: token})
			require.NoError(t, err)
			require.Len(t, page, len(ids))
			for j, id := range ids {
				row, err := get.Execute(caller, id)
				require.NoError(t, err)
				require.Equal(t, accounts[j], row.AccountID)
				require.Equal(t, row, page[j])
			}
			if i == 0 {
				require.NotEmpty(t, next)
				renewed := login
				renewed.at = logins.rig.issueIn(t, login.ctx)
				require.NotEqual(t, login.at.JTI, renewed.at.JTI)
				caller = logins.presented(t, renewed)
			}
			token = next
		}
		require.Empty(t, token)
	})
}

func callForwardedProjectRead(t *testing.T, ctx context.Context, method string, req any, handler grpc.UnaryHandler) any {
	t.Helper()
	info := &grpc.UnaryServerInfo{FullMethod: method}
	chain := append(grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders()), edgecredential.Unary())
	for i := len(chain) - 1; i >= 0; i-- {
		interceptor, next := chain[i], handler
		handler = func(c context.Context, req any) (any, error) {
			return interceptor(c, req, info, next)
		}
	}
	result, err := handler(ctx, req)
	require.NoErrorf(t, err, "%s with the forwarded session", method)
	return result
}
