// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/corelib/principalwire"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/account"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestAccountReadsRespectTheIssuedAccount(t *testing.T) {
	pool := hsPool(t)
	ctx := context.Background()
	logins := twoOperationLogins(t, pool)
	person := logins.first.ctx.UserID
	require.Equal(t, person, logins.second.ctx.UserID)
	repo := pg.New(pool, nil)
	insertAB(t, ctx, repo, domain.AccessBinding{
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(person), RoleID: domain.SystemViewerRoleID,
		ResourceType: "account", ResourceID: string(logins.b),
	})
	_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
		VALUES ('account',$1,'v_get',$3),('account',$2,'v_get',$3)`, string(logins.a), string(logins.b), "user:"+person)
	require.NoError(t, err)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	h := accountapp.NewHandler(nil, nil, nil,
		accountapp.NewGetAccountUseCase(views).WithRelationStore(unusedPageRelations{t}),
		accountapp.NewListAccountsUseCase(views).WithRelationStore(unusedPageRelations{t}),
	)
	forwarded := func(login codeScene) context.Context {
		return metadata.NewIncomingContext(ctx, metadata.Pairs(
			principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, login.ctx.UserID,
			edgecredential.MetaSessionID, login.ctx.SessionID,
		))
	}
	forwardedList := func(t *testing.T, login codeScene, req *iamv1.ListAccountsRequest) *iamv1.ListAccountsResponse {
		t.Helper()
		result := callForwardedProjectRead(t, forwarded(login), iamv1.AccountService_List_FullMethodName, req,
			func(c context.Context, req any) (any, error) {
				return h.List(c, req.(*iamv1.ListAccountsRequest))
			})
		return result.(*iamv1.ListAccountsResponse)
	}

	for _, tc := range []struct {
		name         string
		login        codeScene
		own, sibling domain.AccountID
	}{
		{"first", logins.first, logins.a, logins.b},
		{"second", logins.second, logins.b, logins.a},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := logins.presented(t, tc.login)
			get := &iamv1.GetAccountRequest{AccountId: string(tc.own)}
			row, err := h.Get(caller, get)
			require.NoError(t, err)
			require.Equal(t, string(tc.own), row.GetId())
			require.NotEmpty(t, row.GetOwnerUserId())
			require.Equal(t, tc.own == logins.a, row.GetOwnerUserId() == person)

			request := &iamv1.ListAccountsRequest{PageSize: 1}
			page, err := h.List(caller, request)
			require.NoError(t, err)
			require.Len(t, page.GetAccounts(), 1)
			require.True(t, proto.Equal(row, page.GetAccounts()[0]))
			require.Empty(t, page.GetNextPageToken())
			require.True(t, proto.Equal(page, forwardedList(t, tc.login, request)))
			result := callForwardedProjectRead(t, forwarded(tc.login), iamv1.AccountService_Get_FullMethodName, get,
				func(c context.Context, req any) (any, error) {
					return h.Get(c, req.(*iamv1.GetAccountRequest))
				})
			require.True(t, proto.Equal(row, result.(*iamv1.Account)))

			_, err = h.Get(caller, &iamv1.GetAccountRequest{AccountId: string(tc.sibling)})
			require.Equal(t, codes.NotFound, status.Code(err))
		})
	}

	t.Run("global", func(t *testing.T) {
		session := hsSession(domain.UserID(person), ceremonyPad("accwd"), time.Now().UTC().Add(-time.Minute))
		session.OperationScope = domain.OperationScope{Global: true}
		hsIssue(t, pg.NewHumanSessionRepo(pool), session)
		ceremony := siblingOf(logins.first.ctx, "accwd")
		ceremony.SessionID = string(session.ID)
		login := logins.rig.exchangeIn(t, ceremony, 0x4590)
		caller := logins.presented(t, login)

		first, err := h.List(caller, &iamv1.ListAccountsRequest{PageSize: 1})
		require.NoError(t, err)
		require.Len(t, first.GetAccounts(), 1)
		require.NotEmpty(t, first.GetNextPageToken())
		request := &iamv1.ListAccountsRequest{PageSize: 2, PageToken: first.GetNextPageToken()}
		last := forwardedList(t, login, request)
		require.Len(t, last.GetAccounts(), 1)
		require.Empty(t, last.GetNextPageToken())
		rows := []*iamv1.Account{first.GetAccounts()[0], last.GetAccounts()[0]}
		require.ElementsMatch(t, []string{string(logins.a), string(logins.b)}, []string{rows[0].GetId(), rows[1].GetId()})
		for _, row := range rows {
			read, err := h.Get(caller, &iamv1.GetAccountRequest{AccountId: row.GetId()})
			require.NoError(t, err)
			require.True(t, proto.Equal(read, row), "global Get and List agree on %s", row.GetId())
		}
		_, err = h.List(logins.presented(t, logins.first), request)
		require.Equal(t, codes.InvalidArgument, status.Code(err), "the global cursor belongs to the global login")

		selected, err := h.Get(caller, &iamv1.GetAccountRequest{AccountId: string(logins.b)})
		require.NoError(t, err)
		filter := &iamv1.ListAccountsRequest{PageSize: 1, Filter: fmt.Sprintf("name=%q", selected.GetName())}
		page, err := h.List(logins.presented(t, logins.second), filter)
		require.NoError(t, err)
		require.Len(t, page.GetAccounts(), 1)
		require.True(t, proto.Equal(selected, page.GetAccounts()[0]))
		page, err = h.List(logins.presented(t, logins.first), filter)
		require.NoError(t, err)
		require.Empty(t, page.GetAccounts(), "the name filter remains inside the issued account")
		require.Empty(t, page.GetNextPageToken())
	})

	t.Run("candidate_intersection", func(t *testing.T) {
		rd, err := repo.Reader(ctx)
		require.NoError(t, err)
		defer func() { _ = rd.Rollback(ctx) }()
		filtered, next, err := rd.Accounts().List(ctx, account.ListFilter{
			EffectiveAccountID: logins.a, PageSize: 1,
			Candidates: &visibility.PageScope{ObjectIDs: []string{string(logins.b)}},
		})
		require.NoError(t, err)
		require.Empty(t, filtered, "the effective account intersects the candidate set")
		require.Empty(t, next)
	})
}
