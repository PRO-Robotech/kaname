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
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestWhoAmIUsesOneLoginAndRoleProjection(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool := hsPool(t)
	l := twoOperationLogins(t, pool)
	user := l.first.ctx.UserID
	repo := pg.New(pool, nil)
	insertAB(t, ctx, repo, domain.AccessBinding{SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(user), RoleID: domain.SystemViewerRoleID, ResourceType: "account", ResourceID: string(l.b)})
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	uc := authorizeapp.NewWhoAmIUseCase(views, unusedPageRelations{t})
	handler := authorizeapp.NewHandler(nil, uc)
	_, err = pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES ('cluster',$1,'viewer',$2),('cluster',$1,'system_admin',$2)`, domain.ClusterSingletonID, "user:"+user)
	require.NoError(t, err)
	global := hsSession(domain.UserID(user), ceremonyPad("whadm"), time.Now().UTC().Add(-time.Minute))
	global.OperationScope = domain.OperationScope{Global: true}
	hsIssue(t, pg.NewHumanSessionRepo(pool), global)
	ceremony := siblingOf(l.first.ctx, "whadm")
	ceremony.SessionID = string(global.ID)
	wide := l.rig.exchangeIn(t, ceremony, 0x4610)

	direct := func(login codeScene) *iamv1.WhoAmIResponse {
		t.Helper()
		res, err := handler.WhoAmI(l.presented(t, login), &iamv1.WhoAmIRequest{})
		require.NoError(t, err)
		return res
	}
	check := func(t *testing.T, res *iamv1.WhoAmIResponse, expected ...domain.AccountID) {
		t.Helper()
		require.Equal(t, "user:"+user, res.GetSubject())
		require.Equal(t, user, res.GetUserId())
		require.Len(t, res.GetAccounts(), len(expected))
		ids := make([]domain.AccountID, 0, len(expected))
		for _, account := range res.GetAccounts() {
			id := domain.AccountID(account.GetAccountId())
			ids = append(ids, id)
			require.NotEmpty(t, account.GetAccountName())
			if id == l.a {
				require.Contains(t, account.GetRoles(), "owner")
			} else {
				require.Equal(t, []string{"viewer"}, account.GetRoles())
			}
		}
		require.ElementsMatch(t, expected, ids)
	}
	for _, tc := range []struct {
		name     string
		login    codeScene
		accounts []domain.AccountID
	}{
		{"account_a", l.first, []domain.AccountID{l.a}},
		{"account_b", l.second, []domain.AccountID{l.b}},
		{"global", wide, []domain.AccountID{l.a, l.b}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response, err := handler.WhoAmI(l.presented(t, tc.login), &iamv1.WhoAmIRequest{})
			require.NoError(t, err)
			check(t, response, tc.accounts...)
			require.Equal(t, tc.name == "global", response.GetSystemAdmin())
			require.True(t, response.GetClusterViewer())
			for _, ref := range []struct{ key, value string }{
				{edgecredential.MetaSessionID, tc.login.ctx.SessionID},
				{principalwire.MetaTokenJti, tc.login.at.JTI},
			} {
				incoming := metadata.NewIncomingContext(ctx, metadata.Pairs(principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, user, ref.key, ref.value))
				result := callForwardedProjectRead(t, incoming, iamv1.AuthorizeService_WhoAmI_FullMethodName, &iamv1.WhoAmIRequest{}, func(c context.Context, req any) (any, error) {
					return handler.WhoAmI(c, req.(*iamv1.WhoAmIRequest))
				})
				forwarded := result.(*iamv1.WhoAmIResponse)
				check(t, forwarded, tc.accounts...)
				require.Equal(t, response.GetSystemAdmin(), forwarded.GetSystemAdmin())
				require.Equal(t, response.GetClusterViewer(), forwarded.GetClusterViewer())
				require.Equal(t, response.GetEmail(), forwarded.GetEmail())
				require.Equal(t, response.GetDisplayName(), forwarded.GetDisplayName())
			}
		})
	}
	const setState = `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1
 WHERE account_id=$1 AND suspended<>$2`
	for _, suspended := range []bool{true, false} {
		tag, err := pool.Exec(ctx, setState, l.a, suspended)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		check(t, direct(l.second), l.b)
		if suspended {
			check(t, direct(wide), l.b)
			check(t, direct(l.first))
		} else {
			check(t, direct(wide), l.a, l.b)
			check(t, direct(l.first), l.a)
		}
	}
	t.Run("revocation-between-presentation-and-snapshot", func(t *testing.T) {
		presented := l.presented(t, l.first)
		_, err := l.rig.ceremony.RevokeFamily(ctx, l.first.ctx.FamilyID, domain.FamilyRevocationReasons()[0])
		require.NoError(t, err)
		response, err := handler.WhoAmI(presented, &iamv1.WhoAmIRequest{})
		require.Nil(t, response)
		require.Equal(t, codes.Unauthenticated, status.Code(err))
		require.Equal(t, presentedcred.RefusalMessage, status.Convert(err).Message())
		check(t, direct(l.second), l.b)
	})
}
