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
	"google.golang.org/protobuf/proto"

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

func TestWhoAmIKeepsIndependentAccountsDuringMembershipPause(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool := hsPool(t)
	logins := operationLoginsWithScope(t, pool, true)
	repo := pg.New(pool, nil)
	person := domain.UserID(logins.first.ctx.UserID)
	accountA, accountB := logins.b, logins.a
	var ownerA, membershipID, generation string
	require.NoError(t, pool.QueryRow(ctx, `SELECT a.owner_user_id,i.membership_id,i.generation::text
		FROM kaname.accounts a JOIN kaname_history.membership_instances i ON i.account_id=a.id
		WHERE a.id=$1 AND i.user_id=$2`, accountA, person).Scan(&ownerA, &membershipID, &generation))
	standalone := seedAccount(t, ctx, repo, "whoami-standalone-grant", domain.UserID(ownerA)).ID
	for _, id := range []domain.AccountID{accountA, standalone} {
		insertAB(t, ctx, repo, domain.AccessBinding{
			SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(person),
			RoleID: domain.SystemViewerRoleID, ResourceType: "account", ResourceID: string(id),
		})
	}
	var standaloneMember bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM kaname.memberships WHERE account_id=$1 AND user_id=$2)`,
		standalone, person).Scan(&standaloneMember))
	require.False(t, standaloneMember, "the standalone grant has no membership")
	_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
		VALUES ('cluster',$1,'viewer',$2),('cluster',$1,'system_admin',$2)`,
		domain.ClusterSingletonID, "user:"+string(person))
	require.NoError(t, err)

	issue := func(account domain.AccountID, tag string, digest int) codeScene {
		t.Helper()
		session := hsSession(person, ceremonyPad(tag), time.Now().UTC().Add(-time.Minute))
		session.OperationScope = domain.OperationScope{AccountID: account}
		hsIssue(t, pg.NewHumanSessionRepo(pool), session)
		ceremony := siblingOf(logins.first.ctx, tag)
		ceremony.SessionID = string(session.ID)
		return logins.rig.exchangeIn(t, ceremony, digest)
	}
	global, oldA := logins.first, logins.second
	currentB := issue(accountB, "whmb", 0x4620)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	handler := authorizeapp.NewHandler(nil, authorizeapp.NewWhoAmIUseCase(views, unusedPageRelations{t}))
	request := &iamv1.WhoAmIRequest{}

	type readResult struct {
		response *iamv1.WhoAmIResponse
		err      error
	}
	read := func(login codeScene, wantCode codes.Code, wantAdmin bool, expected ...domain.AccountID) {
		t.Helper()
		direct, err := handler.WhoAmI(logins.presented(t, login), request)
		require.Equal(t, wantCode, status.Code(err), "presented session %s: %v", login.ctx.SessionID, err)
		if wantCode == codes.OK {
			require.Equal(t, "user:"+string(person), direct.GetSubject())
			require.Equal(t, string(person), direct.GetUserId())
			require.Equal(t, wantAdmin, direct.GetSystemAdmin())
			require.True(t, direct.GetClusterViewer())
			ids := make([]domain.AccountID, 0, len(direct.GetAccounts()))
			for _, account := range direct.GetAccounts() {
				id := domain.AccountID(account.GetAccountId())
				ids = append(ids, id)
				require.NotEmpty(t, account.GetAccountName())
				if id == accountB {
					require.Contains(t, account.GetRoles(), "owner")
				} else {
					require.Equal(t, []string{"viewer"}, account.GetRoles(), "roles for %s", id)
				}
			}
			require.ElementsMatch(t, expected, ids)
		} else {
			require.Nil(t, direct)
		}
		for _, ref := range []struct{ key, value string }{
			{edgecredential.MetaSessionID, login.ctx.SessionID},
			{principalwire.MetaTokenJti, login.at.JTI},
		} {
			incoming := metadata.NewIncomingContext(ctx, metadata.Pairs(
				principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, string(person), ref.key, ref.value))
			got := callForwardedProjectRead(t, incoming, iamv1.AuthorizeService_WhoAmI_FullMethodName, request,
				func(c context.Context, req any) (any, error) {
					response, err := handler.WhoAmI(c, req.(*iamv1.WhoAmIRequest))
					return readResult{response: response, err: err}, nil
				}).(readResult)
			require.Equal(t, wantCode, status.Code(got.err), "forwarded %s for %s: %v", ref.key, login.ctx.SessionID, got.err)
			if wantCode != codes.OK {
				require.Nil(t, got.response)
				continue
			}
			want := proto.CloneOf(direct)
			want.CheckedAt, got.response.CheckedAt = nil, nil
			require.True(t, proto.Equal(want, got.response), "forwarded %s projection for %s: %v", ref.key, login.ctx.SessionID, got.response)
		}
	}
	change := func(pause bool, revision int, op string) {
		t.Helper()
		var applied string
		require.NoError(t, pool.QueryRow(ctx, `SELECT kaname_history.record_membership_access(
			$1,sha256(convert_to($2,'UTF8')),$2,$3,$4,$5,$6::uuid,$7,$8,
			CASE WHEN $8 THEN 'ABUSE' ELSE 'ABUSE_RESOLVED' END)`,
			ownerA, op, membershipID, accountA, person, generation, revision, pause).Scan(&applied))
		require.Equal(t, op, applied)
	}

	read(global, codes.OK, true, accountA, accountB, standalone)
	read(oldA, codes.OK, false, accountA)
	read(currentB, codes.OK, false, accountB)

	change(true, 0, "whoami-membership-pause")
	read(global, codes.OK, true, accountB, standalone)
	read(oldA, codes.Unauthenticated, false)
	read(currentB, codes.OK, false, accountB)

	change(false, 1, "whoami-membership-resume")
	read(global, codes.OK, true, accountA, accountB, standalone)
	read(oldA, codes.Unauthenticated, false)
	read(issue(accountA, "whma", 0x4630), codes.OK, false, accountA)
	read(currentB, codes.OK, false, accountB)
}
