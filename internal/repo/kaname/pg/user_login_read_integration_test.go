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

	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestUserReadsRespectTheIssuedAccount(t *testing.T) {
	pool := hsPool(t)
	ctx := context.Background()
	logins := twoOperationLogins(t, pool)
	person := domain.UserID(logins.first.ctx.UserID)
	require.Equal(t, string(person), logins.second.ctx.UserID)
	var ownerB domain.UserID
	require.NoError(t, pool.QueryRow(ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", logins.b).Scan(&ownerB))
	peerA := lmPeople(t, pool, "prfa", 1)[0]
	now := time.Now().UTC()
	mineA := seedMembershipRow(t, ctx, pool, person, logins.a, domain.MembershipStateActive, "", now)
	mineB := seedMembershipRow(t, ctx, pool, person, logins.b, domain.MembershipStateActive, ownerB, now)
	memberA := seedMembershipRow(t, ctx, pool, peerA, logins.a, domain.MembershipStateActive, person, now)
	memberB := seedMembershipRow(t, ctx, pool, ownerB, logins.b, domain.MembershipStateActive, "", now)
	_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
		VALUES ('account',$1,'owner',$4),
		('iam_user',$2,'v_get',$4),('iam_user',$3,'v_get',$4) ON CONFLICT DO NOTHING`,
		logins.a, peerA, ownerB, "user:"+string(person))
	require.NoError(t, err)
	repo := pg.New(pool, nil)
	// B belongs to a different person. Use a current account administrator
	// binding there so that both profiles are visible under ordinary grants.
	sevenCRUDSystemRelation(t, protocolRig{ctx: ctx, admin: pool}, string(person), "account", string(logins.b), "admin")
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	h := userapp.NewHandler(
		userapp.NewGetUserUseCase(views).WithRelationStore(unusedPageRelations{t}),
		userapp.NewListUsersUseCase(views).WithRelationStore(unusedPageRelations{t}), nil, nil, nil, nil, nil,
	).WithGetByMembership(userapp.NewGetUserByMembershipUseCase(views).WithRelationStore(unusedPageRelations{t}))
	checkProfile := func(t *testing.T, u *iamv1.User) {
		t.Helper()
		require.NotEmpty(t, u.GetEmail())
		require.NotEmpty(t, u.GetDisplayName())
		require.NotNil(t, u.GetCreatedAt())
		require.Empty(t, u.GetInvitedBy())
		require.Empty(t, u.GetExternalId())
		require.Empty(t, u.GetLabels())
		require.Empty(t, u.GetAccessLabels())
	}

	for _, tc := range []struct {
		name                  string
		login                 codeScene
		account, other        domain.AccountID
		peer                  domain.UserID
		mine, member, sibling domain.MembershipID
	}{
		{"first", logins.first, logins.a, logins.b, peerA, mineA, memberA, mineB},
		{"second", logins.second, logins.b, logins.a, ownerB, mineB, memberB, mineA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := logins.presented(t, tc.login)
			self, err := h.Get(caller, &iamv1.GetUserRequest{UserId: string(person)})
			require.NoError(t, err)
			checkProfile(t, self)
			own, err := h.GetByMembership(caller, &iamv1.GetUserByMembershipRequest{MembershipId: string(tc.mine)})
			require.NoError(t, err)
			require.True(t, proto.Equal(self, own))
			_, err = h.GetByMembership(caller, &iamv1.GetUserByMembershipRequest{MembershipId: string(tc.sibling)})
			require.Equal(t, codes.NotFound, status.Code(err))
			_, err = h.Get(caller, &iamv1.GetUserRequest{UserId: string(tc.peer)})
			require.Equal(t, codes.NotFound, status.Code(err))
			peer, err := h.GetByMembership(caller, &iamv1.GetUserByMembershipRequest{MembershipId: string(tc.member)})
			require.NoError(t, err)
			require.Equal(t, string(tc.peer), peer.GetId())
			checkProfile(t, peer)
			first, err := h.List(caller, &iamv1.ListUsersRequest{PageSize: 1})
			require.NoError(t, err)
			require.Len(t, first.GetUsers(), 1)
			require.NotEmpty(t, first.GetNextPageToken())
			req := &iamv1.ListUsersRequest{PageToken: first.GetNextPageToken(), PageSize: 2}
			result := callForwardedProjectRead(t, membershipForwardedSession(ctx, tc.login), iamv1.UserService_List_FullMethodName, req,
				func(c context.Context, req any) (any, error) { return h.List(c, req.(*iamv1.ListUsersRequest)) })
			last := result.(*iamv1.ListUsersResponse)
			require.Len(t, last.GetUsers(), 1)
			require.Empty(t, last.GetNextPageToken())
			rows := []*iamv1.User{first.GetUsers()[0], last.GetUsers()[0]}
			explicit, err := h.List(caller, &iamv1.ListUsersRequest{AccountId: string(tc.account)})
			require.NoError(t, err)
			require.Len(t, explicit.GetUsers(), 2)
			require.ElementsMatch(t, []string{string(person), string(tc.peer)}, []string{rows[0].GetId(), rows[1].GetId()})
			for i, row := range rows {
				require.True(t, proto.Equal(row, explicit.GetUsers()[i]))
				require.True(t, proto.Equal(row, self) || proto.Equal(row, peer))
			}
			req.AccountId = string(tc.account)
			_, err = h.List(caller, req)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			empty, err := h.List(caller, &iamv1.ListUsersRequest{AccountId: string(tc.other)})
			require.NoError(t, err)
			require.Empty(t, empty.GetUsers())
			require.Empty(t, empty.GetNextPageToken())
			_, err = h.List(caller, &iamv1.ListUsersRequest{Filter: `external_id="test"`})
			require.Equal(t, codes.InvalidArgument, status.Code(err))
		})
	}
	t.Run("global", func(t *testing.T) {
		session := hsSession(person, ceremonyPad("prfwd"), now.Add(-time.Minute))
		session.OperationScope = domain.OperationScope{Global: true}
		hsIssue(t, pg.NewHumanSessionRepo(pool), session)
		ceremony := siblingOf(logins.first.ctx, "prfwd")
		ceremony.SessionID = string(session.ID)
		caller := logins.presented(t, logins.rig.exchangeIn(t, ceremony, 0x4593))
		for _, id := range []domain.UserID{person, peerA, ownerB} {
			row, err := h.Get(caller, &iamv1.GetUserRequest{UserId: string(id)})
			require.NoError(t, err)
			require.NotEmpty(t, row.GetExternalId())
		}
		global, err := h.List(caller, &iamv1.ListUsersRequest{})
		require.NoError(t, err)
		require.Len(t, global.GetUsers(), 3)
		for _, row := range global.GetUsers() {
			require.NotEmpty(t, row.GetExternalId())
		}
		for _, account := range []domain.AccountID{logins.a, logins.b} {
			profiles, err := h.List(caller, &iamv1.ListUsersRequest{AccountId: string(account)})
			require.NoError(t, err)
			require.Len(t, profiles.GetUsers(), 2)
			for _, row := range profiles.GetUsers() {
				checkProfile(t, row)
			}
		}
	})
}
