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

	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestGroupMemberReadsRespectTheIssuedAccount(t *testing.T) {
	pool := hsPool(t)
	ctx := context.Background()
	logins := twoOperationLogins(t, pool)
	person := logins.first.ctx.UserID
	require.Equal(t, person, logins.second.ctx.UserID)
	var ownerB string
	require.NoError(t, pool.QueryRow(ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, string(logins.b)).Scan(&ownerB))
	seedMembership(t, ctx, pool, domain.UserID(ownerB), logins.a, "ACTIVE")

	repo := pg.New(pool, nil)
	a := seedGroup(t, ctx, repo, logins.a, "roster-a")
	aNeighbour := seedGroup(t, ctx, repo, logins.a, "roster-a-neighbour")
	b := seedGroup(t, ctx, repo, logins.b, "roster-b")
	memberIDs := map[domain.GroupID][]string{
		a.ID:          {person, ownerB},
		aNeighbour.ID: {ownerB, person},
		b.ID:          {ownerB, person},
	}
	for _, g := range []domain.Group{a, aNeighbour, b} {
		_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
			VALUES ('iam_group',$1,'v_list',$2)`, string(g.ID), "user:"+person)
		require.NoError(t, err)
		for i, id := range memberIDs[g.ID] {
			_, err := pool.Exec(ctx, `INSERT INTO kaname.group_members(group_id,member_type,member_id,added_at)
				VALUES ($1,'user',$2,$3)`, string(g.ID), id, time.Date(2026, 1, 2, 3, 4, i, 0, time.UTC))
			require.NoError(t, err)
		}
	}
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	list := groupapp.NewListMembersUseCase(views).WithRelationStore(unusedPageRelations{t})
	h := groupapp.NewHandler(nil, nil, nil, nil, nil, nil, nil, list)
	request := func(g domain.Group, size int64, token string) *iamv1.ListGroupMembersRequest {
		return &iamv1.ListGroupMembersRequest{GroupId: string(g.ID), PageSize: size, PageToken: token}
	}
	checkMembers := func(t *testing.T, page *iamv1.ListGroupMembersResponse, want ...string) {
		t.Helper()
		var got []string
		for _, m := range page.GetMembers() {
			require.Equal(t, "user", m.GetMemberType())
			got = append(got, m.GetMemberId())
		}
		require.Equal(t, want, got)
	}

	for _, tc := range []struct {
		name         string
		login        codeScene
		own, sibling domain.Group
	}{
		{"first", logins.first, a, b},
		{"second", logins.second, b, a},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := logins.presented(t, tc.login)
			want := memberIDs[tc.own.ID]
			first, err := h.ListMembers(caller, request(tc.own, 1, ""))
			require.NoError(t, err)
			checkMembers(t, first, want[0])
			require.NotEmpty(t, first.GetNextPageToken())

			call := request(tc.own, 2, first.GetNextPageToken())
			result := callForwardedProjectRead(t, membershipForwardedSession(ctx, tc.login), iamv1.GroupService_ListMembers_FullMethodName, call,
				func(c context.Context, req any) (any, error) {
					return h.ListMembers(c, req.(*iamv1.ListGroupMembersRequest))
				})
			last := result.(*iamv1.ListGroupMembersResponse)
			checkMembers(t, last, want[1])
			require.Empty(t, last.GetNextPageToken())

			_, err = h.ListMembers(caller, request(tc.sibling, 1, ""))
			require.Equal(t, codes.NotFound, status.Code(err))
			require.Equal(t, "Group "+string(tc.sibling.ID)+" not found", status.Convert(err).Message())
		})
	}

	t.Run("global", func(t *testing.T) {
		session := hsSession(domain.UserID(person), ceremonyPad("gmrwd"), time.Now().UTC().Add(-time.Minute))
		session.OperationScope = domain.OperationScope{Global: true}
		hsIssue(t, pg.NewHumanSessionRepo(pool), session)
		ceremony := siblingOf(logins.first.ctx, "gmrwd")
		ceremony.SessionID = string(session.ID)
		login := logins.rig.exchangeIn(t, ceremony, 0x45A0)
		caller := logins.presented(t, login)
		for _, g := range []domain.Group{a, aNeighbour, b} {
			page, err := h.ListMembers(caller, request(g, 2, ""))
			require.NoError(t, err)
			checkMembers(t, page, memberIDs[g.ID]...)
			require.Empty(t, page.GetNextPageToken())
		}
		first, err := h.ListMembers(caller, request(a, 1, ""))
		require.NoError(t, err)
		require.NotEmpty(t, first.GetNextPageToken())
		_, err = h.ListMembers(caller, request(aNeighbour, 1, first.GetNextPageToken()))
		require.Equal(t, codes.InvalidArgument, status.Code(err), "the continuation belongs to the group it was issued for")
		_, err = h.ListMembers(logins.presented(t, logins.first), request(a, 1, first.GetNextPageToken()))
		require.Equal(t, codes.InvalidArgument, status.Code(err), "the continuation belongs to the login it was issued for")
	})
}
