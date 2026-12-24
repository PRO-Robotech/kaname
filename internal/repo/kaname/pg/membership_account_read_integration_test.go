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

	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestMembershipReadsRespectTheIssuedAccount(t *testing.T) {
	pool := hsPool(t)
	ctx := context.Background()
	logins := twoOperationLogins(t, pool)
	person := domain.UserID(logins.first.ctx.UserID)
	require.Equal(t, string(person), logins.second.ctx.UserID)
	subject := "user:" + string(person)
	repo := pg.New(pool, nil)
	viewerBinding := insertAB(t, ctx, repo, domain.AccessBinding{
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(person), RoleID: domain.SystemViewerRoleID,
		ResourceType: "account", ResourceID: string(logins.b),
	})
	grantViewer := func(t *testing.T, account domain.AccountID) {
		t.Helper()
		_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
			VALUES ('account',$1,'viewer',$2)`, string(account), subject)
		require.NoError(t, err)
	}
	grantViewer(t, logins.a)
	grantViewer(t, logins.b)
	var ownerB domain.UserID
	require.NoError(t, pool.QueryRow(ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, logins.b).Scan(&ownerB))
	require.NotEqual(t, person, ownerB, "the caller depends on the viewer grant in B")
	base := time.Now().UTC().Truncate(time.Second)
	mineA := seedMembershipRow(t, ctx, pool, person, logins.a, domain.MembershipStateActive, "", base)
	mineB := seedMembershipRow(t, ctx, pool, person, logins.b, domain.MembershipStateActive, ownerB, base.Add(time.Second))
	neighbourA := seedMembershipRow(t, ctx, pool, ownerB, logins.a, domain.MembershipStateActive, "", base.Add(2*time.Second))
	neighbourB := seedMembershipRow(t, ctx, pool, ownerB, logins.b, domain.MembershipStateActive, "", base.Add(2*time.Second))
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := pg.NewPrimaryAccountDecisions(pool, plans)
	h := membershipapp.NewHandler(
		membershipapp.NewGetMembershipUseCase(primary), membershipapp.NewListMembershipsUseCase(primary),
		membershipapp.NewListMyMembershipsUseCase(repo), nil,
	)

	for _, tc := range []struct {
		name             string
		login            codeScene
		account, other   domain.AccountID
		mine, next, peer domain.MembershipID
	}{
		{"first", logins.first, logins.a, logins.b, mineA, neighbourA, mineB},
		{"second", logins.second, logins.b, logins.a, mineB, neighbourB, mineA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := logins.presented(t, tc.login)
			mine, err := h.ListMine(caller, &iamv1.ListMyMembershipsRequest{PageSize: 1})
			require.NoError(t, err)
			require.Len(t, mine.GetMemberships(), 1)
			require.Empty(t, mine.GetNextPageToken())
			first, err := h.Get(caller, &iamv1.GetMembershipRequest{AccountId: string(tc.account), MembershipId: string(tc.mine)})
			require.NoError(t, err)
			require.Equal(t, string(person), first.GetUserId())
			require.Equal(t, string(tc.account), first.GetAccountId())
			require.True(t, proto.Equal(first, mine.GetMemberships()[0]), "ListMine and Get must return the same membership")

			page, err := h.List(caller, &iamv1.ListMembershipsRequest{AccountId: string(tc.account), PageSize: 1})
			require.NoError(t, err)
			require.Len(t, page.GetMemberships(), 1)
			require.True(t, proto.Equal(first, page.GetMemberships()[0]), "the account list starts with the same membership")
			require.NotEmpty(t, page.GetNextPageToken())

			forwarded := membershipForwardedSession(ctx, tc.login)
			request := &iamv1.ListMembershipsRequest{AccountId: string(tc.account), PageSize: 2, PageToken: page.GetNextPageToken()}
			result := callForwardedProjectRead(t, forwarded, iamv1.MembershipService_List_FullMethodName, request,
				func(c context.Context, req any) (any, error) {
					return h.List(c, req.(*iamv1.ListMembershipsRequest))
				})
			continued := result.(*iamv1.ListMembershipsResponse)
			require.Len(t, continued.GetMemberships(), 1)
			require.Empty(t, continued.GetNextPageToken())
			second, err := h.Get(caller, &iamv1.GetMembershipRequest{AccountId: string(tc.account), MembershipId: string(tc.next)})
			require.NoError(t, err)
			require.True(t, proto.Equal(second, continued.GetMemberships()[0]), "the same session continues through the forwarded entrance")

			_, err = h.Get(caller, &iamv1.GetMembershipRequest{AccountId: string(tc.other), MembershipId: string(tc.peer)})
			require.Equal(t, codes.NotFound, status.Code(err))
			other, err := h.List(caller, &iamv1.ListMembershipsRequest{AccountId: string(tc.other), PageSize: 1})
			require.NoError(t, err)
			require.Empty(t, other.GetMemberships())
			require.Empty(t, other.GetNextPageToken())
		})
	}

	t.Run("global", func(t *testing.T) {
		session := hsSession(person, ceremonyPad("mbrwd"), time.Now().UTC().Add(-time.Minute))
		session.OperationScope = domain.OperationScope{Global: true}
		hsIssue(t, pg.NewHumanSessionRepo(pool), session)
		ceremony := siblingOf(logins.first.ctx, "mbrwd")
		ceremony.SessionID = string(session.ID)
		login := logins.rig.exchangeIn(t, ceremony, 0x4520)
		caller := logins.presented(t, login)

		first, err := h.ListMine(caller, &iamv1.ListMyMembershipsRequest{PageSize: 1})
		require.NoError(t, err)
		require.Len(t, first.GetMemberships(), 1)
		require.Equal(t, string(mineA), first.GetMemberships()[0].GetId())
		require.NotEmpty(t, first.GetNextPageToken())
		request := &iamv1.ListMyMembershipsRequest{PageSize: 2, PageToken: first.GetNextPageToken()}
		result := callForwardedProjectRead(t, membershipForwardedSession(ctx, login), iamv1.MembershipService_ListMine_FullMethodName, request,
			func(c context.Context, req any) (any, error) {
				return h.ListMine(c, req.(*iamv1.ListMyMembershipsRequest))
			})
		second := result.(*iamv1.ListMyMembershipsResponse)
		require.Len(t, second.GetMemberships(), 1)
		require.Equal(t, string(mineB), second.GetMemberships()[0].GetId())
		require.Equal(t, string(ownerB), second.GetMemberships()[0].GetInvitedBy())
		require.Empty(t, second.GetNextPageToken())

		t.Run("resume_changes_continuations", func(t *testing.T) {
			a, b := logins.presented(t, logins.first), logins.presented(t, logins.second)
			listAccount := func(c context.Context, account domain.AccountID, token string) (*iamv1.ListMembershipsResponse, error) {
				return h.List(c, &iamv1.ListMembershipsRequest{AccountId: string(account), PageSize: 1, PageToken: token})
			}
			beforeA, err := listAccount(a, logins.a, "")
			require.NoError(t, err)
			require.NotEmpty(t, beforeA.GetNextPageToken())
			beforeB, err := listAccount(b, logins.b, "")
			require.NoError(t, err)
			require.NotEmpty(t, beforeB.GetNextPageToken())

			// Store successive suspension and restoration revisions on this fixture.
			for _, suspended := range []bool{true, false} {
				tag, err := pool.Exec(ctx, `UPDATE kaname.authority_account_access_state
					SET suspended=$2,revision=revision+1 WHERE account_id=$1 AND suspended<>$2`, logins.a, suspended)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())

				unaffected, err := listAccount(b, logins.b, beforeB.GetNextPageToken())
				require.NoError(t, err, "a transition in A preserves the traversal in B")
				require.Len(t, unaffected.GetMemberships(), 1)
				require.Equal(t, string(neighbourB), unaffected.GetMemberships()[0].GetId())
				require.Empty(t, unaffected.GetNextPageToken())
				if suspended {
					remaining, err := h.ListMine(caller, request)
					require.NoError(t, err, "suspension narrows the current global traversal")
					require.Len(t, remaining.GetMemberships(), 1)
					require.Equal(t, string(mineB), remaining.GetMemberships()[0].GetId())
					require.Empty(t, remaining.GetNextPageToken())
				}
			}

			_, err = listAccount(a, logins.a, beforeA.GetNextPageToken())
			require.Equal(t, codes.InvalidArgument, status.Code(err), "the account list requires a fresh traversal after restoration")
			_, err = h.ListMine(caller, request)
			require.Equal(t, codes.InvalidArgument, status.Code(err), "the restored membership changes the global visibility revision")

			freshA, err := listAccount(a, logins.a, "")
			require.NoError(t, err)
			require.Len(t, freshA.GetMemberships(), 1)
			require.Equal(t, string(mineA), freshA.GetMemberships()[0].GetId())
			freshMine, err := h.ListMine(caller, &iamv1.ListMyMembershipsRequest{PageSize: 2})
			require.NoError(t, err)
			require.Len(t, freshMine.GetMemberships(), 2)
			require.Equal(t, string(mineA), freshMine.GetMemberships()[0].GetId())
			require.Equal(t, string(mineB), freshMine.GetMemberships()[1].GetId())
			require.Empty(t, freshMine.GetNextPageToken())
		})
	})

	t.Run("viewer_revocation", func(t *testing.T) {
		a, b := logins.presented(t, logins.first), logins.presented(t, logins.second)
		getB := &iamv1.GetMembershipRequest{AccountId: string(logins.b), MembershipId: string(mineB)}
		listB := &iamv1.ListMembershipsRequest{AccountId: string(logins.b), PageSize: 2}
		before, err := h.Get(b, getB)
		require.NoError(t, err)
		beforeList, err := h.List(b, listB)
		require.NoError(t, err)
		require.Len(t, beforeList.GetMemberships(), 2)
		require.Empty(t, beforeList.GetNextPageToken())

		// Revoke both ways the fixture granted viewer in B.
		tx, err := pool.Begin(ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		changed, err := tx.Exec(ctx, `UPDATE kaname.access_bindings SET status='REVOKED',revoked_at=clock_timestamp()
			WHERE id=$1 AND status='ACTIVE'`, string(viewerBinding.ID))
		require.NoError(t, err)
		require.EqualValues(t, 1, changed.RowsAffected())
		changed, err = tx.Exec(ctx, `DELETE FROM kaname.relation_fact
			WHERE object_type='account' AND object_id=$1 AND relation='viewer' AND subject=$2`, string(logins.b), subject)
		require.NoError(t, err)
		require.EqualValues(t, 1, changed.RowsAffected())
		require.NoError(t, tx.Commit(ctx))

		allowed, err := primary.Check(ctx, subject, "viewer", "account:"+string(logins.b))
		require.NoError(t, err)
		require.False(t, allowed, "the fixture leaves no viewer in B")
		_, err = h.Get(b, getB)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		_, err = h.List(b, listB)
		require.Equal(t, codes.PermissionDenied, status.Code(err))

		mine, err := h.ListMine(b, &iamv1.ListMyMembershipsRequest{PageSize: 1})
		require.NoError(t, err)
		require.Len(t, mine.GetMemberships(), 1)
		require.True(t, proto.Equal(before, mine.GetMemberships()[0]), "the caller can still list their own membership in B")
		require.Empty(t, mine.GetNextPageToken())

		inA, err := h.Get(a, &iamv1.GetMembershipRequest{AccountId: string(logins.a), MembershipId: string(mineA)})
		require.NoError(t, err)
		require.Equal(t, string(mineA), inA.GetId())
		listA, err := h.List(a, &iamv1.ListMembershipsRequest{AccountId: string(logins.a), PageSize: 2})
		require.NoError(t, err)
		require.Len(t, listA.GetMemberships(), 2)
		require.True(t, proto.Equal(inA, listA.GetMemberships()[0]))

		grantViewer(t, logins.b)
		restored, err := h.Get(b, getB)
		require.NoError(t, err)
		require.True(t, proto.Equal(before, restored))
		restoredList, err := h.List(b, listB)
		require.NoError(t, err)
		require.True(t, proto.Equal(beforeList, restoredList), "restoring viewer in B restores its account list")
	})
}

// Current projections share the same state and revision even when a
// member no longer has tenant rights. The invitation lifecycle is separate.
func TestMembershipReadsExposeOnlyCurrentPairStatus(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	pool := hsPool(t)
	ctx := context.Background()
	logins := operationLoginsWithScope(t, pool, true)
	repo := pg.New(pool, nil)
	user := domain.UserID(logins.first.ctx.UserID)
	a, b := logins.b, logins.a
	global := logins.presented(t, logins.first)
	oldA := logins.presented(t, logins.second)
	// ceremonyScene uses tag length in the synthetic session digest.
	viewer := ceremonyScene(t, ctx, pool, "msv0237").UserID
	admin := globalOperationLogin(t, ctx, pool, pool, viewer, "msv003")
	_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
   VALUES ('account',$1,'viewer',$2),('account',$1,'viewer',$3)`, a, "user:"+viewer, "user:"+string(user))
	require.NoError(t, err)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := pg.NewPrimaryAccountDecisions(pool, plans)
	h := membershipapp.NewHandler(membershipapp.NewGetMembershipUseCase(primary),
		membershipapp.NewListMembershipsUseCase(primary), membershipapp.NewListMyMembershipsUseCase(repo), nil)
	var mid, generation string
	require.NoError(t, pool.QueryRow(ctx, `SELECT membership_id,generation::text FROM kaname_history.membership_instances
   WHERE account_id=$1 AND user_id=$2`, a, user).Scan(&mid, &generation))
	other := seedMembershipRow(t, ctx, pool, user, b, domain.MembershipStateActive, "", time.Now().UTC())
	pendingUser := mustSeedUser(t, ctx, pool, "membership-pending-test")
	pendingID := seedMembershipRow(t, ctx, pool, pendingUser, a, domain.MembershipStatePending, "", time.Now().UTC())
	req := &iamv1.GetMembershipRequest{AccountId: string(a), MembershipId: mid}
	read := func(suspended bool, revision int64) {
		t.Helper()
		current, err := h.Get(admin, req)
		require.NoError(t, err)
		require.Equal(t, iamv1.Membership_ACTIVE, current.GetState())
		require.NotNil(t, current.GetAccess())
		require.Equal(t, suspended, current.GetAccess().GetSuspended())
		require.Equal(t, revision, current.GetAccess().GetRevision())
		require.Equal(t, 2, current.GetAccess().ProtoReflect().Descriptor().Fields().Len(), "no reason, actor, admission, or operation")
		rows, err := h.List(admin, &iamv1.ListMembershipsRequest{AccountId: string(a), PageSize: 100})
		require.NoError(t, err)
		listed := map[string]*iamv1.Membership{}
		for _, m := range rows.GetMemberships() {
			listed[m.GetId()] = m
		}
		require.True(t, proto.Equal(current, listed[mid]))
		require.Equal(t, iamv1.Membership_PENDING, listed[string(pendingID)].GetState())
		require.Nil(t, listed[string(pendingID)].GetAccess())
		own, err := h.ListMine(global, &iamv1.ListMyMembershipsRequest{PageSize: 100})
		require.NoError(t, err)
		mine := map[string]*iamv1.Membership{}
		for _, m := range own.GetMemberships() {
			mine[m.GetId()] = m
		}
		require.True(t, proto.Equal(current, mine[mid]))
		require.NotContains(t, mine, string(pendingID))
		require.NotNil(t, mine[string(other)].GetAccess())
		require.False(t, mine[string(other)].GetAccess().GetSuspended())
		require.Zero(t, mine[string(other)].GetAccess().GetRevision())
	}
	change := func(tag string, before int, paused bool) {
		t.Helper()
		var id string
		require.NoError(t, pool.QueryRow(ctx, `SELECT kaname_history.record_membership_access(
      $1,sha256(convert_to($2,'UTF8')),$2,$3,$4,$5,$6::uuid,$7,$8,
      CASE WHEN $8 THEN 'ABUSE' ELSE 'ABUSE_RESOLVED' END)`,
			viewer, tag, mid, a, user, generation, before, paused).Scan(&id))
		require.Equal(t, tag, id)
	}
	read(false, 0)
	change("pause", 0, true)
	read(true, 1)
	stale := func() {
		t.Helper()
		rows, err := h.ListMine(oldA, &iamv1.ListMyMembershipsRequest{})
		require.Equal(t, codes.Unauthenticated, status.Code(err))
		require.Nil(t, rows)
	}
	stale()
	change("resume", 1, false)
	read(false, 2)
	stale()
	change("pause-again", 2, true)
	_, err = pool.Exec(ctx, "DELETE FROM kaname.memberships WHERE id=$1", mid)
	require.NoError(t, err)
	again := seedMembershipRow(t, ctx, pool, user, a, domain.MembershipStateActive, "", time.Now().UTC())
	require.Equal(t, mid, string(again))
	read(true, 3)
	stale()
}
