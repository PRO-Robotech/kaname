// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/activewayin"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type profileListScan struct{ rows, batches int }

func (s *profileListScan) ObserveListScan(_ context.Context, _ string, rows, batches int) {
	s.rows, s.batches = rows, batches
}

func TestMembershipProfileList(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	a, b := domain.AccountID(r.a), domain.AccountID(r.b)
	inviterA := domain.UserID(bindingPublicOwner(t, r))
	var inviterB domain.UserID
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", b).Scan(&inviterB))
	require.NotEqual(t, inviterA, inviterB)
	reader := seedMemberUser(t, r.ctx, r.admin, r.a, "s31-reader")
	_, err := r.admin.Exec(r.ctx, "UPDATE kaname.users SET email_verified_at=now() WHERE id=$1", reader)
	require.NoError(t, err)
	seedMembership(t, r.ctx, r.admin, domain.UserID(reader), a, "ACTIVE")

	type profileSeed struct {
		profile    *iamv1.User
		memberA    domain.MembershipID
		memberB    domain.MembershipID
		externalID string
		allowed    bool
	}
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	const matchingLabel = "allowed"
	var records []profileSeed
	tx := mustBeginTx(t, r.ctx, r.admin)
	lifecycleRollback(t, tx)
	for i, allowed := range []bool{false, false, true, false, true, true} {
		uid := ids.NewID(domain.PrefixUser)
		label := "hidden"
		if allowed {
			label = matchingLabel
		}
		invite := iamv1.User_ACTIVE
		inviteState := "ACTIVE"
		external := fmt.Sprintf("s31-ext-%d", i)
		if i == 5 {
			invite, inviteState, external = iamv1.User_PENDING, "PENDING", ""
		}
		profile := &iamv1.User{
			Id: uid, Email: fmt.Sprintf("s31-page-%d@example.com", i), DisplayName: fmt.Sprintf("Member %d", i),
			InviteStatus: invite, CreatedAt: timestamppb.New(base.Add(time.Duration(i) * time.Second)),
		}
		// These identities first belonged to B and carry B's inviter. The
		// selector grant will authorize through A, with its own membership row.
		_, err := tx.Exec(r.ctx, `INSERT INTO kaname.users
 (id,account_id,external_id,email,display_name,invited_by,invite_status,email_verified_at,created_at,labels)
 VALUES ($1,$2,$3,$4,$5,$6,$7,now(),$8,jsonb_build_object('profile_lane',$9::text))`,
			uid, b, external, profile.Email, profile.DisplayName, inviterB, inviteState, profile.CreatedAt.AsTime(), label)
		require.NoError(t, err)
		records = append(records, profileSeed{profile: profile, externalID: external, allowed: allowed})
	}
	activewayin.Seed(t, r.ctx, tx)
	require.NoError(t, tx.Commit(r.ctx))
	var visible []profileSeed
	for i := range records {
		record := &records[i]
		uid := domain.UserID(record.profile.GetId())
		state := domain.MembershipState(record.profile.GetInviteStatus().String())
		record.memberA = seedMembershipRow(t, r.ctx, r.admin, uid, a, state, inviterA, base)
		record.memberB = seedMembershipRow(t, r.ctx, r.admin, uid, b, state, inviterB, base)
		require.NotEqual(t, record.memberA, record.memberB)
		// Independent global visibility lets the same caller inspect original
		// identity fields and proves that a globally readable row can be hidden in A.
		_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES ('iam_user',$1,'v_get',$2)`, uid, "user:"+reader)
		require.NoError(t, err)
		if record.allowed {
			visible = append(visible, *record)
		}
	}
	// Seed existing protected metadata as the test database owner. The guards
	// are active again before commit and before the runtime reader opens.
	seed := mustBeginTx(t, r.ctx, r.admin)
	lifecycleRollback(t, seed)
	_, err = seed.Exec(r.ctx, `ALTER TABLE kaname.users DISABLE TRIGGER access_labels_immutable;
 ALTER TABLE kaname.users DISABLE TRIGGER access_labels_000_commit_freshness`)
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, `UPDATE kaname.users SET access_labels='{"classification":"internal"}'::jsonb WHERE id=$1`, visible[0].profile.GetId())
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, `SET CONSTRAINTS ALL IMMEDIATE;
 ALTER TABLE kaname.users ENABLE TRIGGER access_labels_immutable;
 ALTER TABLE kaname.users ENABLE TRIGGER access_labels_000_commit_freshness`)
	require.NoError(t, err)
	require.NoError(t, seed.Commit(r.ctx))
	groupLifecycleBinding(t, r, r.a, reader, "membership_profile_list_selector", domain.Rule{
		Module: "iam", Resources: []string{"user"}, Verbs: []string{"get"},
		MatchLabels: map[string]string{"profile_lane": matchingLabel},
	})
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	repo := kanamepg.NewPrimaryAccountDecisions(r.runtime, plans).PublicViews(r.repo)
	fullContractActivate(t, r)
	_, err = owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	publication, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(r.ctx)
	require.NoError(t, err)
	pinned, err := authzsnapshot.WithContext(r.ctx, &publication)
	require.NoError(t, err)
	ctx := operations.WithPrincipal(pinned, operations.Principal{Type: "user", ID: reader})
	recorder := &profileListScan{}
	probe := unusedPageRelations{t}
	list := userapp.NewListUsersUseCase(repo).WithRelationStore(probe).WithListScanRecorder(recorder)
	point := userapp.NewGetUserByMembershipUseCase(repo).WithRelationStore(probe)
	h := userapp.NewHandler(nil, list, nil, nil, nil, nil, nil, nil).WithGetByMembership(point)

	scoped := &iamv1.ListUsersRequest{AccountId: r.a, PageSize: 1, Filter: `search="s31-page-"`}
	for i, record := range visible {
		page, err := h.List(ctx, scoped)
		require.NoError(t, err)
		require.Len(t, page.GetUsers(), 1)
		assert.True(t, proto.Equal(record.profile, page.GetUsers()[0]), "page item %d: %v", i, page.GetUsers()[0])
		scoped.PageToken = page.GetNextPageToken()
		require.Equal(t, i < len(visible)-1, scoped.GetPageToken() != "")
		if i == 0 {
			assert.GreaterOrEqual(t, recorder.rows, 4)
			assert.GreaterOrEqual(t, recorder.batches, 2)
			t.Logf("first page examined %d candidates in %d chunks", recorder.rows, recorder.batches)
		}
		point, err := h.GetByMembership(ctx, &iamv1.GetUserByMembershipRequest{MembershipId: string(record.memberA)})
		require.NoError(t, err)
		assert.True(t, proto.Equal(point, page.GetUsers()[0]), "point differs from page for %s", record.memberA)
		_, err = h.GetByMembership(ctx, &iamv1.GetUserByMembershipRequest{MembershipId: string(record.memberB)})
		assert.Equal(t, codes.NotFound, status.Code(err))
	}
	_, err = h.GetByMembership(ctx, &iamv1.GetUserByMembershipRequest{MembershipId: string(records[0].memberA)})
	assert.Equal(t, codes.NotFound, status.Code(err))
	page, err := h.List(ctx, &iamv1.ListUsersRequest{AccountId: r.b, PageSize: 1, Filter: scoped.Filter})
	require.NoError(t, err)
	assert.Empty(t, page.GetUsers())
	assert.Empty(t, page.GetNextPageToken())

	for _, tc := range []struct {
		expr string
		want *iamv1.User
	}{
		{fmt.Sprintf(`email=%q`, visible[0].profile.GetEmail()), visible[0].profile},
		{fmt.Sprintf(`search=%q`, visible[1].profile.GetId()), visible[1].profile},
		{`invite_status="PENDING"`, visible[2].profile},
	} {
		page, err := h.List(ctx, &iamv1.ListUsersRequest{AccountId: r.a, PageSize: 1, Filter: tc.expr})
		require.NoError(t, err)
		require.Len(t, page.GetUsers(), 1)
		assert.True(t, proto.Equal(tc.want, page.GetUsers()[0]), "%s: %v", tc.expr, page.GetUsers()[0])
		assert.Empty(t, page.GetNextPageToken())
	}
	for _, tc := range []struct{ field, value string }{
		{"external_id", visible[0].externalID}, {"labels.profile_lane", matchingLabel},
		{"invited_by", string(inviterB)}, {"access_labels.classification", "internal"},
	} {
		page, err := h.List(ctx, &iamv1.ListUsersRequest{AccountId: r.a, Filter: fmt.Sprintf(`%s=%q`, tc.field, tc.value)})
		assert.Nil(t, page)
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
		assert.Contains(t, status.Convert(err).Message(), tc.field)
	}

	global, err := h.List(ctx, &iamv1.ListUsersRequest{Filter: fmt.Sprintf(`external_id=%q`, visible[0].externalID)})
	require.NoError(t, err)
	require.Len(t, global.GetUsers(), 1)
	got := global.GetUsers()[0]
	assert.Equal(t, visible[0].profile.GetId(), got.GetId())
	assert.Equal(t, visible[0].externalID, got.GetExternalId())
	assert.Equal(t, string(inviterB), got.GetInvitedBy())
	assert.Equal(t, map[string]string{"profile_lane": matchingLabel}, got.GetLabels())
	assert.Equal(t, map[string]string{"classification": "internal"}, got.GetAccessLabels())

	oldList := &iamv1.ListUsersRequest{PageSize: 1, Filter: `labels.profile_lane="allowed"`}
	for i, record := range visible {
		page, err := h.List(ctx, oldList)
		require.NoError(t, err)
		require.Len(t, page.GetUsers(), 1)
		assert.Equal(t, record.profile.GetId(), page.GetUsers()[0].GetId())
		oldList.PageToken = page.GetNextPageToken()
		require.Equal(t, i < len(visible)-1, oldList.GetPageToken() != "")
	}
	global, err = h.List(ctx, &iamv1.ListUsersRequest{Filter: `labels.profile_lane="no-match"`})
	require.NoError(t, err)
	assert.Empty(t, global.GetUsers())
	assert.Empty(t, global.GetNextPageToken())
}
