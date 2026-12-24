// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestGetUserByMembership_RejectsInvalidOrAnonymousBeforeLookup(t *testing.T) {
	repo := profileFixture()
	fga := newUserUnionFGAStub()
	h := (&Handler{}).WithGetByMembership(NewGetUserByMembershipUseCase(repo).WithRelationStore(fga))
	for _, id := range []string{listUser1, "mbr-0000000000000000o", "mbr-000000000000000000", ""} {
		_, err := h.GetByMembership(ctxListUser(listSelf), &iamv1.GetUserByMembershipRequest{MembershipId: id})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "id=%q", id)
	}
	_, err := h.GetByMembership(context.Background(), &iamv1.GetUserByMembershipRequest{MembershipId: listMbr1A})
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	assert.Empty(t, fga.calls)
	assert.Zero(t, repo.pointLookups)
}

func TestGetUserByMembership_HidesDeniedAndMissing(t *testing.T) {
	repo := profileFixture()
	fga := newUserUnionFGAStub()
	fga.set("profile_reader", "user:"+listSelf, "membership:"+listMbr1A)
	h := (&Handler{}).WithGetByMembership(NewGetUserByMembershipUseCase(repo).WithRelationStore(fga))
	ctx := ctxListUser(listSelf)
	got, err := h.GetByMembership(ctx, &iamv1.GetUserByMembershipRequest{MembershipId: listMbr1A})
	require.NoError(t, err)
	require.Equal(t, listUser1, got.GetId())

	req := &iamv1.GetUserByMembershipRequest{MembershipId: listMbr1B}
	got, denied := h.GetByMembership(ctx, req)
	require.Equal(t, codes.NotFound, status.Code(denied))
	assert.Nil(t, got)
	assert.Equal(t, 1, repo.pointLookups)

	// A positive verdict followed by a missing row must have exactly the same
	// wire status as a denied verdict for that membership ID.
	fga.set("profile_reader", "user:"+listSelf, "membership:"+listMbr1B)
	repo.users = repo.users[1:] // Membership still resolves, profile row missing.
	got, missing := h.GetByMembership(ctx, req)
	assert.Nil(t, got)
	assert.Equal(t, status.Convert(denied).Proto(), status.Convert(missing).Proto())
	assert.Equal(t, 2, repo.pointLookups)

	delete(repo.memberships[listAcctB], listUser1)
	checks := len(fga.calls)
	got, noOwner := h.GetByMembership(ctx, req)
	assert.Nil(t, got)
	assert.Equal(t, status.Convert(denied).Proto(), status.Convert(noOwner).Proto())
	assert.Len(t, fga.calls, checks, "membership ownership precedes the relation check")
	assert.Equal(t, 2, repo.pointLookups)
}

type profileSnapshot struct {
	*scopeUserReader
	*userUnionFGAStub
}

type profileSnapshotRepo struct {
	*scopeUserRepo
	decisions *userUnionFGAStub
}

func (r profileSnapshotRepo) OpenResourceSnapshot(context.Context) (kanamerepo.ResourceSnapshot, error) {
	return profileSnapshot{&scopeUserReader{parent: r.scopeUserRepo}, r.decisions}, nil
}

func TestGetUserByMembership_RepeatsCheckWithReadSnapshot(t *testing.T) {
	fixture := profileFixture()
	outside := newUserUnionFGAStub()
	outside.set("profile_reader", "user:"+listSelf, "membership:"+listSelfA)
	snapshot := newUserUnionFGAStub()
	repo := profileSnapshotRepo{fixture, snapshot}
	uc := NewGetUserByMembershipUseCase(repo).WithRelationStore(outside)
	ctx := ctxListUser(listSelf)

	out, err := uc.Execute(ctx, listSelfA)
	require.Equal(t, codes.NotFound, status.Code(err))
	assert.Nil(t, out)
	assert.Zero(t, fixture.pointLookups)
	assert.Empty(t, outside.calls)
	assert.Equal(t, []string{"profile_reader membership:" + listSelfA}, snapshot.calls)

	snapshot.set("profile_reader", "user:"+listSelf, "membership:"+listSelfA)
	out, err = uc.Execute(ctx, listSelfA)
	require.NoError(t, err)
	assert.Equal(t, listSelf, string(out.ID))

	snapshot.err = errors.New("cannot read decisions")
	out, err = uc.Execute(ctx, listSelfA)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Nil(t, out)
	assert.Equal(t, 1, fixture.pointLookups)

	snapshot.err = nil
	fixture.lookupErr = errors.New("cannot load profile")
	out, err = uc.Execute(ctx, listSelfA)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Nil(t, out)
	assert.Equal(t, 2, fixture.pointLookups)
}
