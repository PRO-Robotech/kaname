// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package membership

import (
	"context"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

type accessProbe struct {
	changes []domain.MembershipAccessChange
	err     error
}

func (p *accessProbe) ChangeMembershipAccess(_ context.Context, c domain.MembershipAccessChange) (*operations.Operation, error) {
	p.changes = append(p.changes, c)
	if p.err != nil {
		return nil, p.err
	}
	return &operations.Operation{
		ID: "iop00000000000000001", Done: true, Description: "internal",
		CreatedBy: "actor", Metadata: &anypb.Any{TypeUrl: "private"},
	}, nil
}

func TestMembershipAccessInputAndReceipt(t *testing.T) {
	const account = "acc00000000000000001"
	const member = "mbr-00000000000000001"
	ctx := t.Context()
	p := &accessProbe{}
	h := new(Handler).WithAccessControl(p)
	in := &iamv1.SuspendMembershipRequest{
		AccountId: account, MembershipId: member, Reason: iamv1.SuspendMembershipRequest_REASON_ABUSE,
	}
	for _, k := range []string{"", " ", "a?", "a/b", strings.Repeat("X", 129)} {
		in.IdempotencyKey = k
		op, err := h.Suspend(ctx, in)
		require.Nil(t, op)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	in.IdempotencyKey = "suspend_1"
	for _, reason := range []iamv1.SuspendMembershipRequest_Reason{0, 3} {
		in.Reason = reason
		_, err := h.Suspend(ctx, in)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	in.Reason = iamv1.SuspendMembershipRequest_REASON_ABUSE
	in.AccountId = "invalid/account"
	_, err := h.Suspend(ctx, in)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	in.AccountId = account
	in.MembershipId = ""
	_, err = h.Suspend(ctx, in)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	in.MembershipId = member
	out := &iamv1.ResumeMembershipRequest{
		AccountId: account, MembershipId: member, Reason: iamv1.ResumeMembershipRequest_REASON_ABUSE_RESOLVED,
		IdempotencyKey: "resume_1",
	}
	for _, rev := range []int64{0, -1} {
		out.ExpectedRevision = rev
		_, err = h.Resume(ctx, out)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	out.ExpectedRevision = 3
	out.Reason = 8
	_, err = h.Resume(ctx, out)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	out.Reason = iamv1.ResumeMembershipRequest_REASON_ABUSE_RESOLVED
	require.Empty(t, p.changes)

	_, err = new(Handler).Resume(ctx, out)
	require.Equal(t, codes.Unavailable, status.Code(err))
	a, err := h.Suspend(ctx, in)
	require.NoError(t, err)
	b, err := h.Resume(ctx, out)
	require.NoError(t, err)
	require.Equal(t, "iop00000000000000001", a.GetId())
	require.True(t, a.GetDone())
	require.Nil(t, a.GetMetadata())
	require.Empty(t, a.GetCreatedBy())
	require.Empty(t, a.GetDescription())
	require.Equal(t, a, b)
	require.Equal(t, []domain.MembershipAccessChange{
		{Account: account, Membership: member, Reason: domain.SuspendForAbuse, Key: in.IdempotencyKey},
		{Account: account, Membership: member, Reason: domain.ResumeAfterAbuse, Key: out.IdempotencyKey, ExpectedRevision: 3},
	}, p.changes)
	p.err = status.Error(codes.FailedPrecondition, "membership state changed")
	op, err := h.Resume(ctx, out)
	require.Nil(t, op)
	require.ErrorIs(t, err, p.err)
}
