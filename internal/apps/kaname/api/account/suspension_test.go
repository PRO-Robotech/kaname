// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package account

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type suspensionProbe struct {
	ch   []domain.AccountAccessChange
	view domain.AccountAccessStatus
}

func (p *suspensionProbe) ChangeAccountAccess(_ context.Context, c domain.AccountAccessChange) (*operations.Operation, error) {
	p.ch = append(p.ch, c)
	return &operations.Operation{ID: "iop00000000000000001", Done: true, Description: "internal", CreatedBy: "actor", Metadata: &anypb.Any{TypeUrl: "private"}}, nil
}

func (p *suspensionProbe) AccountAccessStatus(context.Context, domain.AccountID) (domain.AccountAccessStatus, error) {
	return p.view, nil
}

func TestAccountSuspensionInputAndMinimalReply(t *testing.T) {
	const target = "acc00000000000000001"
	ctx := t.Context()
	p := &suspensionProbe{}
	h := new(Handler).WithSuspensionControl(p)
	in := &iamv1.SuspendAccountRequest{AccountId: target, Reason: iamv1.SuspendAccountRequest_REASON_ABUSE}
	for _, k := range []string{"", " ", "a?", "ab\x00c", "é", "a/b", strings.Repeat("x", 129)} {
		in.IdempotencyKey = k
		op, err := h.Suspend(ctx, in)
		require.Nil(t, op)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	in.IdempotencyKey = "Once_0-9"
	for _, r := range []iamv1.SuspendAccountRequest_Reason{0, 2, -1} {
		in.Reason = r
		_, err := h.Suspend(ctx, in)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	in.Reason = iamv1.SuspendAccountRequest_REASON_ABUSE
	in.AccountId = "A/../B"
	_, err := h.Suspend(ctx, in)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	in.AccountId = target
	out := &iamv1.ResumeAccountRequest{AccountId: target, Reason: iamv1.ResumeAccountRequest_REASON_ABUSE_RESOLVED, IdempotencyKey: strings.Repeat("A", 128)}
	for _, rev := range []int64{0, -1} {
		out.ExpectedRevision = rev
		_, err := h.Resume(ctx, out)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	out.ExpectedRevision = 5
	out.Reason = 17
	_, err = h.Resume(ctx, out)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Empty(t, p.ch)
	out.Reason = iamv1.ResumeAccountRequest_REASON_ABUSE_RESOLVED
	reply, err := h.Suspend(ctx, in)
	require.NoError(t, err)
	require.Equal(t, "iop00000000000000001", reply.GetId())
	require.Empty(t, reply.GetDescription())
	require.Empty(t, reply.GetCreatedBy())
	require.Nil(t, reply.GetMetadata())
	reply, err = h.Resume(ctx, out)
	require.NoError(t, err)
	require.Nil(t, reply.GetMetadata())
	require.Equal(t, []domain.AccountAccessChange{
		{Account: target, Reason: domain.SuspendForAbuse, Key: in.IdempotencyKey},
		{Account: target, Reason: domain.ResumeAfterAbuse, Key: out.IdempotencyKey, ExpectedRevision: 5},
	}, p.ch)
	_, err = new(Handler).Resume(ctx, out)
	require.Equal(t, codes.Unavailable, status.Code(err))
}

func TestAccountSuspensionCannotBeChangedByUpdate(t *testing.T) {
	ctx := operations.WithPrincipal(t.Context(), operations.Principal{Type: "user", ID: lcaOwnerID})
	probe := &suspensionProbe{}
	h := &Handler{update: NewUpdateAccountUseCase(newLcaRepo(nil), newLcaOps()), suspension: probe}
	for _, field := range []string{"suspended", "revision", "suspension_status", "status.suspended"} {
		op, err := h.Update(ctx, &iamv1.UpdateAccountRequest{
			AccountId: lcaAcctID, Description: "ordinary edit",
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"description", field}},
		})
		require.Nil(t, op)
		require.Equal(t, codes.InvalidArgument, status.Code(err), field)
		require.Contains(t, status.Convert(err).Message(), field)
	}
	require.Empty(t, probe.ch)
}

func TestAccountSuspensionStatusMustMatchRequest(t *testing.T) {
	const a = "acc00000000000000001"
	p := &suspensionProbe{}
	h := new(Handler).WithSuspensionControl(p)
	in := &iamv1.GetAccountSuspensionStatusRequest{AccountId: a}
	now := time.Now().UTC()
	for _, v := range []domain.AccountAccessStatus{
		{Account: "acc00000000000000002"},
		{Account: a, Revision: 1, ChangedAt: now},
		{Account: a, Revision: -2, ChangedAt: now},
		{Account: a, Suspended: true, Revision: 1},
		{Account: a, ChangedAt: now},
	} {
		p.view = v
		out, err := h.GetSuspensionStatus(t.Context(), in)
		require.Nil(t, out)
		require.Equal(t, codes.Unavailable, status.Code(err))
	}
	for i := int64(0); i <= 2; i++ {
		p.view = domain.AccountAccessStatus{Account: a, Suspended: i == 1, Revision: i}
		if i != 0 {
			p.view.ChangedAt = now
		}
		out, err := h.GetSuspensionStatus(t.Context(), in)
		require.NoError(t, err)
		require.Equal(t, i, out.GetRevision())
		require.Equal(t, i == 1, out.GetSuspended())
		require.Equal(t, i == 0, out.GetChangedAt() == nil)
	}
}
