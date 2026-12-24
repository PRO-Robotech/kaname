// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package membership

import (
	"context"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	corevalidate "github.com/PRO-Robotech/corelib/validate"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// AccessControl checks the confirmed login, the current membership and the
// operator's authority at admission and again before committing the change.
type AccessControl interface {
	ChangeMembershipAccess(context.Context, domain.MembershipAccessChange) (*operations.Operation, error)
}

func (h *Handler) WithAccessControl(control AccessControl) *Handler {
	h.access = control
	return h
}

func (h *Handler) Suspend(ctx context.Context, req *iamv1.SuspendMembershipRequest) (*operationpb.Operation, error) {
	if req.GetReason() != iamv1.SuspendMembershipRequest_REASON_ABUSE {
		return nil, shared.InvalidArg("reason", "a suspension reason is required")
	}
	return h.changeAccess(ctx, domain.MembershipAccessChange{
		Account: domain.AccountID(req.GetAccountId()), Membership: domain.MembershipID(req.GetMembershipId()),
		Reason: domain.SuspendForAbuse, Key: req.GetIdempotencyKey(),
	})
}

func (h *Handler) Resume(ctx context.Context, req *iamv1.ResumeMembershipRequest) (*operationpb.Operation, error) {
	if req.GetReason() != iamv1.ResumeMembershipRequest_REASON_ABUSE_RESOLVED {
		return nil, shared.InvalidArg("reason", "a resumption reason is required")
	}
	if req.GetExpectedRevision() <= 0 {
		return nil, shared.InvalidArg("expected_revision", "a positive suspended revision is required")
	}
	return h.changeAccess(ctx, domain.MembershipAccessChange{
		Account: domain.AccountID(req.GetAccountId()), Membership: domain.MembershipID(req.GetMembershipId()),
		Reason: domain.ResumeAfterAbuse, Key: req.GetIdempotencyKey(), ExpectedRevision: req.GetExpectedRevision(),
	})
}

func (h *Handler) changeAccess(ctx context.Context, input domain.MembershipAccessChange) (*operationpb.Operation, error) {
	if err := shared.ValidateAccountID(string(input.Account)); err != nil {
		return nil, err
	}
	if err := corevalidate.ResourceID("membership", ids.PrefixMembershipHyphen, string(input.Membership)); err != nil {
		return nil, err
	}
	if !input.Valid() {
		return nil, shared.InvalidArg("idempotency_key", "invalid idempotency key")
	}
	if h.access == nil {
		return nil, status.Error(codes.Unavailable, "membership access control unavailable")
	}
	op, err := h.access.ChangeMembershipAccess(ctx, input)
	if err != nil {
		return nil, err
	}
	if op == nil || op.ID == "" {
		return nil, status.Error(codes.Unavailable, "membership access control unavailable")
	}
	return shared.AuthorReceipt(op), nil
}
