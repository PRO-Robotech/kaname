// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package account

import (
	"context"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// SuspensionControl checks the authenticated session and live authority
// in the primary transaction. Account.Get cannot be used while suspended.
type SuspensionControl interface {
	ChangeAccountAccess(context.Context, domain.AccountAccessChange) (*operations.Operation, error)
	AccountAccessStatus(context.Context, domain.AccountID) (domain.AccountAccessStatus, error)
}

func (h *Handler) WithSuspensionControl(control SuspensionControl) *Handler {
	h.suspension = control
	return h
}

func (h *Handler) Suspend(ctx context.Context, req *iamv1.SuspendAccountRequest) (*operationpb.Operation, error) {
	if req.GetReason() != iamv1.SuspendAccountRequest_REASON_ABUSE {
		return nil, shared.InvalidArg("reason", "a suspension reason is required")
	}
	return h.changeAccess(ctx, domain.AccountAccessChange{
		Account: domain.AccountID(req.GetAccountId()), Reason: domain.SuspendForAbuse, Key: req.GetIdempotencyKey(),
	})
}

func (h *Handler) Resume(ctx context.Context, req *iamv1.ResumeAccountRequest) (*operationpb.Operation, error) {
	if req.GetReason() != iamv1.ResumeAccountRequest_REASON_ABUSE_RESOLVED {
		return nil, shared.InvalidArg("reason", "a resumption reason is required")
	}
	if req.GetExpectedRevision() <= 0 {
		return nil, shared.InvalidArg("expected_revision", "a positive suspended revision is required")
	}
	return h.changeAccess(ctx, domain.AccountAccessChange{
		Account: domain.AccountID(req.GetAccountId()), Reason: domain.ResumeAfterAbuse, Key: req.GetIdempotencyKey(),
		ExpectedRevision: req.GetExpectedRevision(),
	})
}

func (h *Handler) changeAccess(ctx context.Context, input domain.AccountAccessChange) (*operationpb.Operation, error) {
	if err := shared.ValidateAccountID(string(input.Account)); err != nil {
		return nil, err
	}
	if !input.Valid() {
		return nil, shared.InvalidArg("idempotency_key", "invalid idempotency key")
	}
	if h.suspension == nil {
		return nil, status.Error(codes.Unavailable, "account access control unavailable")
	}
	op, err := h.suspension.ChangeAccountAccess(ctx, input)
	if err != nil {
		return nil, err
	}
	if op == nil || op.ID == "" {
		return nil, status.Error(codes.Unavailable, "account access control unavailable")
	}
	return shared.AuthorReceipt(op), nil
}

func (h *Handler) GetSuspensionStatus(ctx context.Context, req *iamv1.GetAccountSuspensionStatusRequest) (*iamv1.AccountSuspensionStatus, error) {
	if err := shared.ValidateAccountID(req.GetAccountId()); err != nil {
		return nil, err
	}
	if h.suspension == nil {
		return nil, status.Error(codes.Unavailable, "account access control unavailable")
	}
	s, err := h.suspension.AccountAccessStatus(ctx, domain.AccountID(req.GetAccountId()))
	if err != nil {
		return nil, err
	}
	if string(s.Account) != req.GetAccountId() || s.Revision < 0 || (s.Revision == 0) != s.ChangedAt.IsZero() || (s.Revision%2 == 1) != s.Suspended {
		return nil, status.Error(codes.Unavailable, "account access state unavailable")
	}
	out := &iamv1.AccountSuspensionStatus{AccountId: string(s.Account), Suspended: s.Suspended, Revision: s.Revision}
	if !s.ChangedAt.IsZero() {
		out.ChangedAt = timestamppb.New(s.ChangedAt)
	}
	return out, nil
}
