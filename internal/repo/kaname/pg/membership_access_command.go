// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// MembershipAccessControl is bound to the primary and its enrolled executor.
// An accepted change is re-authorized on a separate transaction using the
// original human login, authority generation and operation admission.
type MembershipAccessControl struct {
	profile *membershipAccessProfile
	ops     *OperationRepo
}

// NewEnrolledMembershipAccessControl selects the original primary and the
// executor of the same Full publication. A seat for another pin is unusable.
func NewEnrolledMembershipAccessControl(ctx context.Context, role *RolePolicyWriters, ops *OperationRepo,
	revision int64, digest string,
) (*MembershipAccessControl, error) {
	if role == nil || role.policy == nil || role.policy.repo == nil ||
		role.ValidateFor(role.shared, role.policy.bundle) != nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	return NewMembershipAccessControl(ctx, role.shared, role.policy.repo, role.policy.bundle, ops, revision, digest)
}

func NewMembershipAccessControl(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle,
	ops *OperationRepo, revision int64, digest string,
) (*MembershipAccessControl, error) {
	if primary == nil || ops == nil || ops.sessions == nil || ops.FullRepo == nil || ops.pool != primary.master {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	profile, err := newMembershipAccessProfile(ctx, primary, seat, bundle, revision, digest)
	if err != nil {
		return nil, err
	}
	return &MembershipAccessControl{profile: profile, ops: ops}, nil
}

var errMembershipReceiptExpired = errors.New("membership operation receipt expired")

func membershipAccessUnavailable() error {
	return status.Error(codes.Unavailable, "membership access control unavailable")
}

type membershipCommand struct {
	login          membershipAccessLogin
	change         domain.MembershipAccessChange
	key            [sha256.Size]byte
	operation      operations.Operation
	appliedSubject domain.UserID
}

func (c *MembershipAccessControl) ChangeMembershipAccess(ctx context.Context, in domain.MembershipAccessChange) (*operations.Operation, error) {
	cmd, receipt, err := c.admit(ctx, in)
	if err != nil {
		return nil, membershipCommandError(err)
	}
	if receipt != nil {
		return receipt, nil
	}
	return c.complete(context.WithoutCancel(ctx), cmd)
}

func (c *MembershipAccessControl) admit(ctx context.Context, in domain.MembershipAccessChange) (*membershipCommand, *operations.Operation, error) {
	if c == nil || c.profile == nil || c.ops == nil {
		return nil, nil, membershipAccessUnavailable()
	}
	if !in.Valid() {
		return nil, nil, status.Error(codes.InvalidArgument, "invalid membership access change")
	}
	login, err := resolveMembershipAccessLogin(ctx, c.ops.sessions, in.Account)
	if err != nil {
		return nil, nil, err
	}
	var metadata proto.Message = &iamv1.SuspendMembershipMetadata{AccountId: string(in.Account)}
	if in.Reason == domain.ResumeAfterAbuse {
		metadata = &iamv1.ResumeMembershipMetadata{AccountId: string(in.Account)}
	}
	op, err := operations.New(domain.PrefixOperationIAM, "Membership access", metadata)
	if err != nil {
		return nil, nil, err
	}
	cmd := &membershipCommand{login: login, change: in, key: sha256.Sum256([]byte(in.Key)), operation: op}
	receipt, err := c.profile.execute(ctx, cmd, nil)
	if err != nil {
		return nil, nil, err
	}
	if receipt.ID != op.ID || receipt.Done {
		return nil, receipt, nil
	}
	return cmd, nil, nil
}

func (c *MembershipAccessControl) complete(ctx context.Context, cmd *membershipCommand) (*operations.Operation, error) {
	audit := newAuditEventID()
	work, cancel := context.WithTimeout(ctx, 30*time.Second)
	receipt, err := c.profile.execute(work, cmd, &audit)
	cancel()
	if err != nil {
		receipt, err = c.settle(ctx, cmd, err)
	}
	if err == nil && receipt != nil && receipt.ID == cmd.operation.ID && receipt.Done && receipt.Error == nil &&
		cmd.change.Reason == domain.SuspendForAbuse && !cmd.login.scope.Global &&
		cmd.appliedSubject != "" && cmd.appliedSubject == cmd.login.actor {
		shared.ConfirmSelfMembershipSuspension(ctx, cmd.login.actor, cmd.change.Account, cmd.change.Membership, receipt.ID)
	}
	return receipt, err
}

// A lost commit reply and a failed transaction look alike to the caller.
// MarkError only transitions pending rows. Read the stored terminal outcome
// in both cases. The pair may have gone through another transition already.
func (c *MembershipAccessControl) settle(ctx context.Context, cmd *membershipCommand, cause error) (*operations.Operation, error) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	failure := status.New(status.Code(membershipCommandError(cause)), "membership access change not applied").Proto()
	_ = c.ops.FullRepo.MarkError(cleanup, cmd.operation.ID, failure)
	op, err := c.ops.FullRepo.Get(cleanup, cmd.operation.ID)
	if err != nil || op == nil || !op.Done || op.ID != cmd.operation.ID || !proto.Equal(op.Metadata, cmd.operation.Metadata) {
		return nil, membershipAccessUnavailable()
	}
	if op.Error != nil && op.Error.Code != 0 && op.Response == nil {
		return minimalOperationReceipt(op.ID, true, &op.Error.Code, false), nil
	}
	if op.Error == nil && op.Response.GetTypeUrl() == "type.googleapis.com/google.protobuf.Empty" && len(op.Response.GetValue()) == 0 {
		return minimalOperationReceipt(op.ID, true, nil, false), nil
	}
	return nil, membershipAccessUnavailable()
}

func membershipCommandError(err error) error {
	var pe *pgconn.PgError
	switch {
	case errors.Is(err, iamerr.ErrPermissionDenied), errors.Is(err, iamerr.ErrNotFound), errors.As(err, &pe) && pe.Code == "42501":
		return accessDenied()
	case errors.Is(err, errMembershipReceiptExpired):
		return status.Error(codes.FailedPrecondition, errMembershipReceiptExpired.Error())
	case errors.Is(err, iamerr.ErrFailedPrecondition):
		return status.Error(codes.FailedPrecondition, "membership state changed")
	case errors.Is(err, iamerr.ErrAlreadyExists):
		return status.Error(codes.AlreadyExists, "idempotency key already used")
	case errors.Is(err, iamerr.ErrAborted):
		return status.Error(codes.Aborted, "membership decision changed")
	}
	if public := accessPublicError(err); status.Code(public) != codes.Unavailable {
		return public
	}
	return membershipAccessUnavailable()
}
