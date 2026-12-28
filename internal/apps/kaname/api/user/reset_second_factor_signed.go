// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

// The public repository binds both signed User commands to their login
// before handing them to the separately enrolled command executor.
func createSignedUserOperation(ctx context.Context, repo operations.Repo, op operations.Operation, create func(context.Context, operations.Operation) error) error {
	if r, ok := repo.(interface {
		AdmitSignedUserOperation(context.Context, operations.Operation, func(context.Context, operations.Operation) error) error
	}); ok {
		return r.AdmitSignedUserOperation(ctx, op, create)
	}
	return create(ctx, op)
}

// SignedResetSecondFactorUseCase executes the enrolled reset command.
type SignedResetSecondFactorUseCase struct {
	primary   primaryUserReader
	opsRepo   operations.Repo
	writerFor func(context.Context) (kaname.SignedSecondFactorResetWriter, error)
}

// NewSignedResetSecondFactorUseCase uses the primary for the operation's
// account metadata. The command verifies the target, actor and enrollment.
func NewSignedResetSecondFactorUseCase(primary primaryUserReader, opsRepo operations.Repo,
	writerFor func(context.Context) (kaname.SignedSecondFactorResetWriter, error),
) *SignedResetSecondFactorUseCase {
	return &SignedResetSecondFactorUseCase{primary: primary, opsRepo: opsRepo, writerFor: writerFor}
}

func (u *SignedResetSecondFactorUseCase) Execute(ctx context.Context, id domain.UserID) (*operations.Operation, error) {
	principal, err := authzguard.RequirePublicPrincipalACR(ctx, "2")
	if err != nil {
		return nil, err
	}
	if err := shared.ValidateResourceID(string(id), domain.PrefixUser, "user"); err != nil {
		return nil, err
	}
	ctx = operations.WithPrincipal(ctx, principal)
	if u.writerFor == nil {
		return nil, status.Error(codes.Unavailable, shared.UnavailableMessage)
	}
	writer, err := u.writerFor(ctx)
	if err != nil || writer == nil {
		return nil, status.Error(codes.Unavailable, shared.UnavailableMessage)
	}

	rd, err := u.primary.ReaderFromPrimary(ctx)
	if err != nil {
		return nil, mapSignedResetSecondFactorErr(ctx, id, err)
	}
	target, err := rd.Users().Get(ctx, id)
	_ = rd.Rollback(ctx)
	if err != nil {
		return nil, mapSignedResetSecondFactorErr(ctx, id, err)
	}
	op, err := newResetSecondFactorOperation(ctx, id, target.AccountID)
	if err != nil {
		return nil, err
	}
	op.ResourceID = string(id)
	if err := createSignedUserOperation(ctx, u.opsRepo, op, writer.CreateOperation); err != nil {
		return nil, mapSignedResetSecondFactorErr(ctx, id, err)
	}
	workerOps := &atomicUserOperationRepo{Repo: u.opsRepo, opID: op.ID}
	// Run preserves context values when detaching from the RPC. Apply uses
	// the same selected writer and publication pin after the request returns.
	shared.RunOperation(ctx, workerOps, op.ID, func(ctx context.Context) (*anypb.Any, error) {
		committedAt, response, err := writer.ApplyOperation(ctx, op)
		if err != nil {
			return nil, mapSignedResetSecondFactorErr(ctx, id, err)
		}
		var updated iamv1.User
		if committedAt.IsZero() || response == nil || response.UnmarshalTo(&updated) != nil || updated.GetId() != string(id) {
			return nil, status.Error(codes.Internal, "cannot confirm committed second factor reset")
		}
		workerOps.committedResponse = response
		return response, nil
	})
	return &op, nil
}

func mapSignedResetSecondFactorErr(ctx context.Context, id domain.UserID, err error) error {
	switch {
	case errors.Is(err, kaname.ErrSecondFactorNotEnrolled):
		return notEnrolledRefusal()
	case errors.Is(err, iamerr.ErrPermissionDenied):
		return authzguard.PermissionDenied()
	case errors.Is(err, iamerr.ErrNotFound):
		return status.Errorf(codes.NotFound, "User %s not found", id)
	case errors.Is(err, kaname.ErrSemanticIdentityUnavailable), errors.Is(err, kaname.ErrSourceUnconfirmed):
		return status.Error(codes.Unavailable, shared.UnavailableMessage)
	default:
		return shared.MapRepoErrAt(ctx, err)
	}
}
