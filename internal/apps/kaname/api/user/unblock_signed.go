// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

import (
	"context"
	"errors"
	"fmt"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

// SignedUserUnblockWriter commits the claimed operation with the unblock effect.
type SignedUserUnblockWriter interface {
	UnblockUser(context.Context, domain.Subject, domain.UserID, domain.AccountID, string) (*anypb.Any, error)
}

type signedUserUnblockUseCase struct {
	primary   primaryUserReader
	opsRepo   operations.Repo
	writerFor func(context.Context) (SignedUserUnblockWriter, error)
}

// WithSignedUnblockWriter selects the enrolled command for the active authority profile.
func (h *Handler) WithSignedUnblockWriter(primary primaryUserReader, opsRepo operations.Repo,
	writerFor func(context.Context) (SignedUserUnblockWriter, error),
) *Handler {
	h.signedUnblock = &signedUserUnblockUseCase{primary: primary, opsRepo: opsRepo, writerFor: writerFor}
	return h
}

func (u *signedUserUnblockUseCase) execute(ctx context.Context, id domain.UserID) (*operations.Operation, error) {
	principal, err := authzguard.RequirePublicPrincipalACR(ctx, "2")
	if err != nil {
		return nil, err
	}
	actor := domain.Subject{Type: domain.SubjectType(principal.Type), ID: domain.SubjectID(principal.ID)}
	prefix := domain.PrefixUser
	if actor.Type == domain.SubjectTypeServiceAccount {
		prefix = domain.PrefixServiceAccount
	}
	if !ids.IsValid(principal.ID, prefix) {
		return nil, authzguard.PermissionDenied()
	}
	if err := shared.ValidateResourceID(string(id), domain.PrefixUser, "user"); err != nil {
		return nil, err
	}
	if u == nil || u.writerFor == nil {
		return nil, status.Error(codes.Unavailable, shared.UnavailableMessage)
	}
	if _, ok := u.opsRepo.(interface {
		ClaimForExecution(context.Context, string) (bool, error)
	}); !ok {
		return nil, status.Error(codes.Unavailable, shared.UnavailableMessage)
	}
	ctx = operations.WithPrincipal(ctx, principal)
	writer, err := u.writerFor(ctx)
	if err != nil || writer == nil {
		return nil, status.Error(codes.Unavailable, shared.UnavailableMessage)
	}

	rd, err := u.primary.ReaderFromPrimary(ctx)
	if err != nil {
		return nil, shared.MapRepoErrAt(ctx, err)
	}
	target, err := rd.Users().Get(ctx, id)
	_ = rd.Rollback(ctx)
	if err != nil {
		return nil, shared.MapRepoErrAt(ctx, err)
	}
	if target.InviteStatus == domain.InviteStatusPending {
		return nil, shared.MapRepoErr(pendingRefusal(id))
	}
	home := target.AccountID
	op, err := operations.NewFromContext(ctx, domain.PrefixOperationIAM, fmt.Sprintf("Unblock user %s", id),
		&iamv1.UnblockUserMetadata{UserId: string(id), AccountId: string(home)})
	if err != nil {
		return nil, err
	}
	op.ResourceID = string(id)
	if err := u.opsRepo.Create(ctx, op); err != nil {
		return nil, shared.MapRepoErrAt(ctx, err)
	}

	workerOps := &atomicUserOperationRepo{Repo: u.opsRepo, opID: op.ID}
	shared.RunOperation(ctx, workerOps, op.ID, func(ctx context.Context) (*anypb.Any, error) {
		response, err := writer.UnblockUser(ctx, actor, id, home, op.ID)
		if errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
			return nil, status.Error(codes.PermissionDenied, "Grant authority denied")
		}
		if err != nil {
			return nil, shared.MapRepoErrAt(ctx, err)
		}
		var updated iamv1.User
		if response == nil || response.UnmarshalTo(&updated) != nil || updated.GetId() != string(id) || updated.GetInviteStatus() != iamv1.User_ACTIVE {
			return nil, status.Error(codes.Internal, "cannot confirm committed user unblock")
		}
		workerOps.committedResponse = response
		return response, nil
	})
	return &op, nil
}
