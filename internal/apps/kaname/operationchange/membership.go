// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package operationchange

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"google.golang.org/grpc"
)

type membershipRepo interface {
	claimingRepo
	AdmitMembershipChange(context.Context, operations.Operation, domain.ProjectID) (kaname.MembershipChange, error)
}

// RequireMembershipCaller applies the public floor before reading a
// recipient or project. The primary repeats it when recording the admission.
func RequireMembershipCaller(ctx context.Context) error {
	if _, ok := authzguard.VerifiedPublicPrincipal(ctx); ok {
		_, err := authzguard.RequirePublicPrincipalACR(ctx, "2")
		return err
	}
	if _, rpc := grpc.Method(ctx); rpc || callerorigin.IsPresentedCredential(ctx) {
		return authzguard.PermissionDenied()
	}
	return nil
}

// AdmitMembershipChange preserves direct internal callers. Public RPCs and
// presented credentials always require a verified actor and atomic completion.
func AdmitMembershipChange(ctx context.Context, repo operations.Repo, op operations.Operation, project domain.ProjectID) (operations.Repo, kaname.MembershipChange, error) {
	if _, verified := authzguard.VerifiedPublicPrincipal(ctx); !verified {
		if _, rpc := grpc.Method(ctx); rpc || callerorigin.IsPresentedCredential(ctx) {
			return nil, nil, authzguard.PermissionDenied()
		}
		return repo, nil, repo.Create(ctx, op)
	}
	r, ok := repo.(membershipRepo)
	if !ok {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	change, err := r.AdmitMembershipChange(ctx, op, project)
	if err != nil {
		return nil, nil, err
	}
	if change == nil {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	completion := &completionReceipt{claimingRepo: r, id: op.ID}
	return completion, func(ctx context.Context, w kaname.InviteMutationEffects, user domain.UserID, account domain.AccountID) (kaname.FinishResourceChange, error) {
		completion.saved = nil
		return completion.record(change(ctx, w, user, account))
	}, nil
}
