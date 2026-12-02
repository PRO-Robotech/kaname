// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

func (p *RolePolicyWriters) CheckRoleUpdateAuthority(ctx context.Context, request kaname.RoleMutationRequest, actor domain.Subject) error {
	if p == nil || p.policy == nil {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	return p.policy.CheckRoleUpdateAuthority(ctx, request, actor)
}

// CheckRoleUpdateAuthority runs the signed OLD role content decision before
// creating an Operation. The worker takes its own decision before writing.
func (p *GrantPolicyWriters) CheckRoleUpdateAuthority(ctx context.Context, request kaname.RoleMutationRequest, actor domain.Subject) error {
	if p == nil || p.repo == nil || request.Create || !request.Update || !request.Rules || request.Role.ID == "" ||
		request.ExpectedVersion == "" || len(request.SelectorMoves) != 0 || request.WritesAccessLabels() {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	_, caps, err := domain.SplitGrantCapabilityRules(request.Role.Rules)
	if err != nil {
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "%s", err)
	}
	if slices.ContainsFunc(caps, func(cap domain.GrantCapabilityRule) bool {
		return cap.Kind == domain.GrantCapabilityApplyAccessLabel
	}) {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	// The signed role policy captures actor and every role carrier. Tuple
	// fanout, mutation locks and the DML program belong to the worker.
	in := rolePolicyRequest(request.Role, false, actor)
	in.roleNative = &roleNativeRequest{role: request.Role, content: true}
	return checkPolicyAuthority(ctx, func(ctx context.Context) (kaname.SemanticAuthorityWriter, error) {
		return p.openPolicyWriter(ctx, in)
	}, func(ctx context.Context, w kaname.SemanticAuthorityWriter) error {
		current, version, err := w.Roles().GetWithVersion(ctx, request.Role.ID)
		if err != nil {
			return err
		}
		if version != request.ExpectedVersion {
			return iamerr.Wrapf(iamerr.ErrFailedPrecondition, "Role was modified concurrently, retry")
		}
		target := request.Role
		if current.AccountID != target.AccountID || current.ProjectID != target.ProjectID ||
			current.ClusterID != target.ClusterID || current.OwnerModule != target.OwnerModule || current.IsSystem != target.IsSystem {
			return kaname.ErrSourceUnconfirmed
		}
		return grantpolicy.RequireRole(ctx, w, actor, target, false)
	})
}

var _ kaname.RoleUpdateAuthorityAdmission = (*GrantPolicyWriters)(nil)
var _ kaname.RoleUpdateAuthorityAdmission = (*RolePolicyWriters)(nil)
