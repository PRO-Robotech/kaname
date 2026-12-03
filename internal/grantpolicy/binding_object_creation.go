// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// RequireBindingObjectCreationGrant authorizes effects from existing
// carriers reaching the new binding object. The issued role is a separate grant.
func RequireBindingObjectCreationGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject,
	binding domain.AccessBinding, project domain.Project, account domain.Account, cluster domain.ClusterID, directProjectCluster bool,
	sources []NativeCreationSource, work *granteffect.ProofBudget,
) error {
	scope := domain.ScopeAnchor{Type: string(binding.ResourceType), ID: binding.ResourceID}
	return requireNativeCreationGrant(ctx, w, actor, scope, sources, work, func(bundle *granteffect.Bundle) (nativeCreationEffects, error) {
		return bundle.PrepareBindingObjectCreation(binding, project, account, cluster, directProjectCluster)
	})
}
