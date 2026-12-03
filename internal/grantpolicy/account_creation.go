// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// The native command fixes the new account, default project and protected
// owner binding together. Self-service authorizes that one bootstrap image.
// Every other carrier, including one addressed to the creator, is independent.
func RequireAccountCreationGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, request kaname.AccountCreateAuthority,
	work *granteffect.ProofBudget, changes []InitialRegistrationGrant) error {
	if w == nil || w.SemanticBundle() == nil || w.AuthorityFence() == nil || w.AuthorityFence().DecisionAt().IsZero() ||
		work == nil || actor.Type != domain.SubjectTypeUser || actor.Validate() != nil || actor.ID == "*" ||
		actor.ID != domain.SubjectID(request.Account.OwnerUserID) || (request.IDSource != "supplied" && request.IDSource != "generated") {
		return unavailable()
	}
	if len(changes) == 0 {
		return ctx.Err()
	}
	return requireInitialObjectGrant(ctx, w, actor, domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}, work, changes)
}
