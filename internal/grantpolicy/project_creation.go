// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// RequireProjectCreationGrant approves the positive effect of the exact new
// project against the issuer's already-held OLD sources.
func RequireProjectCreationGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject,
	account domain.AccountID, work *granteffect.ProofBudget, changes []InitialRegistrationGrant) error {
	scope := domain.ScopeAnchor{Type: "account", ID: string(account)}
	if domain.ScopeAccount.ValidateAgainst(scope.Type, scope.ID) != nil ||
		(actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) {
		return unavailable()
	}
	return requireInitialObjectGrant(ctx, w, actor, scope, work, changes)
}
