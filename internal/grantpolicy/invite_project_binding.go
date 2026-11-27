// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// RequireInviteProjectBindingGrant checks rights introduced on the new
// access binding object. The writer supplies complete exact changes, including
// the proposed role if applicable, and an OLD issuer census at the same fence.
// Inherited direct effects use the project's scope. Role carriers retain their
// own scope and named BindRole authority in the common object Grant check.
func RequireInviteProjectBindingGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, project domain.ScopeAnchor,
	work *granteffect.ProofBudget, changes []InitialRegistrationGrant) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if w == nil || w.SemanticBundle() == nil || w.AuthorityFence() == nil || w.AuthorityFence().DecisionAt().IsZero() ||
		work == nil || (actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) ||
		actor.Validate() != nil || actor.ID == "*" || domain.ScopeProject.ValidateAgainst(project.Type, project.ID) != nil {
		return unavailable()
	}
	if len(changes) == 0 {
		return ctx.Err()
	}
	return requireInitialObjectGrant(ctx, w, actor, project, work, changes)
}
