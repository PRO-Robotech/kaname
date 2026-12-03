// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// RequirePublicationGrant checks the held direct effect of an anonymous
// publication. A direct publication has no named BindRole shortcut.
func RequirePublicationGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, scope domain.ScopeAnchor, effects granteffect.Set) error {
	if actor.Type != domain.SubjectTypeServiceAccount ||
		(scope.Type != "project" && scope.Type != "account") ||
		domain.DeriveFromResourceType(scope.Type).ValidateAgainst(scope.Type, scope.ID) != nil {
		return unavailable()
	}
	count, _, _ := effects.Cost()
	if !effects.Complete() || count == 0 {
		return unavailable()
	}
	return requireInitialObjectGrant(ctx, w, actor, scope, granteffect.NewProofBudget(), []InitialRegistrationGrant{{
		Recipient: domain.Subject{Type: domain.SubjectTypeSystemClass, ID: domain.ClassAnonymous},
		Authored:  effects,
	}})
}
