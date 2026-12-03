// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// RequireServiceAccountRestoreGrant verifies the grants that would become
// usable again for target, using only sources held by the state writer.
func RequireServiceAccountRestoreGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor, target domain.Subject,
	sources []grantsource.BindingSource, owned []kaname.ProducerSource, work *granteffect.ProofBudget,
) error {
	if w == nil || w.SemanticBundle() == nil || w.AuthorityFence() == nil ||
		w.AuthorityFence().DecisionAt().IsZero() || work == nil || target.Type != domain.SubjectTypeServiceAccount || target.ID == "*" || target.Validate() != nil {
		return unavailable()
	}
	if !work.Charge(len(sources) + len(owned)) {
		return kaname.ErrSourceReadLimit
	}
	at, bundle := w.AuthorityFence().DecisionAt(), w.SemanticBundle()
	var proof *initialRegistrationProof
	authorize := func(scope domain.ScopeAnchor, proposed *granteffect.Binding, effect granteffect.Set) error {
		complete := effect.Complete()
		if effect.Identity() != bundle.Identity() {
			return unavailable()
		}
		if !complete {
			obligations := effect.Obligations()
			if !work.Charge(len(obligations)) {
				return kaname.ErrSourceReadLimit
			}
			if !serviceAccountRestoreWildcard(proposed, obligations) {
				return unavailable()
			}
		}
		count, _, _ := effect.Cost()
		if complete && count == 0 {
			return nil
		}
		if proof == nil {
			census, err := CollectWitnessedLowerBound(ctx, w, actor)
			if err != nil {
				return err
			}
			proof = &initialRegistrationProof{
				WitnessedLowerBound: census, standing: make(map[registrationGrantCoordinate]bool),
				apply: make(map[registrationLabelCoordinate]bool),
			}
		}
		if !complete {
			// The held writer verifies the current projection. Explicit standing
			// authorizes the named role, including its open-ended type wildcard.
			issuerEffects, _, _ := proof.effects.Cost()
			if !work.Charge(count + 1 + 3*issuerEffects + len(proof.admin) + len(proof.census.Structural.Direct)) {
				return kaname.ErrSourceReadLimit
			}
			explicit, err := bindingAuthority(ctx, w, proof.WitnessedLowerBound, *proposed)
			if err != nil || explicit {
				return err
			}
			return proof.insufficient()
		}
		var role domain.RoleID
		if proposed != nil {
			role = proposed.Role.ID
		}
		return requireInitialRegistrationEffect(ctx, w, proof, work, scope, role, effect)
	}
	seen := make(map[domain.AccessBindingID]bool, len(sources))
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return err
		}
		b := source.Binding
		if b.Status.Validate() != nil || b.ID == "" || (source.Recipient != target && source.Recipient.Type != domain.SubjectTypeGroup) {
			return kaname.ErrCanonicalSourceInvalid
		}
		if seen[b.ID] || b.Status == domain.AccessBindingStatusRevoked || b.RevokedAt != nil ||
			(b.ExpiresAt != nil && !b.ExpiresAt.After(at)) {
			continue
		}
		seen[b.ID] = true
		scope := domain.ScopeAnchor{Type: string(b.ResourceType), ID: b.ResourceID}
		if !domain.IsScopeAnchorKind(scope.Type) || domain.DeriveFromResourceType(scope.Type).ValidateAgainst(scope.Type, scope.ID) != nil {
			return kaname.ErrCanonicalSourceInvalid
		}
		effect, proposed, err := compileIdentityRestoreBinding(bundle, target, source, scope, work)
		if err != nil {
			return err
		}
		if err = authorize(scope, proposed, effect); err != nil {
			return err
		}
	}
	for _, source := range owned {
		if err := ctx.Err(); err != nil {
			return err
		}
		r := source.Receipt
		if source.Identity != bundle.Identity() || source.Issue != "" || r.Kind != domain.RegistrationOwnerReceipt || r.Subject != target || r.Validate() != nil {
			return kaname.ErrCanonicalSourceInvalid
		}
		if !work.Charge(len(r.Scopes)) {
			return kaname.ErrSourceReadLimit
		}
		effect := bundle.CompileDirect(granteffect.Direct{
			SourceID:   r.Kind + ":" + r.Module + ":" + r.ObjectType + ":" + r.ObjectID,
			ObjectType: r.ObjectType, ObjectID: r.ObjectID, Relation: r.Relation, Recipient: r.Subject,
		})
		for _, registered := range r.Scopes {
			scope := domain.ScopeAnchor{Type: "account", ID: registered.AccountID}
			if registered.ProjectID != "" {
				scope = domain.ScopeAnchor{Type: "project", ID: registered.ProjectID}
			}
			if err := authorize(scope, nil, effect); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func serviceAccountRestoreWildcard(proposed *granteffect.Binding, obligations []granteffect.Obligation) bool {
	if proposed == nil {
		return false
	}
	if _, ok := granteffect.PlatformRoleWildcard(proposed.Role); !ok {
		return false
	}
	wildcard := false
	for _, ob := range obligations {
		switch ob.Code {
		case "wildcard_type_producer":
			wildcard = true
		case "catalog_verb":
			// The wildcard's verbs need not be declared on every expanded type.
		default:
			return false
		}
	}
	return wildcard
}

func compileIdentityRestoreBinding(bundle *granteffect.Bundle, target domain.Subject, source grantsource.BindingSource, scope domain.ScopeAnchor, work *granteffect.ProofBudget) (granteffect.Set, *granteffect.Binding, error) {
	b := source.Binding
	if source.Role == nil {
		if b.RoleID != "" || !b.System || b.GrantedRelation == "" || len(b.Target.Resources) != 0 {
			return granteffect.Set{}, nil, kaname.ErrCanonicalSourceInvalid
		}
		return bundle.CompileDirect(granteffect.Direct{
			SourceID: string(b.ID), ObjectType: scope.Type, ObjectID: scope.ID,
			Relation: b.GrantedRelation, Recipient: target,
		}), nil, nil
	}
	if b.RoleID != source.Role.ID || (source.CapabilityVersion != 0 && source.CapabilityVersion != 1) {
		return granteffect.Set{}, nil, kaname.ErrCanonicalSourceInvalid
	}
	if !work.Charge(1 + len(source.Role.Rules)) {
		return granteffect.Set{}, nil, kaname.ErrSourceReadLimit
	}
	proposed := granteffect.Binding{
		SourceID: string(b.ID), Role: *source.Role, Scope: scope, Target: b.Target,
		Recipient: target, Subjects: []domain.Subject{target}, CapabilityVersion: source.CapabilityVersion,
	}
	if _, err := validateProposed(proposed); err != nil {
		return granteffect.Set{}, nil, err
	}
	return bundle.Compile(proposed), &proposed, nil
}
