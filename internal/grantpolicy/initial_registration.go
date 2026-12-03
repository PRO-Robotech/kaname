// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// InitialRegistrationGrant is one held carrier's effect for one recipient on
// NEW. Binding is the authored role carrier, if any. Materialized also needs
// proof when the current projection differs from the authored rules.
type InitialRegistrationGrant struct {
	// Scope carries the independently held serving anchor for a direct child effect.
	Scope        domain.ScopeAnchor
	Recipient    domain.Subject
	Binding      *granteffect.Binding
	Authored     granteffect.Set
	Materialized *granteffect.Set
	ExpiresAt    *time.Time
}

type registrationGrantCoordinate struct {
	scope domain.ScopeAnchor
	role  domain.RoleID
}

type registrationLabelCoordinate struct {
	scope      domain.ScopeAnchor
	definition domain.AccessLabelDefinitionID
}

type initialRegistrationProof struct {
	WitnessedLowerBound
	standing map[registrationGrantCoordinate]bool
	apply    map[registrationLabelCoordinate]bool
}

// RequireInitialRegistrationGrant checks the entire held NEW effect. The
// storage writer supplies complete, independently held carriers and an issuer
// writer bound to the same DecisionAt. A pending carrier is a proposed grant
// here. The issuer census, by contrast, admits only effective sources.
func RequireInitialRegistrationGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, project domain.ScopeAnchor, work *granteffect.ProofBudget, changes []InitialRegistrationGrant) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if actor.Type != domain.SubjectTypeServiceAccount || domain.ScopeProject.ValidateAgainst(project.Type, project.ID) != nil {
		return unavailable()
	}
	return requireInitialObjectGrant(ctx, w, actor, project, work, changes)
}

// RequireChildRegistrationGrant proves each new effect on its own held scope.
// The child writer supplies those scopes from canonical carriers and the
// selected create certificate, and binds the human actor to the final clock.
func RequireChildRegistrationGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, work *granteffect.ProofBudget, changes []InitialRegistrationGrant) error {
	if actor.Type != domain.SubjectTypeUser || actor.Validate() != nil || actor.ID == "*" || work == nil ||
		w == nil || w.AuthorityFence() == nil || w.AuthorityFence().DecisionAt().IsZero() || w.SemanticBundle() == nil {
		return unavailable()
	}
	if len(changes) == 0 {
		return ctx.Err()
	}
	for _, change := range changes {
		scope := change.Scope
		if !domain.IsScopeAnchorKind(scope.Type) || domain.DeriveFromResourceType(scope.Type).ValidateAgainst(scope.Type, scope.ID) != nil ||
			(change.Binding != nil && change.Binding.Scope != scope) {
			return unavailable()
		}
	}
	return requireInitialObjectGrant(ctx, w, actor, domain.ScopeAnchor{}, work, changes)
}

func requireInitialObjectGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, ownerScope domain.ScopeAnchor, work *granteffect.ProofBudget, changes []InitialRegistrationGrant) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if w == nil || w.SemanticBundle() == nil || w.AuthorityFence() == nil || w.AuthorityFence().DecisionAt().IsZero() ||
		actor.Validate() != nil || actor.ID == "*" || work == nil || len(changes) == 0 {
		return unavailable()
	}
	if len(changes) > granteffect.MaxEffects || !work.Charge(len(changes)) {
		return kaname.ErrSourceReadLimit
	}

	at, identity := w.AuthorityFence().DecisionAt(), w.SemanticBundle().Identity()
	var proof *initialRegistrationProof
	for _, change := range changes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if change.ExpiresAt != nil && !change.ExpiresAt.After(at) {
			continue
		}
		scope, role := ownerScope, domain.RoleID("")
		if ownerScope == (domain.ScopeAnchor{}) {
			scope = change.Scope
		}
		if change.Recipient.Validate() != nil || !change.Authored.Complete() || change.Authored.Identity() != identity {
			return unavailable()
		}
		if binding := change.Binding; binding != nil {
			if !work.Charge(1 + len(binding.Subjects) + len(binding.Role.Rules)) {
				return kaname.ErrSourceReadLimit
			}
			if _, err := validateProposed(*binding); err != nil {
				return err
			}
			recipients, err := domain.NormalizeSubjects(binding.Subjects, "", "")
			if err != nil || binding.Recipient != change.Recipient || !slices.Contains(recipients, change.Recipient) {
				return unavailable()
			}
			scope, role = binding.Scope, binding.Role.ID
		}
		authoredCount, _, _ := change.Authored.Cost()
		materializedCount := 0
		if previous := change.Materialized; previous != nil {
			if change.Binding == nil || !previous.Complete() || previous.Identity() != identity {
				return unavailable()
			}
			materializedCount, _, _ = previous.Cost()
		}
		if authoredCount+materializedCount == 0 {
			continue
		}
		if proof == nil {
			p, err := CollectWitnessedLowerBound(ctx, w, actor)
			if err != nil {
				return err
			}
			proof = &initialRegistrationProof{WitnessedLowerBound: p,
				standing: make(map[registrationGrantCoordinate]bool), apply: make(map[registrationLabelCoordinate]bool)}
		}
		if err := requireInitialRegistrationCarrier(ctx, w, proof, work, scope, role, change); err != nil {
			return err
		}
	}

	return ctx.Err()
}

func requireInitialRegistrationCarrier(ctx context.Context, w kaname.SemanticAuthorityWriter, p *initialRegistrationProof, work *granteffect.ProofBudget, scope domain.ScopeAnchor, role domain.RoleID, change InitialRegistrationGrant) error {
	authoredCount, _, _ := change.Authored.Cost()
	if authoredCount != 0 {
		if err := requireInitialRegistrationEffect(ctx, w, p, work, scope, role, change.Authored); err != nil {
			return err
		}
	}
	if change.Materialized == nil {
		return nil
	}
	materializedCount, _, _ := change.Materialized.Cost()
	if materializedCount == 0 {
		return nil
	}
	// Named BindRole vouches for the current authored role. A projected
	// residual can share that proof only if it is contained in that role.
	if authoredCount != 0 {
		covered, err := selectorMoveCoverage(work, change.Authored, *change.Materialized)
		if err != nil || covered {
			return err
		}
	}
	return requireInitialRegistrationEffect(ctx, w, p, work, scope, "", *change.Materialized)
}

func requireInitialRegistrationEffect(ctx context.Context, w kaname.SemanticAuthorityWriter, p *initialRegistrationProof, work *granteffect.ProofBudget, scope domain.ScopeAnchor, role domain.RoleID, wanted granteffect.Set) error {
	if !p.valid(w) {
		return unavailable()
	}
	n, _, _ := wanted.Cost()
	if !work.Charge(n) {
		return kaname.ErrSourceReadLimit
	}
	issuerEffects, _, _ := p.effects.Cost()
	for _, effect := range wanted.Effects() {
		if effect.Kind != granteffect.ApplyAccessLabel {
			continue
		}
		key := registrationLabelCoordinate{scope: effect.Anchor, definition: effect.DefinitionID}
		if p.apply[key] {
			continue
		}
		if !work.Charge(1 + issuerEffects + len(p.census.Bindings)) {
			return kaname.ErrSourceReadLimit
		}
		caps := []domain.GrantCapabilityRule{{Kind: domain.GrantCapabilityApplyAccessLabel, DefinitionID: effect.DefinitionID}}
		if err := requireProposedAccessLabelCapabilities(ctx, w, p.WitnessedLowerBound, effect.Anchor, caps); err != nil {
			return err
		}
		p.apply[key] = true
	}
	key := registrationGrantCoordinate{scope: scope, role: role}
	explicit, seen := p.standing[key]
	if !seen {
		// Admin, CreateBinding and BindRole each inspect held issuer effects.
		// Price the scans once for this coordinate, within the same decision.
		if !work.Charge(1 + 3*issuerEffects + len(p.admin) + len(p.census.Structural.Direct)) {
			return kaname.ErrSourceReadLimit
		}
		var err error
		explicit, err = scopeBindingAuthority(ctx, w, p.WitnessedLowerBound, scope, role)
		if err != nil {
			return err
		}
		p.standing[key] = explicit
	}
	if explicit {
		return nil
	}
	covered, err := selectorMoveCoverage(work, p.effects, wanted)
	if err != nil {
		return err
	}
	if !covered {
		return p.insufficient()
	}
	return nil
}
