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

// RegistrationGrantEffect is the held OLD and NEW effect of one source for one
// recipient. OLD must be backed by the held effective carrier or its own pending
// source. A projected residual cannot use the named authored role shortcut.
type RegistrationGrantEffect struct {
	Binding   *granteffect.Binding
	SourceID  string
	Recipient domain.Subject
	Scope     domain.ScopeAnchor
	Delta     granteffect.MetadataDelta
	ExpiresAt *time.Time
	Pending   bool
	Projected bool
}

// RequireResourceRegistrationGrant checks extensions using previous rights of
// the same recipient and the verified module issuer's own held authority.
func RequireResourceRegistrationGrant(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject, work *granteffect.ProofBudget, effects []RegistrationGrantEffect) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if w == nil || w.SemanticBundle() == nil || w.AuthorityFence() == nil || w.AuthorityFence().DecisionAt().IsZero() ||
		actor.Type != domain.SubjectTypeServiceAccount || actor.Validate() != nil || actor.ID == "*" || work == nil {
		return unavailable()
	}
	if len(effects) > granteffect.MaxEffects || !work.Charge(len(effects)) {
		return kaname.ErrSourceReadLimit
	}
	at, identity := w.AuthorityFence().DecisionAt(), w.SemanticBundle().Identity()
	perRecipient := make(map[domain.Subject][]RegistrationGrantEffect)
	live := make([]RegistrationGrantEffect, 0, len(effects))
	totalEffects, totalBytes := 0, 0
	for _, effect := range effects {
		if err := ctx.Err(); err != nil {
			return err
		}
		if effect.ExpiresAt != nil && !effect.ExpiresAt.After(at) {
			continue
		}
		if effect.SourceID == "" || effect.Recipient.Validate() != nil ||
			!domain.IsScopeAnchorKind(effect.Scope.Type) ||
			domain.DeriveFromResourceType(effect.Scope.Type).ValidateAgainst(effect.Scope.Type, effect.Scope.ID) != nil {
			return unavailable()
		}
		if b := effect.Binding; b != nil {
			if b.SourceID != effect.SourceID || b.Recipient != effect.Recipient || b.Scope != effect.Scope {
				return unavailable()
			}
			if !work.Charge(1 + len(b.Subjects) + len(b.Role.Rules)) {
				return kaname.ErrSourceReadLimit
			}
			recipients, err := domain.NormalizeSubjects(b.Subjects, "", "")
			if err != nil || !slices.Contains(recipients, b.Recipient) {
				return unavailable()
			}
			if _, err := validateProposed(*b); err != nil {
				return err
			}
		} else if effect.Projected {
			return unavailable()
		}
		before, after := effect.Delta.Before, effect.Delta.After
		bc, bb, bs := before.Cost()
		ac, ab, as := after.Cost()
		totalEffects += bc + ac
		totalBytes += bb + ab
		if totalEffects > granteffect.MaxEffects || totalBytes > granteffect.MaxInputBytes || !work.Charge(1+bs+as) {
			return kaname.ErrSourceReadLimit
		}
		if !before.Complete() || !after.Complete() || before.Identity() != identity || after.Identity() != identity {
			return unavailable()
		}
		if bc != 0 {
			perRecipient[effect.Recipient] = append(perRecipient[effect.Recipient], effect)
		}
		if ac != 0 {
			live = append(live, effect)
		}
	}

	var proof *initialRegistrationProof
	for _, effect := range live {
		if err := ctx.Err(); err != nil {
			return err
		}
		previous, err := registrationPreviousEffects(work, perRecipient[effect.Recipient], effect)
		if err != nil {
			return err
		}
		covered, err := selectorMoveCoverage(work, previous, effect.Delta.After)
		if err != nil {
			return err
		}
		if covered {
			continue
		}
		if proof == nil {
			p, err := CollectWitnessedLowerBound(ctx, w, actor)
			if err != nil {
				return err
			}
			proof = &initialRegistrationProof{
				WitnessedLowerBound: p,
				standing:            make(map[registrationGrantCoordinate]bool),
				apply:               make(map[registrationLabelCoordinate]bool),
			}
		}
		if err := requireRegistrationExpansion(ctx, w, proof, work, effect, previous); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func registrationPreviousEffects(work *granteffect.ProofBudget, previous []RegistrationGrantEffect, next RegistrationGrantEffect) (granteffect.Set, error) {
	if !work.Charge(len(previous)) {
		return granteffect.Set{}, kaname.ErrSourceReadLimit
	}
	var old granteffect.UnionBuilder
	for _, carrier := range previous {
		if (carrier.Pending && carrier.SourceID != next.SourceID) ||
			(carrier.ExpiresAt != nil && (next.ExpiresAt == nil || carrier.ExpiresAt.Before(*next.ExpiresAt))) {
			continue
		}
		count, _, _ := carrier.Delta.Before.Cost()
		if !work.Charge(count) {
			return granteffect.Set{}, kaname.ErrSourceReadLimit
		}
		if err := old.Add(carrier.Delta.Before); err != nil {
			return granteffect.Set{}, err
		}
	}
	return old.Build(), nil
}

func requireRegistrationExpansion(ctx context.Context, w kaname.SemanticAuthorityWriter, proof *initialRegistrationProof, work *granteffect.ProofBudget, effect RegistrationGrantEffect, previous granteffect.Set) error {
	if !proof.valid(w) {
		return unavailable()
	}
	role := domain.RoleID("")
	if effect.Binding != nil && !effect.Projected {
		role = effect.Binding.Role.ID
	}
	next := effect.Delta.After
	n, _, _ := next.Cost()
	issuerCount, issuerBytes, _ := proof.effects.Cost()
	if !work.Charge(n) {
		return kaname.ErrSourceReadLimit
	}
	for _, grant := range next.Effects() {
		if grant.Kind != granteffect.ApplyAccessLabel {
			continue
		}
		key := registrationLabelCoordinate{scope: grant.Anchor, definition: grant.DefinitionID}
		if proof.apply[key] {
			continue
		}
		if !work.Charge(1 + issuerCount + len(proof.census.Bindings)) {
			return kaname.ErrSourceReadLimit
		}
		caps := []domain.GrantCapabilityRule{{Kind: domain.GrantCapabilityApplyAccessLabel, DefinitionID: grant.DefinitionID}}
		if err := requireProposedAccessLabelCapabilities(ctx, w, proof.WitnessedLowerBound, grant.Anchor, caps); err != nil {
			return err
		}
		proof.apply[key] = true
	}
	key := registrationGrantCoordinate{scope: effect.Scope, role: role}
	explicit, checked := proof.standing[key]
	if !checked {
		if !work.Charge(1 + 3*issuerCount + len(proof.admin) + len(proof.census.Structural.Direct)) {
			return kaname.ErrSourceReadLimit
		}
		var err error
		explicit, err = scopeBindingAuthority(ctx, w, proof.WitnessedLowerBound, effect.Scope, role)
		if err != nil {
			return err
		}
		proof.standing[key] = explicit
	}
	if explicit {
		return nil
	}
	oldCount, oldBytes, _ := previous.Cost()
	if oldCount+issuerCount > granteffect.MaxEffects || oldBytes+issuerBytes > granteffect.MaxInputBytes ||
		!work.Charge(oldCount+issuerCount) {
		return kaname.ErrSourceReadLimit
	}
	covered, err := selectorMoveCoverage(work, granteffect.Union(previous, proof.effects), next)
	if err != nil {
		return err
	}
	if !covered {
		return proof.insufficient()
	}
	return nil
}
