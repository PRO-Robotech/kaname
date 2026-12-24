// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// MembershipResumeAuthorityWriter is the signed operation's internal reader.
// HeldMembershipResume must confirm the suspended pair on its current active
// incarnation and supply the complete returning effect at the final clock.
// An empty effect is allowed only after that comparison. Physical carrier
// discovery alone cannot implement this port.
//
// MembershipResumeIssuer returns a view of the same transaction, fenced bundle
// and final clock. Both its native checks and positive source census must
// exclude paths suspended for the issuer, including through a group owner or
// a tenant target. Independent current platform authority remains available.
type MembershipResumeAuthorityWriter interface {
	kaname.SemanticAuthorityWriter
	HeldMembershipResume(context.Context, domain.Subject, grantsource.MembershipResumePair, time.Time) (MembershipResumeGrantSources, error)
	MembershipResumeIssuer(context.Context, domain.Subject, time.Time) (kaname.SemanticAuthorityWriter, error)
}

type MembershipResumeGrantSources struct {
	Pair         grantsource.MembershipResumePair
	AccountOwner domain.UserID
	DecisionAt   time.Time
	Bindings     []MembershipResumeBindingGrant
	Direct       []MembershipResumeDirectGrant
	Folded       []MembershipResumeFoldedGrant
}

// Added, when supplied, is the exact part returning from the held carrier.
// A nil Added requires authority for the entire compiled carrier. This
// also covers partial overlap when an exact difference is not representable.
// The policy verifies that an Added set is covered by the compiled source.
type MembershipResumeBindingGrant struct {
	Source      grantsource.MembershipResumeBinding
	EffectOwner domain.AccountID
	Projection  granteffect.ProjectionCheckpoint
	Added       *granteffect.Set
}

type MembershipResumeDirectGrant struct {
	Source      granteffect.Direct
	Scope       domain.ScopeAnchor
	EffectOwner domain.AccountID
	ExpiresAt   *time.Time
	Added       *granteffect.Set
}

type MembershipResumeFoldedGrant struct {
	MembershipResumeDirectGrant
	Carrier grantsource.MembershipResumeBinding
	// A cluster binding can leave a role-produced tuple on a tenant object.
	// Its projection and the exact tuple producer are confirmed under the fence.
	Projection granteffect.ProjectionCheckpoint
}

// RequireMembershipResumeGrant proves account.editor and the entire returning
// effect. The issuer view and source confirmation come from the signed writer,
// never from the resume request or from an ordinary physical issuer census.
func RequireMembershipResumeGrant(ctx context.Context, w MembershipResumeAuthorityWriter, actor domain.Subject,
	pair grantsource.MembershipResumePair, work *granteffect.ProofBudget,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(pair.UserID)}
	if w == nil || w.AuthorityFence() == nil || w.AuthorityFence().Mode() != kaname.AuthorityFenceGlobal ||
		w.AuthorityFence().DecisionAt().IsZero() || w.SemanticBundle().Validate() != nil || work == nil {
		return unavailable()
	}
	if actor.Validate() != nil || actor.ID == "*" || (actor.Type != domain.SubjectTypeUser && actor.Type != domain.SubjectTypeServiceAccount) ||
		target.Validate() != nil || target.ID == "*" || actor == target || pair.MembershipID == "" ||
		!domain.IsAccountID(string(pair.AccountID)) || pair.Incarnation == "" || pair.Revision <= 0 {
		return kaname.ErrSourceUnconfirmed
	}
	bundle, at := w.SemanticBundle(), w.AuthorityFence().DecisionAt()
	issuer, err := w.MembershipResumeIssuer(ctx, actor, at)
	if err != nil {
		return err
	}
	if !membershipResumeDecisionMatches(w, bundle, at) || !membershipResumeDecisionMatches(issuer, bundle, at) {
		return kaname.ErrSourceUnconfirmed
	}
	allowed, err := check(ctx, issuer, actor, "editor", "account:"+string(pair.AccountID))
	if err != nil {
		return err
	}
	if !allowed {
		return denied()
	}
	sources, err := w.HeldMembershipResume(ctx, actor, pair, at)
	if err != nil {
		return err
	}
	if sources.Pair != pair || !sources.DecisionAt.Equal(at) || sources.AccountOwner == "" || sources.AccountOwner == pair.UserID ||
		!membershipResumeDecisionMatches(w, bundle, at) || !membershipResumeDecisionMatches(issuer, bundle, at) {
		return kaname.ErrSourceUnconfirmed
	}
	total := len(sources.Bindings) + len(sources.Direct) + len(sources.Folded)
	if total > granteffect.MaxEffects || !work.Charge(total) {
		return kaname.ErrSourceReadLimit
	}
	proof := membershipResumeProof{issuer: issuer, actor: actor, bundle: bundle, at: at, work: work}
	for _, row := range sources.Bindings {
		if err := ctx.Err(); err != nil {
			return err
		}
		source := row.Source
		if !membershipResumeCarrier(source, target, row.EffectOwner) || !source.DependsOnMembership(pair.AccountID, row.EffectOwner) {
			return kaname.ErrCanonicalSourceInvalid
		}
		if source.Binding.ExpiresAt != nil && !source.Binding.ExpiresAt.After(at) {
			continue
		}
		if source.Role != nil {
			if err := requireMembershipResumeProjection(bundle, source, row.Projection, work); err != nil {
				return err
			}
		}
		effect, _, err := compileIdentityRestoreBinding(bundle, target, source.BindingSource, source.Anchor, work)
		if err != nil {
			return err
		}
		if err := proof.require(ctx, source.Anchor, source.Binding.RoleID, effect, row.Added); err != nil {
			return err
		}
	}
	for _, row := range sources.Direct {
		if row.Source.Recipient != target || row.EffectOwner != pair.AccountID || row.Scope.Type == "cluster" {
			return kaname.ErrCanonicalSourceInvalid
		}
		if err := proof.requireDirect(ctx, row); err != nil {
			return err
		}
	}
	for _, row := range sources.Folded {
		carrier := row.Carrier
		clusterTenant := carrier.Anchor.Type == "cluster" && row.EffectOwner != ""
		depends := carrier.DependsOnMembership(pair.AccountID, row.EffectOwner) ||
			(clusterTenant && row.EffectOwner == pair.AccountID)
		if !membershipResumeCarrier(carrier, target, row.EffectOwner) || !depends ||
			row.Scope != carrier.Anchor || row.Source.Recipient != carrier.Recipient ||
			row.Source.SourceID != string(carrier.Binding.ID) || carrier.Binding.Status != domain.AccessBindingStatusActive {
			return kaname.ErrCanonicalSourceInvalid
		}
		if carrier.Binding.ExpiresAt != nil && !carrier.Binding.ExpiresAt.After(at) {
			// A retained fact cannot be revived by an expired producer.
			return kaname.ErrSourceUnconfirmed
		}
		if (row.ExpiresAt == nil) != (carrier.Binding.ExpiresAt == nil) ||
			(row.ExpiresAt != nil && !row.ExpiresAt.Equal(*carrier.Binding.ExpiresAt)) {
			return kaname.ErrCanonicalSourceInvalid
		}
		if clusterTenant {
			if !membershipResumeTenantTuple(row) {
				return kaname.ErrCanonicalSourceInvalid
			}
			if err := requireMembershipResumeProjection(bundle, carrier, row.Projection, work); err != nil {
				return err
			}
		}
		if err := proof.requireDirect(ctx, row.MembershipResumeDirectGrant); err != nil {
			return err
		}
	}
	if !membershipResumeDecisionMatches(w, bundle, at) || !membershipResumeDecisionMatches(issuer, bundle, at) {
		return kaname.ErrSourceUnconfirmed
	}
	return ctx.Err()
}

func membershipResumeDecisionMatches(w kaname.SemanticAuthorityWriter, bundle *granteffect.Bundle, at time.Time) bool {
	return w != nil && w.SemanticBundle() == bundle && w.SemanticRelationChecker() != nil && w.AuthorityFence() != nil &&
		w.AuthorityFence().Mode() == kaname.AuthorityFenceGlobal && w.AuthorityFence().DecisionAt().Equal(at)
}

func membershipResumeCarrier(source grantsource.MembershipResumeBinding, target domain.Subject, effectOwner domain.AccountID) bool {
	b := source.Binding
	if b.ID == "" || b.Validate() != nil || !slices.Contains(b.Subjects, source.Recipient) || b.RevokedAt != nil ||
		(b.Status != domain.AccessBindingStatusActive && b.Status != domain.AccessBindingStatusPending) ||
		source.Anchor.Type != string(b.ResourceType) || source.Anchor.ID != b.ResourceID ||
		(effectOwner != "" && !domain.IsAccountID(string(effectOwner))) {
		return false
	}
	switch source.Anchor.Type {
	case "cluster":
		if source.AnchorAccount != "" {
			return false
		}
	case "account":
		if string(source.AnchorAccount) != source.Anchor.ID {
			return false
		}
	case "project":
		if !domain.IsAccountID(string(source.AnchorAccount)) {
			return false
		}
	default:
		return false
	}
	if source.Recipient.IsGroup() {
		return domain.IsAccountID(string(source.CarrierAccount))
	}
	return source.Recipient == target && source.CarrierAccount == ""
}

func membershipResumeTenantTuple(row MembershipResumeFoldedGrant) bool {
	switch row.Source.ObjectType {
	case "", "cluster", "iam_cluster", "iam_user", "user", "iam_fgaproxy":
		return false
	case "account":
		return row.Source.ObjectID == string(row.EffectOwner)
	}
	id := row.Source.ObjectID
	return id != "" && !strings.ContainsAny(id, ":#*") &&
		!strings.ContainsFunc(id, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

func requireMembershipResumeProjection(bundle *granteffect.Bundle, carrier grantsource.MembershipResumeBinding,
	checkpoint granteffect.ProjectionCheckpoint, work *granteffect.ProofBudget,
) error {
	role := carrier.Role
	if role == nil || role.ID == "" || role.ID != carrier.Binding.RoleID || role.ResourceVersion == "" {
		return kaname.ErrSourceUnconfirmed
	}
	if !work.Charge(1 + len(role.Rules)) {
		return kaname.ErrSourceReadLimit
	}
	projection, err := bundle.Projection(*role)
	if err != nil || checkpoint != projection.Checkpoint {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

type membershipResumeProof struct {
	issuer kaname.SemanticAuthorityWriter
	actor  domain.Subject
	bundle *granteffect.Bundle
	at     time.Time
	work   *granteffect.ProofBudget
	proof  *initialRegistrationProof
}

func (p *membershipResumeProof) requireDirect(ctx context.Context, row MembershipResumeDirectGrant) error {
	if row.Source.Condition != (granteffect.Condition{}) {
		return kaname.ErrSourceUnconfirmed
	}
	if row.ExpiresAt != nil && !row.ExpiresAt.After(p.at) {
		return nil
	}
	return p.require(ctx, row.Scope, "", p.bundle.CompileDirect(row.Source), row.Added)
}

func (p *membershipResumeProof) require(ctx context.Context, scope domain.ScopeAnchor, role domain.RoleID, full granteffect.Set, added *granteffect.Set) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !domain.IsScopeAnchorKind(scope.Type) || domain.DeriveFromResourceType(scope.Type).ValidateAgainst(scope.Type, scope.ID) != nil {
		return kaname.ErrCanonicalSourceInvalid
	}
	effect := full
	if !full.Complete() || full.Identity() != p.bundle.Identity() {
		return kaname.ErrSourceUnconfirmed
	}
	n, _, steps := full.Cost()
	if !p.work.Charge(n + steps) {
		return kaname.ErrSourceReadLimit
	}
	if added != nil {
		if !added.Complete() || added.Identity() != p.bundle.Identity() {
			return kaname.ErrSourceUnconfirmed
		}
		effect = *added
		n, _, steps = effect.Cost()
		if !p.work.Charge(n + steps) {
			return kaname.ErrSourceReadLimit
		}
		if n != 0 {
			covered, err := selectorMoveCoverage(p.work, full, effect)
			if err != nil {
				return err
			}
			if !covered {
				return kaname.ErrSourceUnconfirmed
			}
		}
	}
	if n == 0 {
		return nil
	}
	for _, cell := range effect.Effects() {
		if cell.Kind == granteffect.ApplyAccessLabel && !userUnblockExactApplyReader(p.issuer) {
			return kaname.ErrSourceUnconfirmed
		}
	}
	if p.proof == nil {
		census, err := CollectWitnessedLowerBound(ctx, p.issuer, p.actor)
		if err != nil {
			return err
		}
		p.proof = &initialRegistrationProof{WitnessedLowerBound: census,
			standing: make(map[registrationGrantCoordinate]bool), apply: make(map[registrationLabelCoordinate]bool)}
	}
	return requireInitialRegistrationEffect(ctx, p.issuer, p.proof, p.work, scope, role, effect)
}
