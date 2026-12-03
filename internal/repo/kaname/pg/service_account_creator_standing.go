// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

const serviceAccountCreatorRoleName domain.RoleName = "iam.service_account.creator"

// creatorGrantResidual separates rights that already cover the exact native
// child from additional grants. The creator role itself carries no authority
// to grant access to another subject. The caller has rechecked all source rows
// and projections and verified the method under the held writer.
func (r *serviceAccountCreationGrantReview) creatorGrantResidual(bundle *granteffect.Bundle, at time.Time, sources []grantpolicy.NativeCreationSource) ([]grantpolicy.NativeCreationSource, error) {
	c := r.census
	if c.actor.Type != domain.SubjectTypeServiceAccount || c.target.CreatedBy != c.actor || r.method != "service_account_creator" ||
		len(c.target.AccessLabels) != 0 {
		return sources, nil
	}
	if !r.work.Charge(len(c.held.ledgerHolders) + len(r.effects.bindings) + len(sources)) {
		return nil, kaname.ErrSourceReadLimit
	}
	creator := initialRelationTuple(granteffect.Direct{ObjectType: "account", ObjectID: string(c.account.ID), Relation: r.method, Recipient: c.actor})
	if len(c.held.ancestors) == 0 || c.held.ancestors[0].coordinate != r.scopes[0] {
		return nil, kaname.ErrSourceUnconfirmed
	}
	folded, err := c.held.ancestors[0].hasUnconditionalFact(r.method, creator.User)
	if err != nil {
		return nil, err
	}
	if !folded {
		return sources, nil
	}
	owner := c.held.accountOwner
	creatorBindings := make(map[string]bool)
	ownerBindings := make(map[string]bool)
	for _, h := range c.held.ledgerHolders {
		b := h.binding
		if !registrationActiveBinding(b, at) || scopeAnchorFor(b) != r.scopes[0] || !b.Target.AllInScope ||
			len(b.Target.Resources) != 0 || !bindingProjectionInSubjects(b) {
			continue
		}
		if h.tuple == creator && h.recipient == c.actor && isServiceAccountCreatorRole(h.role) {
			creatorBindings[string(b.ID)] = false
		}
		if h.tuple == initialRelationTuple(owner) && h.member == (domain.ResourceRef{}) && h.recipient == owner.Recipient &&
			b.RoleID == domain.OwnerRoleID && b.DeletionProtection && b.DelegationID == "" && b.ExpiresAt == nil &&
			len(b.Subjects) == 1 && b.Subjects[0] == owner.Recipient && isServiceAccountStandingOwnerRole(h.role) {
			ownerBindings[string(b.ID)] = false
		}
	}
	for _, g := range r.effects.bindings {
		id := g.binding.SourceID
		if _, candidate := creatorBindings[id]; candidate {
			own := g.binding.Recipient == c.actor
			if g.pending || g.projectionPending || g.differentProjection ||
				!isServiceAccountCreatorRole(g.binding.Role) || !creatorContinuationEffect(g.authored, c.target, own) {
				delete(creatorBindings, id)
			} else if own {
				creatorBindings[id] = true
			}
		}
	}
	for id, confirmed := range creatorBindings {
		if !confirmed {
			delete(creatorBindings, id)
		}
	}
	if len(creatorBindings) == 0 {
		return sources, nil
	}
	for _, g := range r.effects.bindings {
		id := g.binding.SourceID
		if _, candidate := ownerBindings[id]; !candidate {
			continue
		}
		if g.pending || g.projectionPending || g.differentProjection || g.binding.Recipient != owner.Recipient ||
			!isServiceAccountStandingOwnerRole(g.binding.Role) {
			delete(ownerBindings, id)
			continue
		}
		old := r.image.StandingServiceAccountBinding(g.binding)
		_, _, steps := old.Cost()
		if !r.work.Charge(1 + steps) {
			return nil, kaname.ErrSourceReadLimit
		}
		ok, err := r.proveStandingCoverage(old, g.authored)
		if err != nil {
			return nil, err
		}
		ownerBindings[id] = ok
	}
	return r.withoutStandingCreatorSources(bundle, at, sources, creatorBindings, ownerBindings)
}

func (r *serviceAccountCreationGrantReview) withoutStandingCreatorSources(bundle *granteffect.Bundle, at time.Time,
	sources []grantpolicy.NativeCreationSource, creatorBindings, ownerBindings map[string]bool,
) ([]grantpolicy.NativeCreationSource, error) {
	owner := r.census.held.accountOwner
	ownerCovers, err := r.standingSourceCovers(bundle, owner, r.effects.accountOwner)
	if err != nil {
		return nil, err
	}
	covered := make(map[granteffect.Direct]bool)
	if ownerCovers {
		covered[owner] = true
	}
	cluster := make(map[domain.MembershipTuple]initialRegistrationClusterAdmin)
	for _, g := range r.effects.clusterAdmins {
		if !g.folded || (g.expiresAt != nil && !g.expiresAt.After(at)) {
			continue
		}
		ok, err := r.standingSourceCovers(bundle, g.source, g.effects)
		if err != nil {
			return nil, err
		}
		if ok {
			covered[g.source] = true
			cluster[initialRelationTuple(g.source)] = g
		}
	}
	for _, g := range r.effects.scopeRelations {
		prior, ok := cluster[initialRelationTuple(g.source)]
		if !ok || !g.folded || !registrationActiveBinding(g.binding, at) ||
			(prior.expiresAt != nil && (g.binding.ExpiresAt == nil || g.binding.ExpiresAt.After(*prior.expiresAt))) {
			continue
		}
		ok, err := r.proveStandingCoverage(prior.effects, g.effects)
		if err != nil {
			return nil, err
		}
		if ok {
			covered[g.source] = true
		}
	}
	residual := sources[:0]
	for _, source := range sources {
		if source.Direct != nil && covered[*source.Direct] {
			continue
		}
		if source.Binding != nil && (creatorBindings[source.Binding.SourceID] || ownerBindings[source.Binding.SourceID]) {
			continue
		}
		residual = append(residual, source)
	}
	return residual, nil
}

func (r *serviceAccountCreationGrantReview) standingSourceCovers(bundle *granteffect.Bundle, source granteffect.Direct, effect granteffect.Set) (bool, error) {
	old := bundle.CompileDirect(source)
	_, _, steps := old.Cost()
	if !r.work.Charge(1 + steps) {
		return false, kaname.ErrSourceReadLimit
	}
	return r.proveStandingCoverage(old, effect)
}

func (r *serviceAccountCreationGrantReview) proveStandingCoverage(old, next granteffect.Set) (bool, error) {
	if !old.Complete() || !next.Complete() || old.Identity() != next.Identity() {
		return false, kaname.ErrSourceUnconfirmed
	}
	proof := r.work.Prove(old, next)
	if proof.Reason == grantcoverage.ReasonWorkLimit || proof.Reason == grantcoverage.ReasonLimit {
		return false, kaname.ErrSourceReadLimit
	}
	return proof.Status == grantcoverage.Proved, nil
}

func isServiceAccountStandingOwnerRole(role domain.Role) bool {
	rule, platform := granteffect.PlatformRoleWildcard(role)
	return platform && role.ID == domain.OwnerRoleID && role.Lifecycle.State == domain.RoleLifecycleDeclared &&
		role.ClusterID == domain.ClusterSingletonID && role.AccountID == "" && role.ProjectID == "" &&
		slices.Equal(rule.Verbs, []string{"*"})
}

func isServiceAccountCreatorRole(role domain.Role) bool {
	if role.ID != domain.SystemRoleID(serviceAccountCreatorRoleName) || role.Name != serviceAccountCreatorRoleName ||
		!role.IsSystem || role.OwnerModule != "" || role.Lifecycle.State != domain.RoleLifecycleDeclared ||
		role.ClusterID != domain.ClusterSingletonID || role.AccountID != "" || role.ProjectID != "" || len(role.Rules) != 2 {
		return false
	}
	var create, manage bool
	for _, rule := range role.Rules {
		if rule.Module != "iam" || !slices.Equal(rule.Resources, []string{"serviceAccount"}) || rule.Arm() != domain.ArmAnchor || len(rule.Children) != 0 {
			return false
		}
		if rule.CreatedBySubject {
			verbs := slices.Clone(rule.Verbs)
			slices.Sort(verbs)
			manage = slices.Equal(verbs, []string{"delete", "get", "list", "update"})
		} else {
			create = slices.Equal(rule.Verbs, []string{"create"})
		}
	}
	return create && manage
}

func creatorContinuationEffect(set granteffect.Set, target domain.ServiceAccount, isCreator bool) bool {
	if !set.Complete() {
		return false
	}
	effects := set.Effects()
	if !isCreator {
		return len(effects) == 0
	}
	verbs := make(map[string]bool, 4)
	creator := grantcoverage.Creator{Kind: grantcoverage.ExactCreator, Subject: target.CreatedBy}
	for _, e := range effects {
		if e.Kind != granteffect.Use || e.Type != "iam_service_account" || e.Action.Kind != grantcoverage.Verb {
			return false
		}
		if !slices.ContainsFunc(e.Constraints, func(c granteffect.Constraint) bool {
			return len(c.Path) == 0 && c.Type == e.Type && c.Region.Creator == creator &&
				c.Region.Objects.Kind == grantcoverage.ObjectIDs && slices.Equal(c.Region.Objects.IDs, []string{string(target.ID)})
		}) {
			return false
		}
		switch e.Action.Name {
		case "delete", "get", "list", "update":
			verbs[e.Action.Name] = true
		default:
			return false
		}
	}
	return len(verbs) == 4
}
