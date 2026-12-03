// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type registrationFoldSource struct {
	domain.MembershipTuple
	condition granteffect.Condition
}

type registrationCarrierKey struct {
	id        domain.AccessBindingID
	recipient domain.Subject
}

// An issuer receipt proves an actor source. It cannot explain an arbitrary
// recipient's projected ancestor tuple. Work only from the held NEW census.
func (d *initialRegistrationDecision) checkFoldedGrantSources(ctx context.Context, at time.Time, work *granteffect.ProofBudget) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d == nil || d.capture == nil || d.capture.initialRegistrationBindingCensus == nil ||
		d.capture.source == nil || !d.capture.source.sealed || work == nil {
		return kaname.ErrSourceUnconfirmed
	}
	c := d.capture
	life := c.source.lifetime
	if life == nil || !life.valid(life.writer, life.bundle) || !life.at.Equal(at) {
		return kaname.ErrSourceUnconfirmed
	}
	return d.checkRegistrationAncestorCensus(ctx, at, work)
}

func (d *initialRegistrationDecision) checkRegistrationAncestorCensus(ctx context.Context, at time.Time, work *granteffect.ProofBudget) error {
	c := d.capture
	bundle := c.source.lifetime.bundle
	if !d.effects.accountOwner.Complete() || d.effects.accountOwner.Identity() != bundle.Identity() || at.IsZero() || len(c.image.New.ParentAccountIDs) != 1 || len(c.ancestors) != 3 {
		return kaname.ErrSourceUnconfirmed
	}
	scopes := initialRegistrationBindingScopes(c.image.New.ParentProjectID, c.image.New.ParentAccountIDs[0])
	// Only edges of the verified registration path may act as topology.
	// In particular, project -> cluster is optional and cannot be invented.
	pointers := make(map[domain.MembershipTuple]bool)
	for _, ancestor := range c.image.Ancestors {
		if len(ancestor.Path) < 2 {
			continue
		}
		last := ancestor.Path[len(ancestor.Path)-1]
		for _, scope := range scopes {
			if scope.Type == last.From && last.Pointer == last.To {
				pointers[domain.MembershipTuple{Object: scope.Type + ":" + scope.ID,
					Relation: last.Pointer, User: last.To + ":" + ancestor.Object.ObjectID}] = true
			}
		}
	}

	return checkInitialObjectAncestorFacts(ctx, c, &d.effects, at, work, scopes, scopes[1], pointers, c.image,
		func(d granteffect.Direct) granteffect.MetadataDelta {
			return bundle.CompileInitialRegistrationDirect(d, c.image)
		})
}

func checkInitialObjectAncestorFacts(ctx context.Context, c *initialRegistrationCapture, effects *initialRegistrationGrantEffects, at time.Time, work *granteffect.ProofBudget, scopes []domain.ScopeAnchor, account domain.ScopeAnchor, pointers map[domain.MembershipTuple]bool, image any, direct func(granteffect.Direct) granteffect.MetadataDelta) error {
	return checkHeldObjectAncestorFacts(ctx, c, effects, at, work, scopes, account, pointers, image, direct,
		append(slices.Clone(c.additionalAccountOwners), c.accountOwner))
}

func checkHeldObjectAncestorFacts(ctx context.Context, c *initialRegistrationCapture, effects *initialRegistrationGrantEffects, at time.Time, work *granteffect.ProofBudget, scopes []domain.ScopeAnchor, account domain.ScopeAnchor, pointers map[domain.MembershipTuple]bool, image any, direct func(granteffect.Direct) granteffect.MetadataDelta, existingOwners []granteffect.Direct) error {
	return checkHeldObjectAncestorFactsWithScopeSelf(ctx, c, effects, at, work, scopes, account, pointers, image, direct, existingOwners, nil)
}

// standingScopeSelf receives only folded, active tuples whose source was
// confirmed against the exact scope-self target member in this census.
func checkHeldObjectAncestorFactsWithScopeSelf(ctx context.Context, c *initialRegistrationCapture, effects *initialRegistrationGrantEffects, at time.Time, work *granteffect.ProofBudget, scopes []domain.ScopeAnchor, account domain.ScopeAnchor, pointers map[domain.MembershipTuple]bool, image any, direct func(granteffect.Direct) granteffect.MetadataDelta, existingOwners []granteffect.Direct, standingScopeSelf func(initialRegistrationLedgerHolder)) error {
	bundle := c.source.lifetime.bundle
	accountless := account == (domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID})
	if at.IsZero() || !slices.EqualFunc(c.ancestors, scopes, func(ancestor initialRegistrationAncestorSources, scope domain.ScopeAnchor) bool {
		return ancestor.coordinate == scope
	}) {
		return kaname.ErrSourceUnconfirmed
	}
	if accountless {
		if len(scopes) != 1 || scopes[0] != account || len(existingOwners) != 0 || c.accountOwner != (granteffect.Direct{}) {
			return kaname.ErrSourceUnconfirmed
		}
	} else if !effects.accountOwner.Complete() || effects.accountOwner.Identity() != bundle.Identity() {
		return kaname.ErrSourceUnconfirmed
	}
	count := len(c.bindings) + len(c.ledgerHolders) + len(effects.scopeRelations) + len(effects.clusterAdmins) + len(effects.bindings)
	inputBytes := 0
	for _, ancestor := range c.ancestors {
		count += len(ancestor.facts)
	}
	if count > granteffect.MaxEffects || !work.Charge(1+count) {
		return kaname.ErrSourceReadLimit
	}

	folded := make(map[registrationFoldSource]bool)
	for _, ancestor := range c.ancestors {
		for _, row := range ancestor.facts {
			if err := ctx.Err(); err != nil {
				return err
			}
			inputBytes += len(row.value)
			if inputBytes > granteffect.MaxInputBytes || !work.Charge(1+len(row.value)/64) {
				return kaname.ErrSourceReadLimit
			}
			var f initialRegistrationFact
			if json.Unmarshal(row.value, &f) != nil || f.ObjectType != ancestor.coordinate.Type || f.ObjectID != ancestor.coordinate.ID ||
				!nativeQuestionToken(f.Relation) || f.Subject == "" || f.Condition == nil || f.Params == nil {
				return kaname.ErrSourceUnconfirmed
			}
			key := registrationFoldSource{MembershipTuple: domain.MembershipTuple{
				Object: f.ObjectType + ":" + f.ObjectID, Relation: f.Relation, User: f.Subject,
			}}
			if *f.Condition != "" {
				if !nativeQuestionToken(*f.Condition) {
					return kaname.ErrSourceUnconfirmed
				}
				raw, err := json.Marshal(f.Params)
				if err != nil {
					return kaname.ErrSourceUnconfirmed
				}
				key.condition = granteffect.Condition{Name: *f.Condition, Parameters: string(raw)}
			} else if len(f.Params) != 0 {
				return kaname.ErrSourceUnconfirmed
			}
			if folded[key] {
				return kaname.ErrSourceUnconfirmed
			}
			folded[key] = true
		}
	}

	live := make(map[domain.MembershipTuple]bool)
	if !accountless && (account.Type != "account" || c.accountOwner.ObjectType != "account" || c.accountOwner.ObjectID != account.ID) {
		return kaname.ErrSourceUnconfirmed
	}
	owners := make(map[domain.MembershipTuple]granteffect.Direct, 1+len(c.additionalAccountOwners))
	for _, source := range existingOwners {
		tuple := initialRelationTuple(source)
		if source.ObjectType != "account" || source.Relation != "owner" || source.Recipient.Type != domain.SubjectTypeUser ||
			!folded[registrationFoldSource{MembershipTuple: tuple}] || live[tuple] {
			return kaname.ErrSourceUnconfirmed
		}
		owners[tuple], live[tuple] = source, true
	}
	for _, grant := range effects.clusterAdmins {
		if !grant.effects.Complete() || grant.effects.Identity() != bundle.Identity() {
			return kaname.ErrSourceUnconfirmed
		}
		if grant.folded && (grant.expiresAt == nil || grant.expiresAt.After(at)) {
			live[initialRelationTuple(grant.source)] = true
		}
	}
	roleless := make(map[registrationCarrierKey]domain.MembershipTuple)
	for _, grant := range effects.scopeRelations {
		if !grant.effects.Complete() || grant.effects.Identity() != bundle.Identity() {
			return kaname.ErrSourceUnconfirmed
		}
		if grant.emitted {
			key := registrationCarrierKey{id: grant.binding.ID, recipient: grant.source.Recipient}
			tuple := initialRelationTuple(grant.source)
			roleless[key] = tuple
			if grant.folded && registrationActiveBinding(grant.binding, at) {
				live[tuple] = true
			}
		}
	}

	legacy := make(map[domain.AccessBindingID]bool)
	for _, carrier := range c.bindings {
		if len(carrier.authoredRules) == 0 && len(carrier.binding.Role.Rules) == 0 {
			legacy[domain.AccessBindingID(carrier.binding.SourceID)] = true
		}
	}
	roles := make(map[registrationCarrierKey]*initialRegistrationBindingGrant)
	for i := range effects.bindings {
		g := &effects.bindings[i]
		roles[registrationCarrierKey{id: domain.AccessBindingID(g.binding.SourceID), recipient: g.binding.Recipient}] = g
	}

	// Compile each distinct typed tuple once, retaining its condition. The
	// result only establishes irrelevance or bounds an independently sourced
	// grant. A nonempty result by itself cannot authorize the physical fact.
	cache := make(map[registrationFoldSource]granteffect.Set)
	totalEffects := 0
	// The compiler also traverses the held image for every distinct direct
	// source, including sources whose resulting set has zero effects.
	imageJSON, err := json.Marshal(image)
	if err != nil {
		return kaname.ErrSourceUnconfirmed
	}
	if len(imageJSON) > granteffect.MaxInputBytes || !work.Charge(1+len(imageJSON)/64) {
		return kaname.ErrSourceReadLimit
	}
	compile := func(key registrationFoldSource) (granteffect.Set, error) {
		if set, ok := cache[key]; ok {
			return set, nil
		}
		typ, id, ok := resourceFoldCoordinate(key.Object)
		subject, valid := registrationFoldSubject(key.User)
		if !ok || !valid || !nativeQuestionToken(key.Relation) {
			return granteffect.Set{}, kaname.ErrSourceUnconfirmed
		}
		if !work.Charge(1 + len(imageJSON)/64) {
			return granteffect.Set{}, kaname.ErrSourceReadLimit
		}
		delta := direct(granteffect.Direct{SourceID: "registration_ancestor",
			ObjectType: typ, ObjectID: id, Relation: key.Relation, Recipient: subject, Condition: key.condition})
		n, b, steps := delta.After.Cost()
		totalEffects += n
		inputBytes += b
		if totalEffects > granteffect.MaxEffects || inputBytes > granteffect.MaxInputBytes || !work.Charge(1+steps) {
			return granteffect.Set{}, kaname.ErrSourceReadLimit
		}
		if !delta.Before.Complete() || !delta.After.Complete() || delta.After.Identity() != bundle.Identity() {
			return granteffect.Set{}, kaname.ErrSourceUnconfirmed
		}
		cache[key] = delta.After
		return delta.After, nil
	}

	members := registrationMemberProof{capture: c, work: work, accountOwners: owners}
	for _, h := range c.ledgerHolders {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := registrationFoldSource{MembershipTuple: h.tuple}
		// A retired row cannot explain a surviving physical fact. Its exact
		// folded tuple (if any) is still checked below against all live sources.
		if h.binding.Status.Validate() != nil || (h.binding.Status != domain.AccessBindingStatusRevoked && h.binding.RevokedAt != nil) {
			return kaname.ErrSourceUnconfirmed
		}
		if h.binding.Status == domain.AccessBindingStatusRevoked ||
			(h.binding.ExpiresAt != nil && !h.binding.ExpiresAt.After(at)) {
			continue
		}
		carrier := registrationCarrierKey{id: h.binding.ID, recipient: h.recipient}
		// The owner binding writes the same account.owner as the canonical
		// account row. A ledger holder for a different role or recipient
		// cannot claim that source merely by repeating its tuple.
		owner, canonicalOwner := owners[h.tuple]
		ownerBinding := h.member == (domain.ResourceRef{}) && canonicalOwner && h.binding.RoleID == domain.OwnerRoleID &&
			h.binding.Scope == domain.ScopeAccount && scopeAnchorFor(h.binding) == (domain.ScopeAnchor{Type: "account", ID: owner.ObjectID}) && h.recipient == owner.Recipient &&
			h.binding.Target.AllInScope && len(h.binding.Target.Resources) == 0
		if pointers[h.tuple] || ownerBinding || (h.member == (domain.ResourceRef{}) && roleless[carrier] == h.tuple) {
			continue
		}
		want, err := compile(key)
		if err != nil {
			return err
		}
		n, _, _ := want.Cost()
		if n == 0 {
			continue
		}
		g := roles[carrier]
		if !work.Charge(1 + len(h.role.Permissions) + len(h.binding.Subjects)) {
			return kaname.ErrSourceReadLimit
		}
		scopeSelf := false
		if h.member != (domain.ResourceRef{}) {
			scopeSelf, err = members.confirmWithScopeSelf(ctx, h, g, at)
			if err != nil {
				return err
			}
		} else {
			if g == nil || !legacy[h.binding.ID] || !registrationLegacyScopeHolder(h, g) {
				return kaname.ErrSourceUnconfirmed
			}
			for _, have := range []granteffect.Set{g.authored, g.materialized} {
				res := work.Prove(have, want)
				if res.Reason == grantcoverage.ReasonWorkLimit || res.Reason == grantcoverage.ReasonLimit {
					return kaname.ErrSourceReadLimit
				}
				if res.Status != grantcoverage.Proved {
					return kaname.ErrSourceUnconfirmed
				}
			}
		}
		if registrationActiveBinding(h.binding, at) {
			live[h.tuple] = true
			if standingScopeSelf != nil && scopeSelf && folded[key] {
				standingScopeSelf(h)
			}
		}
	}
	for key := range folded {
		if err := ctx.Err(); err != nil {
			return err
		}
		if key.condition == (granteffect.Condition{}) && (pointers[key.MembershipTuple] || live[key.MembershipTuple]) {
			continue
		}
		set, err := compile(key)
		if err != nil {
			return err
		}
		if n, _, _ := set.Cost(); n != 0 {
			return kaname.ErrSourceUnconfirmed
		}
	}
	return ctx.Err()
}

func registrationActiveBinding(b domain.AccessBinding, at time.Time) bool {
	return b.Status == domain.AccessBindingStatusActive && b.RevokedAt == nil && (b.ExpiresAt == nil || b.ExpiresAt.After(at))
}

func registrationFoldSubject(ref string) (domain.Subject, bool) {
	typ, id, ok := strings.Cut(ref, ":")
	if typ == string(domain.SubjectTypeGroup) {
		id, ok = strings.CutSuffix(id, "#member")
	}
	s := domain.Subject{Type: domain.SubjectType(typ), ID: domain.SubjectID(id)}
	return s, ok && nativeQuestionToken(id) && s.Validate() == nil && domain.FGASubjectRef(typ, id) == ref
}

// A scope ledger with a named legacy role can only emit relations derived by
// the canonical scope producer. The caller also proves coverage of the
// exact physical effect and requires this carrier's RC projection checkpoint.
func registrationLegacyScopeHolder(h initialRegistrationLedgerHolder, grant *initialRegistrationBindingGrant) bool {
	b, role := h.binding, h.role
	scope := scopeAnchorFor(b)
	if h.member != (domain.ResourceRef{}) || role.ID == "" || role.ID != b.RoleID || role.ID != grant.binding.Role.ID ||
		role.Lifecycle.State != domain.RoleLifecycleDeclared || len(role.Rules) != 0 || len(role.Permissions) == 0 ||
		len(b.Target.Resources) != 0 || grant.binding.Scope != scope || h.tuple.Object != scope.Type+":"+scope.ID ||
		!slices.Contains(b.Subjects, h.recipient) || h.tuple.User != domain.FGASubjectRef(string(h.recipient.Type), string(h.recipient.ID)) {
		return false
	}
	for _, relation := range authzmap.BindingScopeRelations(scope.Type, role) {
		if string(relation) == h.tuple.Relation {
			return true
		}
	}
	return false
}
