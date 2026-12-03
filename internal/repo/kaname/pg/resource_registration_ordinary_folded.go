// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
)

func (c *ordinaryRegistrationEffectCensus) captureFoldedEffects(ctx context.Context, tuple service.RelationTuple, program registrationSemanticProgram) error {
	root := c.recipients.topology.coordinate
	coordinate := registrationProgramCoordinate{Type: root.Type, ID: root.ID}
	old, next, err := registrationFoldProjection(coordinate, tuple, program.Before.Facts, program.FoldImages)
	if err != nil {
		return err
	}
	c.foldedBefore, c.foldedAfter = make(map[registrationFoldSource]bool), make(map[registrationFoldSource]bool)
	for _, ancestor := range c.recipients.ancestors {
		key := ancestor.coordinate
		if !c.before[key] && !c.after[key] {
			continue
		}
		for _, row := range ancestor.facts {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !c.work.Charge(1 + len(row.value)/64) {
				return kaname.ErrSourceReadLimit
			}
			var fact registrationProgramFact
			if json.Unmarshal(row.value, &fact) != nil || fact.Type != key.Type || fact.ID != key.ID {
				return kaname.ErrSourceUnconfirmed
			}
			if key == root && old != nil && fact.Relation == old.Relation && fact.Subject == old.Subject {
				// The signed fold supplies this coordinate's NEW image below.
				if err := c.addFolded(key, fact, c.before[key], false); err != nil {
					return err
				}
				continue
			}
			if err := c.addFolded(key, fact, c.before[key], c.after[key]); err != nil {
				return err
			}
		}
	}
	if next != nil && c.after[root] {
		if err := c.addFolded(root, *next, false, true); err != nil {
			return err
		}
	}
	if len(c.foldedBefore)+len(c.foldedAfter) > granteffect.MaxEffects {
		return kaname.ErrSourceReadLimit
	}
	return ctx.Err()
}

func (c *ordinaryRegistrationEffectCensus) addFolded(coordinate domain.ScopeAnchor, fact registrationProgramFact, before, after bool) error {
	key, err := ordinaryRegistrationFoldKey(fact)
	if err != nil {
		return err
	}
	if (before && c.foldedBefore[key]) || (after && c.foldedAfter[key]) {
		return kaname.ErrSourceUnconfirmed
	}
	if before {
		c.foldedBefore[key] = true
	}
	if after {
		c.foldedAfter[key] = true
		node := c.recipients.topology.nodes[coordinate]
		if node == nil {
			return kaname.ErrSourceUnconfirmed
		}
		// The typed image already verified this unconditional pointer and its
		// target. It transports effects of the target's actual recipients.
		if _, pointer := node.policy.Pointer(fact.Relation); pointer {
			c.explained[key] = true
		}
	}
	return nil
}

func ordinaryRegistrationFoldKey(fact registrationProgramFact) (registrationFoldSource, error) {
	key := registrationFoldSource{MembershipTuple: domain.MembershipTuple{
		Object: fact.Type + ":" + fact.ID, Relation: fact.Relation, User: fact.Subject,
	}}
	if fact.Condition == nil || fact.Params == nil || !nativeQuestionToken(fact.Relation) || fact.Subject == "" {
		return key, kaname.ErrSourceUnconfirmed
	}
	if *fact.Condition == "" {
		if len(fact.Params) != 0 {
			return key, kaname.ErrSourceUnconfirmed
		}
		return key, nil
	}
	encoded, err := json.Marshal(fact.Params)
	if err != nil || !nativeQuestionToken(*fact.Condition) {
		return key, kaname.ErrSourceUnconfirmed
	}
	key.condition = granteffect.Condition{Name: *fact.Condition, Parameters: string(encoded)}
	return key, nil
}

func (c *ordinaryRegistrationEffectCensus) confirmFoldedSources(ctx context.Context) error {
	holders := make(map[domain.MembershipTuple][]initialRegistrationLedgerHolder)
	for _, h := range c.recipients.ledgerHolders {
		holders[h.tuple] = append(holders[h.tuple], h)
	}
	keys := slices.Collect(maps.Keys(c.foldedAfter))
	slices.SortFunc(keys, func(a, b registrationFoldSource) int {
		if order := cmp.Compare(a.Object, b.Object); order != 0 {
			return order
		}
		if order := cmp.Compare(a.Relation, b.Relation); order != 0 {
			return order
		}
		if order := cmp.Compare(a.User, b.User); order != 0 {
			return order
		}
		if order := cmp.Compare(a.condition.Name, b.condition.Name); order != 0 {
			return order
		}
		return cmp.Compare(a.condition.Parameters, b.condition.Parameters)
	})
	var facts *catalog.Facts
	heldAncestors := make(map[domain.ScopeAnchor]map[registrationFoldSource]bool)
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return err
		}
		if c.explained[key] {
			continue
		}
		source, err := ordinaryRegistrationFoldDirect(key)
		if err != nil {
			return err
		}
		delta := c.change.Direct(source, c.foldedBefore[key], true)
		n, _, steps := delta.After.Cost()
		b, _, beforeSteps := delta.Before.Cost()
		if !c.work.Charge(1 + n + b + beforeSteps + steps) {
			return kaname.ErrSourceReadLimit
		}
		unchanged, err := c.prove(delta.Before, delta.After)
		if err != nil {
			return err
		}
		if unchanged {
			// Existing unproven producer provenance is relevant only when
			// the new program would rely on it to give a larger effect.
			continue
		}
		proved := false
		for _, holder := range holders[key.MembershipTuple] {
			if key.condition != (granteffect.Condition{}) {
				continue
			}
			if !c.foldedBefore[key] {
				// An existing ancestor fact can reach a NEW root without any
				// OLD effect at the root. Only a typed member on that held
				// ancestor may explain the newly reachable physical tuple.
				coordinate := domain.ScopeAnchor{Type: source.ObjectType, ID: source.ObjectID}
				node := c.recipients.topology.nodes[coordinate]
				if coordinate == c.recipients.topology.coordinate || node == nil ||
					node.object.ObjectID != coordinate.ID || !c.after[coordinate] ||
					holder.member != (domain.ResourceRef{Type: node.object.ObjectType, ID: coordinate.ID}) {
					continue
				}
				if heldAncestors[coordinate] == nil {
					held, err := c.heldOrdinaryAncestorFolds(ctx, coordinate)
					if err != nil {
						return err
					}
					heldAncestors[coordinate] = held
				}
				if !heldAncestors[coordinate][key] {
					continue
				}
			}
			matched, err := c.confirmOrdinaryLedgerHolder(ctx, holder, source, &facts)
			if err != nil {
				return err
			}
			if matched {
				proved = true
				break
			}
		}
		if !proved {
			return kaname.ErrSourceUnconfirmed
		}
	}
	return ctx.Err()
}

func (c *ordinaryRegistrationEffectCensus) heldOrdinaryAncestorFolds(ctx context.Context, coordinate domain.ScopeAnchor) (map[registrationFoldSource]bool, error) {
	capture := c.recipients.source
	if capture == nil || !capture.sealed {
		return nil, kaname.ErrSourceUnconfirmed
	}
	// The writer rechecked these physical rows under the source guards before
	// the final clock. The signed root program cannot supply this witness.
	rows, captured := capture.entries[resourceSourceKey{kind: resourceSourcePointerFacts, typ: coordinate.Type, id: coordinate.ID}]
	if !captured {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if len(rows) > granteffect.MaxEffects {
		return nil, kaname.ErrSourceReadLimit
	}
	held := make(map[registrationFoldSource]bool, len(rows))
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !c.work.Charge(1 + len(row.value)/64) {
			return nil, kaname.ErrSourceReadLimit
		}
		var fact registrationProgramFact
		if json.Unmarshal(row.value, &fact) != nil || fact.Type != coordinate.Type || fact.ID != coordinate.ID {
			return nil, kaname.ErrSourceUnconfirmed
		}
		key, err := ordinaryRegistrationFoldKey(fact)
		if err != nil || held[key] {
			return nil, kaname.ErrSourceUnconfirmed
		}
		held[key] = true
	}
	return held, nil
}

func ordinaryRegistrationFoldDirect(key registrationFoldSource) (granteffect.Direct, error) {
	typ, id, found := resourceFoldCoordinate(key.Object)
	recipient, valid := registrationFoldSubject(key.User)
	if !found || !valid {
		return granteffect.Direct{}, kaname.ErrSourceUnconfirmed
	}
	return granteffect.Direct{
		SourceID: "registration-fold-observation", ObjectType: typ, ObjectID: id, Relation: key.Relation,
		Recipient: recipient, Condition: key.condition,
	}, nil
}

func (c *ordinaryRegistrationEffectCensus) confirmOrdinaryLedgerHolder(ctx context.Context, holder initialRegistrationLedgerHolder,
	source granteffect.Direct, facts **catalog.Facts,
) (bool, error) {
	if !registrationActiveBinding(holder.binding, c.at) || !slices.Contains(holder.binding.Subjects, holder.recipient) {
		return false, ctx.Err()
	}
	if !c.work.Charge(1) {
		return false, kaname.ErrSourceReadLimit
	}
	key := registrationCarrierKey{id: holder.binding.ID, recipient: holder.recipient}
	carrier, ok := c.roles[key]
	if !ok || !c.recipients.projections[holder.binding.RoleID] {
		return false, nil
	}
	if holder.member == (domain.ResourceRef{}) {
		if !registrationLegacyScopeHolder(holder, &initialRegistrationBindingGrant{binding: carrier.binding}) {
			return false, nil
		}
	} else {
		matches, err := c.confirmOrdinaryMember(ctx, holder, facts)
		if err != nil || !matches {
			return false, err
		}
	}
	wanted := c.change.ScopedDirect(source, carrier.binding.Scope, false, true).After
	effects, _, steps := wanted.Cost()
	if !c.work.Charge(1 + effects + steps) {
		return false, kaname.ErrSourceReadLimit
	}
	for _, declared := range []granteffect.Set{carrier.authored.After, carrier.materialized.After} {
		covers, err := c.prove(declared, wanted)
		if err != nil || !covers {
			return false, err
		}
	}
	return true, nil
}

func (c *ordinaryRegistrationEffectCensus) confirmOrdinaryMember(ctx context.Context, holder initialRegistrationLedgerHolder,
	facts **catalog.Facts,
) (bool, error) {
	object, have := c.recipients.objects[holder.member]
	ancestors, captured := c.recipients.members[holder.member]
	if !have || !captured || holder.role.ID != holder.binding.RoleID {
		return false, nil
	}
	source := c.recipients.source
	rows, held := source.entries[resourceSourceKey{kind: resourceSourceObjectMembers, typ: holder.member.Type, id: holder.member.ID}]
	if !held {
		return false, kaname.ErrSourceUnconfirmed
	}
	if *facts == nil {
		raw := source.lifetime.bundle.CanonicalCatalog()
		if !c.work.Charge(1 + len(raw)/64) {
			return false, kaname.ErrSourceReadLimit
		}
		var halves catalog.Halves
		if json.Unmarshal(raw, &halves) != nil {
			return false, kaname.ErrSourceUnconfirmed
		}
		var err error
		*facts, err = catalog.NewFacts(halves)
		if err != nil {
			return false, err
		}
	}
	projection := bindingScopeFrom(*facts, holder.binding, holder.role)
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if !c.work.Charge(1 + len(row.value)/64) {
			return false, kaname.ErrSourceReadLimit
		}
		var m struct {
			Binding domain.AccessBindingID    `json:"binding_id"`
			Role    domain.RoleID             `json:"role_id"`
			FP      string                    `json:"rule_fp"`
			Type    string                    `json:"object_type"`
			ID      string                    `json:"object_id"`
			Status  domain.VerificationStatus `json:"verification_status"`
		}
		if json.Unmarshal(row.value, &m) != nil || m.Type != holder.member.Type || m.ID != holder.member.ID {
			return false, kaname.ErrSourceUnconfirmed
		}
		if m.Binding != holder.binding.ID {
			continue
		}
		member := domain.TargetMember{
			BindingID: m.Binding, RoleID: m.Role, RuleFP: m.FP, ObjectType: m.Type, ObjectID: m.ID, VerificationStatus: m.Status,
		}
		if !c.work.Charge(1 + len(holder.binding.Subjects)*len(projection.Selectors)) {
			return false, kaname.ErrSourceReadLimit
		}
		proved, err := reconcile.ProducesTargetMemberTuple(*facts, projection, object, ancestors, member, holder.tuple)
		if err != nil || proved {
			return proved, err
		}
	}
	return false, ctx.Err()
}
