// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type initialRegistrationLedgerHolder struct {
	tuple     domain.MembershipTuple
	member    domain.ResourceRef
	binding   domain.AccessBinding
	role      domain.Role
	recipient domain.Subject
}

type initialRegistrationRelationGrant struct {
	binding domain.AccessBinding
	source  granteffect.Direct
	emitted bool
	folded  bool
	effects granteffect.Set
}

func initialSystemRelation(b domain.AccessBinding, recipient domain.Subject) (granteffect.Direct, bool) {
	scope := scopeAnchorFor(b)
	if b.RoleID != "" || !b.System || !nativeQuestionToken(b.GrantedRelation) || !domain.IsScopeAnchorKind(scope.Type) ||
		b.Scope.ValidateAgainst(scope.Type, scope.ID) != nil || b.Target.Validate() != nil || len(b.Target.Resources) != 0 ||
		recipient.Validate() != nil || !slices.Contains(b.Subjects, recipient) {
		return granteffect.Direct{}, false
	}
	return granteffect.Direct{
		SourceID: string(b.ID), ObjectType: scope.Type, ObjectID: scope.ID, Relation: b.GrantedRelation, Recipient: recipient,
	}, true
}

func initialRelationTuple(source granteffect.Direct) domain.MembershipTuple {
	return domain.MembershipTuple{User: domain.FGASubjectRef(string(source.Recipient.Type), string(source.Recipient.ID)),
		Object: source.ObjectType + ":" + source.ObjectID, Relation: source.Relation}
}

// Keep lifecycle and an independent folded match on every typed candidate.
// Nothing here can establish liveness at the final decision clock.
func (c *initialRegistrationCapture) relationGrantCandidates(ctx context.Context, work *granteffect.ProofBudget) ([]initialRegistrationRelationGrant, error) {
	if !work.Charge(len(c.ledgerHolders) + len(c.relationBindings)) {
		return nil, kaname.ErrSourceReadLimit
	}
	var grants []initialRegistrationRelationGrant
	folded := make(map[domain.MembershipTuple]bool)
	type coordinate struct {
		binding   domain.AccessBindingID
		recipient domain.Subject
	}
	candidates := make(map[coordinate]int)
	add := func(b domain.AccessBinding, source granteffect.Direct, emitted bool) error {
		// CompileDirect admits named direct subjects and group usersets.
		// Never reinterpret a wildcard or embedded userset as a named ID.
		if !nativeQuestionToken(string(source.Recipient.ID)) {
			return kaname.ErrSourceUnconfirmed
		}
		key := coordinate{b.ID, source.Recipient}
		if pos, known := candidates[key]; known {
			g := &grants[pos]
			// Both paths read the same canonical binding in the RR snapshot.
			if !emitted || g.emitted || g.source != source {
				return kaname.ErrSourceUnconfirmed
			}
			g.emitted = true
			return nil
		}
		if len(grants) >= granteffect.MaxEffects {
			return kaname.ErrSourceReadLimit
		}
		folded[initialRelationTuple(source)] = false
		candidates[key] = len(grants)
		grants = append(grants, initialRegistrationRelationGrant{binding: b, source: source, emitted: emitted})
		return nil
	}
	for _, b := range c.relationBindings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for _, recipient := range b.Subjects {
			if !work.Charge(1 + len(b.Subjects)) {
				return nil, kaname.ErrSourceReadLimit
			}
			source, ok := initialSystemRelation(b, recipient)
			if !ok {
				return nil, kaname.ErrSourceUnconfirmed
			}
			if err := add(b, source, false); err != nil {
				return nil, err
			}
		}
	}
	for _, holder := range c.ledgerHolders {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !work.Charge(1 + len(holder.binding.Subjects)) {
			return nil, kaname.ErrSourceReadLimit
		}
		source, ok := initialSystemRelation(holder.binding, holder.recipient)
		if ok && holder.member == (domain.ResourceRef{}) && initialRelationTuple(source) == holder.tuple {
			if err := add(holder.binding, source, true); err != nil {
				return nil, err
			}
		}
	}
	if len(grants) == 0 {
		return nil, nil
	}
	for _, ancestor := range c.ancestors {
		if !work.Charge(len(ancestor.facts)) {
			return nil, kaname.ErrSourceReadLimit
		}
		object := ancestor.coordinate.Type + ":" + ancestor.coordinate.ID
		for _, row := range ancestor.facts {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			var fact initialRegistrationFact
			if json.Unmarshal(row.value, &fact) != nil || fact.ObjectType != ancestor.coordinate.Type || fact.ObjectID != ancestor.coordinate.ID {
				return nil, kaname.ErrSourceUnconfirmed
			}
			tuple := domain.MembershipTuple{User: fact.Subject, Relation: fact.Relation, Object: object}
			if _, wanted := folded[tuple]; wanted && fact.Condition != nil && *fact.Condition == "" && fact.Params != nil && len(fact.Params) == 0 {
				folded[tuple] = true
			}
		}
	}
	for i := range grants {
		grants[i].folded = folded[initialRelationTuple(grants[i].source)]
	}
	return grants, nil
}

// Captures all ledger holders of ancestor facts before closing the RR
// snapshot. Several independent carriers can own the same folded tuple. A
// ledger row is a source to verify, even if its current subject no longer
// matches or its member predicate is empty.
func (p *resourceParentCapture) captureInitialRegistrationLedgerHolders(ctx context.Context, ancestors []initialRegistrationAncestorSources) ([]initialRegistrationLedgerHolder, error) {
	if p == nil || p.source == nil || p.source.sealed {
		return nil, kaname.ErrSourceUnconfirmed
	}
	type ledgerRow struct {
		selectorMoveLedgerHolder
		Source string `json:"source"`
	}
	var rows []ledgerRow
	ids := make(map[string]bool)
	for _, ancestor := range ancestors {
		held, err := resourceDecodeRows[ledgerRow](ancestor.holders)
		if err != nil {
			return nil, err
		}
		for _, row := range held {
			objectType, objectID, exact := resourceFoldCoordinate(row.Object)
			if !exact || objectType != ancestor.coordinate.Type || objectID != ancestor.coordinate.ID ||
				!nativeQuestionToken(string(row.Binding)) || !nativeQuestionToken(row.Relation) || row.User == "" {
				return nil, kaname.ErrSourceUnconfirmed
			}
			switch row.Source {
			case "binding":
				if row.MemberType != "" || row.MemberID != "" {
					return nil, kaname.ErrSourceUnconfirmed
				}
			case "member":
				module, resource, dotted := strings.Cut(row.MemberType, ".")
				if !dotted || strings.Contains(resource, ".") || !nativeQuestionToken(module) || !nativeQuestionToken(resource) ||
					row.MemberID != objectID {
					return nil, kaname.ErrSourceUnconfirmed
				}
			default:
				return nil, kaname.ErrSourceUnconfirmed
			}
			ids[string(row.Binding)] = true
			rows = append(rows, row)
		}
	}

	sources := resourceOutputCapture{bindings: make(map[string]domain.AccessBinding), roles: make(map[string]domain.Role)}
	if err := sources.captureBindings(ctx, p, ids); err != nil {
		return nil, err
	}
	holders := make([]initialRegistrationLedgerHolder, 0, len(rows))
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		binding, found := sources.bindings[string(row.Binding)]
		if !found || binding.ID != row.Binding || binding.Status.Validate() != nil {
			return nil, kaname.ErrSourceUnconfirmed
		}
		holder := initialRegistrationLedgerHolder{
			tuple:   domain.MembershipTuple{User: row.User, Relation: row.Relation, Object: row.Object},
			member:  domain.ResourceRef{Type: row.MemberType, ID: row.MemberID},
			binding: binding,
			role:    sources.roles[string(binding.RoleID)],
		}
		for _, subject := range binding.Subjects {
			if domain.FGASubjectRef(string(subject.Type), string(subject.ID)) == row.User {
				holder.recipient = subject
				break
			}
		}
		if holder.member.Type != "" {
			// Capture the complete member predicate once per object, including
			// the empty result if the matching ledger outlived membership.
			_, err := p.source.read(ctx, p.tx, resourceSourceKey{
				kind: resourceSourceObjectMembers, typ: holder.member.Type, id: holder.member.ID,
			})
			if err != nil {
				return nil, err
			}
		}
		holders = append(holders, holder)
	}
	return holders, ctx.Err()
}
