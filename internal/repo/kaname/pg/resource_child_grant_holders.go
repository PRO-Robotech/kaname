// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

func (i *childRegistrationGrantInventory) captureHolders(ctx context.Context) error {
	refs := slices.SortedFunc(maps.Keys(i.topology.ancestors), compareChildRegistrationRefs)
	ancestors := make([]initialRegistrationAncestorSources, 0, len(refs))
	facts := make(map[domain.MembershipTuple]bool)
	holders := 0
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return err
		}
		node := i.topology.ancestors[ref]
		if err := i.captureProducerSources(ctx, ref, false); err != nil {
			return err
		}
		if _, err := i.parents.source.read(ctx, i.parents.tx, resourceSourceKey{kind: resourceSourceRegistrationScopes, typ: ref.Type, id: ref.ID}); err != nil {
			return err
		}
		ancestors = append(ancestors, node.sources)
		holders += len(node.sources.holders)
		if holders > granteffect.MaxEffects || len(node.sources.facts) > granteffect.MaxEffects-len(facts) {
			return kaname.ErrSourceReadLimit
		}
		if err := childRegistrationIndexFacts(ref, node.sources.facts, facts); err != nil {
			return err
		}
	}
	rows, err := i.parents.captureInitialRegistrationLedgerHolders(ctx, ancestors)
	if err != nil {
		return err
	}
	bindings := make(map[string]bool)
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		typ, id, _ := resourceFoldCoordinate(row.tuple.Object)
		node := i.topology.ancestors[domain.ResourceRef{Type: typ, ID: id}]
		subjects, captured := i.parents.source.entries[resourceSourceKey{kind: resourceSourceBindingSubjects, typ: "binding", id: string(row.binding.ID)}]
		if !captured {
			return kaname.ErrSourceUnconfirmed
		}
		entry, err := childRegistrationClassifyHolder(row, node.object, facts[row.tuple], len(subjects) != 0)
		if err != nil {
			return err
		}
		i.holders = append(i.holders, entry)
		bindings[string(row.binding.ID)] = true
	}
	return i.carriers.captureBindings(ctx, i.parents, bindings)
}

// Retain a physical fact even when its ledger population is empty. Only the
// exact unconditional tuple is evidence of the materialization of a holder.
func childRegistrationIndexFacts(ref domain.ResourceRef, rows []resourceSourceRow, facts map[domain.MembershipTuple]bool) error {
	decoded, err := resourceDecodeRows[initialRegistrationFact](rows)
	if err != nil {
		return err
	}
	for _, fact := range decoded {
		if fact.ObjectType != ref.Type || fact.ObjectID != ref.ID || fact.Subject == "" || !nativeQuestionToken(fact.Relation) ||
			fact.Condition == nil || fact.Params == nil || (*fact.Condition == "" && len(fact.Params) != 0) {
			return kaname.ErrSourceUnconfirmed
		}
		key := domain.MembershipTuple{Object: ref.Type + ":" + ref.ID, Relation: fact.Relation, User: fact.Subject}
		if _, duplicate := facts[key]; duplicate {
			return kaname.ErrSourceUnconfirmed
		}
		facts[key] = *fact.Condition == ""
	}
	return nil
}

func childRegistrationClassifyHolder(row initialRegistrationLedgerHolder, object domain.MirrorObject, folded, haveSubjects bool) (childRegistrationFactHolder, error) {
	var entry childRegistrationFactHolder
	if object.ObjectID == "" || row.binding.ID == "" || row.binding.Status.Validate() != nil ||
		(row.member != (domain.ResourceRef{}) && (row.member.Type != object.ObjectType || row.member.ID != object.ObjectID)) {
		return entry, kaname.ErrSourceUnconfirmed
	}
	entry = childRegistrationFactHolder{row: row, folded: folded, roleless: row.binding.RoleID == "",
		subjectPresent: haveSubjects && row.recipient != (domain.Subject{})}
	b := row.binding
	if entry.roleless {
		anchor := scopeAnchorFor(b)
		if !b.System || !domain.IsScopeAnchorKind(anchor.Type) || b.Scope.ValidateAgainst(anchor.Type, anchor.ID) != nil ||
			len(b.Target.Resources) != 0 || row.member != (domain.ResourceRef{}) || row.role.ID != "" ||
			row.tuple.Object != anchor.Type+":"+anchor.ID || row.tuple.Relation != b.GrantedRelation {
			return childRegistrationFactHolder{}, kaname.ErrSourceUnconfirmed
		}
	} else if b.GrantedRelation != "" || row.role.ID != b.RoleID {
		return childRegistrationFactHolder{}, kaname.ErrSourceUnconfirmed
	}
	return entry, nil
}

func (i *childRegistrationGrantInventory) captureRolePredicates(ctx context.Context) ([]string, error) {
	containers := make(map[string]bool)
	for _, id := range slices.Sorted(maps.Keys(i.carriers.roles)) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := i.captureChildRolePredicates(ctx, id, containers); err != nil {
			return nil, err
		}
	}
	return slices.Sorted(maps.Keys(containers)), nil
}

func (i *childRegistrationGrantInventory) captureChildRolePredicates(ctx context.Context, id string, containers map[string]bool) error {
	roleRows := 0
	keys := append(registrationRoleSourceKeys(domain.RoleID(id), true),
		resourceSourceKey{kind: resourceSourceRoleRuleRefs, typ: "role", id: id})
	for _, key := range keys {
		rows, err := i.parents.source.read(ctx, i.parents.tx, key)
		if err != nil {
			return err
		}
		roleRows += len(rows)
		if roleRows > maxProjectionRows {
			return kaname.ErrSourceReadLimit
		}
		if key.kind == resourceSourceRoleSelectors {
			if err := i.captureProjectedChildContainers(ctx, i.topology.child.ObjectType, rows, containers); err != nil {
				return err
			}
		}
	}
	return nil
}

func (i *childRegistrationGrantInventory) captureProjectedChildContainers(ctx context.Context, child string, rows []resourceSourceRow, containers map[string]bool) error {
	selectors, err := resourceDecodeRows[struct {
		ObjectTypes    []string `json:"object_types"`
		Container      string   `json:"container_type"`
		ContainerModel string   `json:"container_object_type"`
	}](rows)
	if err != nil {
		return err
	}
	for _, selector := range selectors {
		if !slices.Contains(selector.ObjectTypes, child) || selector.Container == "" {
			continue
		}
		if !nativeQuestionToken(selector.ContainerModel) {
			return kaname.ErrSourceUnconfirmed
		}
		catalog, err := i.parents.catalog(ctx, selector.Container)
		if err != nil {
			return err
		}
		selected, known := catalog.selected()
		if !known || !selected.live || selected.identity.Dotted != selector.Container || selected.identity.ObjectType != selector.ContainerModel {
			return kaname.ErrSourceUnconfirmed
		}
		containers[selector.ContainerModel] = true
	}
	return ctx.Err()
}
