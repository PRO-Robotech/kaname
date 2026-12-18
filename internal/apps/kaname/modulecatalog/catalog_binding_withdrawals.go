// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package modulecatalog

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzplan"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/manifest"
)

// CatalogBindingWithdrawal describes a retained action that has lost an
// AtomBinding source in the published model. A projected role still able to
// grant the action over the same region through Available has lost nothing.
// Direct facts have independent origins and cannot be attributed to a role
// by a source name alone.
type CatalogBindingWithdrawal struct {
	ObjectType string // dotted catalog coordinate, as stored by role_verb
	Action     string
	Removed    []string
	Available  []string
}

func catalogBindingWithdrawals(module, oldText string, old, next catalog.Rows, newBundle *granteffect.Bundle) ([]CatalogBindingWithdrawal, error) {
	oldActions := make(map[string]bool)
	for _, verb := range old.Verbs {
		if verb.Module == module && verb.PerObject {
			oldActions[verbTriple(verb)] = true
		}
	}
	if len(oldActions) == 0 {
		return nil, nil
	}
	modelTypes := make(map[string]string)
	for _, resource := range next.Resources {
		if resource.Module == module {
			modelTypes[resourcePair(resource)] = resource.ObjectType
		}
	}
	var oldPlans *authzmodel.Plans
	var withdrawals []CatalogBindingWithdrawal
	for _, verb := range next.Verbs {
		if verb.Module != module || !verb.PerObject || !oldActions[verbTriple(verb)] {
			continue
		}
		if oldPlans == nil {
			var err error
			oldPlans, err = authzmodel.New(oldText)
			if err != nil {
				return nil, fmt.Errorf("разобрать головную модель для сравнения источников выдач: %w", err)
			}
		}
		dotted := verb.Module + "." + verb.Resource
		modelType := modelTypes[dotted]
		relation := manifest.VerbRelationName(verb.Verb)
		previous, err := oldPlans.Plan(modelType, relation)
		if err != nil {
			return nil, fmt.Errorf("прежний план %s.%s: %w", dotted, verb.Verb, err)
		}
		current, err := newBundle.Plan(modelType, relation)
		if err != nil {
			return nil, fmt.Errorf("новый план %s.%s: %w", dotted, verb.Verb, err)
		}
		before, err := catalogBindingSources(previous)
		if err != nil {
			return nil, err
		}
		available, err := catalogBindingSources(current)
		if err != nil {
			return nil, err
		}
		for source := range available {
			delete(before, source)
		}
		if len(before) != 0 {
			withdrawals = append(withdrawals, CatalogBindingWithdrawal{
				ObjectType: dotted, Action: verb.Verb,
				Removed: slices.Sorted(maps.Keys(before)), Available: slices.Sorted(maps.Keys(available)),
			})
		}
	}
	return withdrawals, nil
}

func catalogBindingSources(plan authzplan.Plan) (map[string]bool, error) {
	verbs := make(map[string]bool)
	for _, atom := range plan.Atoms {
		if atom.Kind != authzplan.AtomBinding {
			continue
		}
		// These are the same premises under which relverdict serves a role
		// source. An inherited grant is not valid as an unscoped role source.
		if atom.ParentType != "" || !authzplan.IsVerb(atom.Relation) {
			return nil, fmt.Errorf("план %s.%s содержит непригодный источник выдачи %q", plan.Type, plan.Relation, atom.Relation)
		}
		verbs[strings.TrimPrefix(atom.Relation, authzplan.VerbPrefix)] = true
	}
	return verbs, nil
}
