// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"errors"
	"maps"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzplan"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// CheckServingParity compares the held Check/List closure and the physical
// NEW child edges to the named model graph. References use model types. The
// binding census supplies container types from its projected nested selectors.
func (r *ChildRegistrationEffects) CheckServingParity(flat, stored []domain.ResourceRef, containerTypes []string, work *ProofBudget) error {
	mismatch := errors.New("child registration serving ancestry differs from the named model")
	if r == nil || r.compiler == nil || len(flat) != len(r.graph)-1 {
		return mismatch
	}
	if !work.Charge(1 + len(flat) + len(stored) + len(containerTypes)) {
		return ErrUnionLimit
	}
	byType := make(map[string]map[string]bool)
	for ref, node := range r.graph {
		if ref == r.root {
			continue
		}
		if byType[node.model] == nil {
			byType[node.model] = make(map[string]bool)
		}
		byType[node.model][ref.ID] = true
	}
	seen := make(map[domain.ResourceRef]bool, len(flat))
	for _, ref := range flat {
		if !byType[ref.Type][ref.ID] || seen[ref] {
			return mismatch
		}
		seen[ref] = true
	}
	if err := r.checkServingFactPaths(byType, work); err != nil {
		return err
	}
	storedByType := make(map[string]map[string]bool)
	for _, ref := range stored {
		if !seen[ref] || storedByType[ref.Type][ref.ID] {
			return mismatch
		}
		if storedByType[ref.Type] == nil {
			storedByType[ref.Type] = make(map[string]bool)
		}
		storedByType[ref.Type][ref.ID] = true
	}
	for _, typ := range containerTypes {
		if !work.Charge(1 + len(byType[typ]) + len(storedByType[typ])) {
			return ErrUnionLimit
		}
		// A nested selector reads the child's stored links, not the whole
		// flattened closure reached by following a link again.
		if !maps.Equal(byType[typ], storedByType[typ]) {
			return errors.New("child registration nested selector ancestry differs from stored edges")
		}
	}
	return nil
}

func (r *ChildRegistrationEffects) checkServingFactPaths(byType map[string]map[string]bool, work *ProofBudget) error {
	root := r.graph[r.root]
	type atom struct{ query, sourceType, sourceRelation string }
	matched := make(map[atom]map[string]bool)
	paths := make(map[string]map[string]bool)
	for _, d := range r.compiler.derivations {
		if !work.Charge(1) {
			return ErrUnionLimit
		}
		if d.ObjectType != root.model || d.Kind != authzplan.AtomFact || len(d.Path) == 0 {
			continue
		}
		key := authzmodel.EffectPathKey(d.Path)
		destinations, done := paths[key]
		if !done {
			var err error
			destinations, err = r.childPathDestinations(d.Path, work)
			if err != nil {
				return err
			}
			paths[key] = destinations
		}
		if !work.Charge(1 + len(destinations)) {
			return ErrUnionLimit
		}
		a := atom{d.Relation, d.SourceType, d.SourceRelation}
		if matched[a] == nil {
			matched[a] = make(map[string]bool)
		}
		maps.Copy(matched[a], destinations)
	}
	for a, ids := range matched {
		if !work.Charge(1 + len(ids) + len(byType[a.sourceType])) {
			return ErrUnionLimit
		}
		// Check/List use the leaf's type and relation. Another path to a
		// node of that type is insufficient for this particular atomic use.
		if !maps.Equal(ids, byType[a.sourceType]) {
			return errors.New("child registration inherited fact paths differ from serving scopes")
		}
	}
	return nil
}

func (r *ChildRegistrationEffects) childPathDestinations(path []authzmodel.EffectHop, work *ProofBudget) (map[string]bool, error) {
	frontier := map[domain.ResourceRef]bool{r.root: true}
	for _, h := range path {
		next := make(map[domain.ResourceRef]bool)
		for ref := range frontier {
			pointers := r.graph[ref].Pointers
			if !work.Charge(1 + len(pointers)) {
				return nil, ErrUnionLimit
			}
			for _, p := range pointers {
				if p.Relation == h.Pointer && r.graph[p.Parent].model == h.To {
					next[p.Parent] = true
				}
			}
		}
		frontier = next
	}
	ids := make(map[string]bool, len(frontier))
	for ref := range frontier {
		ids[ref.ID] = true
	}
	return ids, nil
}
