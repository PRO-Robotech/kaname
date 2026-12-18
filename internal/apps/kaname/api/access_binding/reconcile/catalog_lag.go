// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package reconcile

import (
	"context"
	"fmt"
	"sort"

	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// Only the compatibility transaction can rebuild the view from the live
// catalog. Captured FULL commands use their signed generation and applyDiff
// directly. Neither new grants nor a cold binding need this fallback.
type localCatalogStore interface {
	LocalCatalog() *catalog.Facts
	CurrentCoverage(context.Context, BindingScope) (*catalog.Facts, BindingScope, error)
}

// A bounded wildcard may lose a type even before selector matching. Recheck
// only existing active members missing from the replica's catalog. Feed the
// diff the intersection with the ledger, never a new member or a new tuple.
func (r *Reconciler) applyLocalDiff(ctx context.Context, s ReconcileStore, bs BindingScope, compiler *catalog.Facts, desired []DesiredMember, current []domain.TargetMember, emitted *emittedView, col *syncFGACollector, object *domain.MirrorObject, memo *ancestorMemo) error {
	if local, ok := s.(localCatalogStore); ok && len(current) > 0 {
		// Use the very same catalog that produced desired. A concurrent
		// refresh must not turn a local miss into evidence of withdrawal.
		missing := missingActiveMembers(local.LocalCatalog(), compiler, current, desired)
		if len(missing) > 0 {
			var err error
			desired, err = r.keepCovered(ctx, s, local, bs, desired, missing, emitted, object, memo)
			if err != nil {
				return fmt.Errorf("check catalog lag for binding %s: %w", bs.BindingID, err)
			}
		}
	}
	return r.applyDiff(ctx, s, bs, desired, current, emitted, col)
}

func missingActiveMembers(snapshot, compiler *catalog.Facts, current []domain.TargetMember, desired []DesiredMember) map[string]domain.TargetMember {
	var missing map[string]domain.TargetMember
	for _, m := range current {
		if m.VerificationStatus != domain.VerificationActive {
			continue
		}
		if _, ok := snapshot.FGAObjectType(m.ObjectType); ok {
			if snapshot == compiler {
				continue
			}
			if _, known := compiler.FGAObjectType(m.ObjectType); known {
				continue
			}
		}
		if missing == nil {
			missing = make(map[string]domain.TargetMember)
		}
		missing[memberRuleKey(m.RuleFP, m.ObjectType, m.ObjectID)] = m
	}
	if len(missing) == 0 {
		return nil
	}
	for _, d := range desired {
		delete(missing, memberRuleKey(d.RuleFP, d.ObjectType, d.ObjectID))
	}
	return missing
}

func (r *Reconciler) keepCovered(ctx context.Context, s ReconcileStore, local localCatalogStore, bs BindingScope, desired []DesiredMember, missing map[string]domain.TargetMember, emitted *emittedView, object *domain.MirrorObject, memo *ancestorMemo) ([]DesiredMember, error) {
	live, scope, err := local.CurrentCoverage(ctx, bs)
	if err != nil {
		return nil, err
	}
	if live == nil || !scope.Active {
		return desired, nil
	}
	check := func(o domain.MirrorObject, anc *ancestorMemo) error {
		parents, err := anc.forBinding(scope)
		if err != nil {
			return err
		}
		members, err := desiredMembersForObject(live, scope, o, parents)
		if err != nil {
			return err
		}
		for _, d := range members {
			k := memberRuleKey(d.RuleFP, d.ObjectType, d.ObjectID)
			if _, exists := missing[k]; !exists || d.Status != domain.VerificationActive {
				continue
			}
			if err := emitted.ensure(ctx); err != nil {
				return err
			}
			recorded := emitted.byCoord[desiredCoord(d)]
			tuples := d.Tuples[:0:0]
			for _, t := range d.Tuples {
				if _, ok := recorded[t]; ok {
					tuples = append(tuples, t)
				}
			}
			d.Tuples = tuples
			desired = append(desired, d)
			delete(missing, k)
		}
		return nil
	}
	if object != nil {
		if _, ok := live.FGAObjectType(object.ObjectType); ok {
			if err := check(*object, memo); err != nil {
				return nil, err
			}
		}
		return desired, nil
	}
	err = forEachMissingObject(ctx, s, live, missing, func(o domain.MirrorObject) error {
		return check(o, r.ancestorsOf(ctx, s, o.ObjectType, o.ObjectID, true))
	})
	return desired, err
}

func forEachMissingObject(ctx context.Context, s ReconcileStore, live *catalog.Facts, missing map[string]domain.TargetMember, visit func(domain.MirrorObject) error) error {
	// Group IDs by type rather than issuing one query per member or loading
	// the cross product of type and ID sets. Absent objects still fall out.
	targets := map[string]map[string]struct{}{}
	var types []string
	for _, m := range missing {
		if _, ok := live.FGAObjectType(m.ObjectType); !ok {
			continue
		}
		if targets[m.ObjectType] == nil {
			targets[m.ObjectType] = make(map[string]struct{})
			types = append(types, m.ObjectType)
		}
		targets[m.ObjectType][m.ObjectID] = struct{}{}
	}
	sort.Strings(types)
	for _, typ := range types {
		ids := make([]string, 0, len(targets[typ]))
		for id := range targets[typ] {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		read := s.MatchByIDs
		if !mirrorFed(typ) {
			read = s.MatchByIDsIAMDirect
		}
		objects, err := read(ctx, []string{typ}, ids)
		if err != nil {
			return err
		}
		for _, o := range objects {
			if err := visit(o); err != nil {
				return err
			}
		}
	}
	return nil
}
