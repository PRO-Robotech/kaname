// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

func (i *childRegistrationGrantInventory) requireGrant(ctx context.Context, p *resourceDecisionProposal, w *authorityWriteTx,
	selected childRegistrationGrantProjection,
) error {
	if i == nil || !i.held || i.issuer == nil || p == nil || p.prepared != w ||
		!p.lifetime.valid(w, p.lifetime.bundle) || selected.Outcome != "create" || selected.Certificate == nil ||
		!selected.DecisionAt.Equal(p.lifetime.at) || w.nativeRead == nil || w.nativeRead.boundary != i.issuer.native ||
		w.producerBudget != i.issuer.nativeBudget || w.producerCaptures != nil || w.policyGuards != nil {
		return kaname.ErrSourceUnconfirmed
	}
	bundle := p.lifetime.bundle
	if err := i.issuer.producers.bind(w, bundle, i.issuer.nativeBudget); err != nil {
		return err
	}
	w.policyGuards = maps.Clone(i.issuer.guards)
	semantic := &plannedSemanticWriteTx{
		semanticAuthorityWriteTx: newSemanticAuthorityWriter(w, bundle),
		actor:                    i.issuer.request.actor,
		nativeDeclared:           true,
	}
	changes, err := i.childGrantChanges(ctx, w, selected.DecisionAt, selected.Certificate.NewScopes)
	if err != nil {
		return err
	}
	err = grantpolicy.RequireChildRegistrationGrant(ctx, semantic, i.issuer.request.actor, i.work, changes)
	if errors.Is(err, iamerr.ErrPermissionDenied) || errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
		return childGrantDenied
	}
	return err
}

func (i *childRegistrationGrantInventory) childGrantChanges(ctx context.Context, w *authorityWriteTx,
	at time.Time, selectedScopes []domain.ContainerScope,
) ([]grantpolicy.InitialRegistrationGrant, error) {
	var changes []grantpolicy.InitialRegistrationGrant
	add := func(change grantpolicy.InitialRegistrationGrant) error {
		if err := i.chargeEffect(change.Authored); err != nil {
			return err
		}
		n, _, _ := change.Authored.Cost()
		if change.Materialized != nil {
			if err := i.chargeEffect(*change.Materialized); err != nil {
				return err
			}
			projected, _, _ := change.Materialized.Cost()
			n += projected
		}
		if n == 0 {
			return nil
		}
		if len(changes) >= granteffect.MaxEffects {
			return kaname.ErrSourceReadLimit
		}
		changes = append(changes, change)
		return nil
	}
	for _, id := range slices.Sorted(maps.Keys(i.carriers.bindings)) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b := i.carriers.bindings[id]
		if b.RoleID == "" || b.Status == domain.AccessBindingStatusRevoked || (b.ExpiresAt != nil && !b.ExpiresAt.After(at)) {
			continue
		}
		authored, projected, version, err := i.bindingRoles(b)
		if err != nil {
			return nil, err
		}
		if authored.Lifecycle.State != domain.RoleLifecycleDeclared {
			continue
		}
		scope := scopeAnchorFor(b)
		compile := i.topology.effects.Binding
		if slices.Contains(i.topology.flat, domain.ResourceRef(scope)) {
			compile = i.topology.effects.ServingBinding
		}
		for _, recipient := range b.Subjects {
			binding := granteffect.Binding{Role: authored, SourceID: id, Scope: scope, Target: b.Target,
				Subjects: b.Subjects, Recipient: recipient, CapabilityVersion: version}
			authoredDelta := compile(binding)
			projectedBinding := binding
			projectedBinding.Role = projected
			storedDelta := compile(projectedBinding)
			if !authoredDelta.Before.Complete() || !storedDelta.Before.Complete() {
				return nil, kaname.ErrSourceUnconfirmed
			}
			a, _, _ := authoredDelta.After.Cost()
			s, _, _ := storedDelta.After.Cost()
			if a+s > 0 && !i.roles[b.RoleID] {
				return nil, kaname.ErrSourceUnconfirmed
			}
			if err := add(grantpolicy.InitialRegistrationGrant{Scope: scope, Recipient: recipient, Binding: &binding,
				Authored: authoredDelta.After, Materialized: &storedDelta.After, ExpiresAt: b.ExpiresAt}); err != nil {
				return nil, err
			}
		}
	}

	direct, err := i.childDirectGrants(ctx, w, at, selectedScopes)
	if err != nil {
		return nil, err
	}
	for _, change := range direct {
		if err := add(change); err != nil {
			return nil, err
		}
	}
	return changes, ctx.Err()
}

func (i *childRegistrationGrantInventory) bindingRoles(b domain.AccessBinding) (domain.Role, domain.Role, int, error) {
	source := i.parents.source
	authored, err := selectorMoveGrantRole(source, b.RoleID)
	if err != nil {
		return domain.Role{}, domain.Role{}, 0, err
	}
	projected, ok := i.carriers.roles[string(b.RoleID)]
	rows := source.entries[resourceSourceKey{kind: resourceSourceBinding, typ: "binding", id: string(b.ID)}]
	if !ok || projected.ID != authored.ID || projected.Lifecycle.State != authored.Lifecycle.State || len(rows) != 1 || b.RevokedAt != nil {
		return domain.Role{}, domain.Role{}, 0, kaname.ErrSourceUnconfirmed
	}
	id, role, version, err := selectorMoveGrantCapabilityVersion(rows[0])
	if err != nil || id != b.ID || role != b.RoleID {
		return domain.Role{}, domain.Role{}, 0, kaname.ErrSourceUnconfirmed
	}
	return authored, projected, version, nil
}

func (i *childRegistrationGrantInventory) chargeEffect(set granteffect.Set) error {
	n, size, steps := set.Cost()
	if !i.work.Charge(1 + n + size/64 + steps) {
		return kaname.ErrSourceReadLimit
	}
	if !set.Complete() || set.Identity() != i.parents.source.lifetime.bundle.Identity() {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

func (i *childRegistrationGrantInventory) childDirectGrants(ctx context.Context, w *authorityWriteTx,
	at time.Time, selectedScopes []domain.ContainerScope,
) ([]grantpolicy.InitialRegistrationGrant, error) {
	bundle := i.parents.source.lifetime.bundle
	var halves catalog.Halves
	canonical := bundle.CanonicalCatalog()
	if !i.work.Charge(1 + len(canonical)/64) {
		return nil, kaname.ErrSourceReadLimit
	}
	if err := json.Unmarshal(canonical, &halves); err != nil {
		return nil, childRegistrationInventoryError(err)
	}
	facts, err := catalog.NewFacts(halves)
	if err != nil {
		return nil, childRegistrationInventoryError(err)
	}
	holders := make(map[domain.MembershipTuple][]childRegistrationFactHolder)
	for _, holder := range i.holders {
		holders[holder.row.tuple] = append(holders[holder.row.tuple], holder)
	}
	canonicalClusterAdmins := make(map[domain.MembershipTuple]bool)
	if _, ok := i.topology.ancestors[domain.ResourceRef{Type: "cluster", ID: domain.ClusterSingletonID}]; ok {
		cluster := initialRegistrationCapture{initialRegistrationBindingCensus: &initialRegistrationBindingCensus{source: i.parents.source}}
		grants, _, err := cluster.clusterAdminSources(ctx, i.work)
		if err != nil {
			return nil, err
		}
		for _, grant := range grants {
			if grant.folded && (grant.expiresAt == nil || grant.expiresAt.After(at)) {
				canonicalClusterAdmins[initialRelationTuple(grant.source)] = true
			}
		}
	}
	var out []grantpolicy.InitialRegistrationGrant
	var destinationAccounts []domain.ScopeAnchor
	for _, ref := range slices.SortedFunc(maps.Keys(i.topology.ancestors), compareChildRegistrationRefs) {
		node := i.topology.ancestors[ref]
		rows, err := resourceDecodeRows[initialRegistrationFact](node.sources.facts)
		if err != nil {
			return nil, err
		}
		for _, f := range rows {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			isPointer := slices.ContainsFunc(node.named, func(pointer childRegistrationNamedEdge) bool {
				return f.Relation == pointer.relation && f.Subject == pointer.parent.Type+":"+pointer.parent.ID
			})
			if isPointer {
				continue
			}
			recipient, ok := registrationFoldSubject(f.Subject)
			if !ok {
				return nil, kaname.ErrSourceUnconfirmed
			}
			source := granteffect.Direct{SourceID: "child_ancestor_fact", ObjectType: ref.Type, ObjectID: ref.ID,
				Relation: f.Relation, Recipient: recipient}
			if *f.Condition != "" {
				params, err := json.Marshal(f.Params)
				if err != nil {
					return nil, childRegistrationInventoryError(err)
				}
				source.Condition = granteffect.Condition{Name: *f.Condition, Parameters: string(params)}
			}
			delta := i.topology.effects.Direct(source)
			if err := i.chargeEffect(delta.After); err != nil {
				return nil, err
			}
			if n, _, _ := delta.After.Cost(); n == 0 {
				continue
			}
			tuple := initialRelationTuple(source)
			scopes := make(map[domain.ScopeAnchor]bool)
			_, canonicalOwner := i.owners[tuple]
			unconditional := source.Condition == (granteffect.Condition{})
			canonicalClusterAdmin := unconditional && canonicalClusterAdmins[tuple]
			if unconditional && canonicalOwner {
				scopes[domain.ScopeAnchor{Type: ref.Type, ID: ref.ID}] = true
			}
			// Project.Create also checks this inherited canonical effect at
			// the destination. The unchanged cluster grant is a source for
			// the new child, whose concrete effect is confined to that child.
			if canonicalClusterAdmin {
				if destinationAccounts == nil {
					destinationAccounts, err = childDestinationAccounts(selectedScopes, i.topology.flat)
					if err != nil {
						return nil, err
					}
				}
				for _, scope := range destinationAccounts {
					scopes[scope] = true
				}
			}
			for _, holder := range holders[tuple] {
				b := holder.row.binding
				if !holder.folded || !registrationActiveBinding(b, at) {
					continue
				}
				confirmed, err := i.confirmsChildHolder(ctx, facts, node, holder)
				if err != nil {
					return nil, err
				}
				// A roleless holder of the identical live canonical folded
				// tuple adds no second serving fact. Distinct global tuples
				// and authored role carriers still use their held anchors.
				if confirmed && !(canonicalClusterAdmin && holder.roleless) {
					scopes[scopeAnchorFor(b)] = true
				}
			}
			if len(scopes) == 0 {
				producerScopes, err := i.childProducerScopes(ctx, w, f)
				if err != nil {
					return nil, err
				}
				for _, scope := range producerScopes {
					scopes[scope] = true
				}
			}
			if len(scopes) == 0 {
				return nil, kaname.ErrSourceUnconfirmed
			}
			for _, scope := range slices.SortedFunc(maps.Keys(scopes), func(a, b domain.ScopeAnchor) int {
				return compareChildRegistrationRefs(domain.ResourceRef(a), domain.ResourceRef(b))
			}) {
				out = append(out, grantpolicy.InitialRegistrationGrant{Scope: scope, Recipient: recipient, Authored: delta.After})
			}
		}
	}
	return out, ctx.Err()
}

func childDestinationAccounts(scopes []domain.ContainerScope, serving []domain.ResourceRef) ([]domain.ScopeAnchor, error) {
	var accounts []domain.ScopeAnchor
	for _, scope := range scopes {
		account := domain.ScopeAnchor{Type: "account", ID: scope.AccountID}
		if !scope.Registered || domain.ScopeAccount.ValidateAgainst(account.Type, account.ID) != nil ||
			!slices.Contains(serving, domain.ResourceRef(account)) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		if !slices.Contains(accounts, account) {
			accounts = append(accounts, account)
		}
	}
	if len(accounts) == 0 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return accounts, nil
}
