// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// childRegistrationGrantInventory records the serving and authoring sources
// of a prospective create on the same RR snapshot as the signed child stage.
// A source recheck compares versions and absence. The signed writer must
// still hold these predicates, prove their provenance, and authorize Grant.
type childRegistrationGrantInventory struct {
	stage     *resourceChildStage
	parents   *resourceParentCapture
	topology  *childRegistrationTopology
	carriers  resourceOutputCapture
	holders   []childRegistrationFactHolder
	work      *granteffect.ProofBudget
	issuer    *policyPlan
	held      bool
	roles     map[domain.RoleID]bool
	owners    map[domain.MembershipTuple]granteffect.Direct
	rechecked *resourceDecisionProposal
}

type childRegistrationFactHolder struct {
	row            initialRegistrationLedgerHolder
	roleless       bool
	folded         bool
	subjectPresent bool
}

func childRegistrationInventoryError(err error) error {
	if errors.Is(err, granteffect.ErrUnionLimit) {
		return errors.Join(kaname.ErrSourceReadLimit, err)
	}
	return errors.Join(kaname.ErrSourceUnconfirmed, err)
}

func (s *resourceChildStage) captureGrantInventory(ctx context.Context) (*childRegistrationGrantInventory, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || s.source == nil || s.parents == nil || s.parents.source != s.source || s.authorization == nil ||
		s.authorization.native.lifetime != s.source.lifetime || s.authorization.native.budget != s.source.budget ||
		s.source.sealed || !s.parentRegistered || s.childRegistered {
		return nil, kaname.ErrSourceUnconfirmed
	}
	// Keep the grant census out of the current SQL body's source vocabulary.
	// The child preparation and this inventory share tx, lifetime and budget.
	source, err := newResourceSourceCapture(s.parents.tx, s.source.budget, s.source.lifetime)
	if err != nil {
		return nil, err
	}
	remaining := granteffect.MaxInputBytes
	source.remainingBytes = &remaining
	parents, err := newResourceParentCapture(s.parents.tx, source)
	if err != nil {
		return nil, err
	}
	i := &childRegistrationGrantInventory{stage: s, parents: parents, work: granteffect.NewProofBudget(),
		carriers: resourceOutputCapture{bindings: make(map[string]domain.AccessBinding), roles: make(map[string]domain.Role)}}
	i.topology, err = captureChildRegistrationTopology(ctx, parents, s)
	if err != nil {
		return nil, err
	}
	members, err := i.captureOldChild(ctx)
	if err != nil {
		return nil, err
	}
	if err = i.captureCarriers(ctx, members); err != nil {
		return nil, err
	}
	if err = i.captureHolders(ctx); err != nil {
		return nil, err
	}
	containers, err := i.captureRolePredicates(ctx)
	if err != nil {
		return nil, err
	}
	if err = i.topology.effects.CheckServingParity(i.topology.flat, i.topology.stored, containers, i.work); err != nil {
		return nil, childRegistrationInventoryError(err)
	}
	i.owners = make(map[domain.MembershipTuple]granteffect.Direct)
	for _, ref := range slices.SortedFunc(maps.Keys(i.topology.ancestors), compareChildRegistrationRefs) {
		if ref.Type != "account" {
			continue
		}
		ancestor := i.topology.ancestors[ref].sources
		for _, row := range ancestor.facts {
			var fact initialRegistrationFact
			if err := json.Unmarshal(row.value, &fact); err != nil {
				return nil, childRegistrationInventoryError(err)
			}
			if fact.Relation != "owner" {
				continue
			}
			owner, err := captureInitialRegistrationAccountOwner(ctx, parents, ancestor)
			if err != nil {
				return nil, err
			}
			i.owners[initialRelationTuple(owner)] = owner
			break
		}
	}
	if err = source.seal(); err != nil {
		return nil, err
	}
	return i, ctx.Err()
}

// The caller runs this after the signed source holds and before the final
// clock. Global mode alone cannot turn a captured row into a verified grant.
func (i *childRegistrationGrantInventory) recheck(ctx context.Context, p *resourceDecisionProposal, w *authorityWriteTx) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if i == nil || i.stage == nil || i.stage.source == nil || i.stage.authorization == nil || i.topology == nil ||
		i.parents == nil || i.parents.source == nil || i.rechecked != nil || p == nil || w == nil ||
		p.prepared != w || w.fence.mode != kaname.AuthorityFenceGlobal || p.lifetime != i.stage.source.lifetime ||
		i.parents.source.lifetime != p.lifetime || !p.lifetime.beforeDecision(w) {
		return kaname.ErrSourceUnconfirmed
	}
	var intent resourceChildRegistrationIntent
	if json.Unmarshal(p.intent, &intent) != nil || intent.Kind != "child_registration" ||
		intent.ResourceType != i.topology.child.ObjectType || intent.ResourceID != i.topology.child.ObjectID ||
		intent.Actor != i.stage.authorization.principal.ID {
		return kaname.ErrSourceUnconfirmed
	}
	for _, typ := range slices.Sorted(maps.Keys(i.parents.catalogs)) {
		if err := i.parents.catalogs[typ].recheck(ctx, w.tx, i.parents.source.budget); err != nil {
			return err
		}
	}
	if err := i.parents.source.recheck(ctx, w); err != nil {
		return err
	}
	i.rechecked = p
	return nil
}

func (i *childRegistrationGrantInventory) captureOldChild(ctx context.Context) (map[string]bool, error) {
	t := i.topology
	dotted := t.child.ObjectType
	for _, key := range []resourceSourceKey{
		{kind: resourceSourceMirror, typ: dotted, id: t.root.ID},
		{kind: resourceSourceObjectLedger, typ: dotted, id: t.root.ID},
		{kind: resourceSourceParentEdges, typ: t.root.Type, id: t.root.ID},
		{kind: resourceSourceChildServingEdges, typ: t.root.Type, id: t.root.ID},
		{kind: resourceSourceDescendantEdges, typ: t.root.Type, id: t.root.ID},
		{kind: resourceSourceRegistrationScopes, typ: t.root.Type, id: t.root.ID},
		{kind: resourceSourcePointerFacts, typ: t.root.Type, id: t.root.ID},
		{kind: resourceSourceFactLedgerHolders, typ: t.root.Type, id: t.root.ID},
	} {
		rows, err := i.parents.source.read(ctx, i.parents.tx, key)
		if err != nil {
			return nil, err
		}
		if len(rows) != 0 {
			return nil, kaname.ErrSourceUnconfirmed
		}
	}
	// History and pending target members can predate this incarnation. An
	// active producer or member requires a different OLD effect proof.
	if err := i.captureProducerSources(ctx, t.root, true); err != nil {
		return nil, err
	}
	rows, err := i.parents.source.read(ctx, i.parents.tx,
		resourceSourceKey{kind: resourceSourceObjectMembers, typ: dotted, id: t.root.ID})
	if err != nil {
		return nil, err
	}
	return childRegistrationPendingMembers(t.child, rows)
}

func childRegistrationPendingMembers(root domain.MirrorObject, rows []resourceSourceRow) (map[string]bool, error) {
	if len(rows) > granteffect.MaxEffects {
		return nil, kaname.ErrSourceReadLimit
	}
	members, err := resourceDecodeRows[struct {
		BindingID string                    `json:"binding_id"`
		Type      string                    `json:"object_type"`
		ID        string                    `json:"object_id"`
		Status    domain.VerificationStatus `json:"verification_status"`
	}](rows)
	if err != nil {
		return nil, err
	}
	ids := make(map[string]bool)
	for _, member := range members {
		if !nativeQuestionToken(member.BindingID) || member.Type != root.ObjectType || member.ID != root.ObjectID ||
			(member.Status != domain.VerificationPending && member.Status != domain.VerificationRejected) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		ids[member.BindingID] = true
	}
	return ids, nil
}

func (i *childRegistrationGrantInventory) captureProducerSources(ctx context.Context, ref domain.ResourceRef, oldChild bool) error {
	for _, item := range []struct {
		kind resourceSourceKind
		live string
	}{
		{resourceSourceObjectReceipts, "active"},
		{resourceSourceRegistrationPointers, "active"},
		{resourceSourceObjectPublication, "published"},
		{resourceSourceObjectRetirement, ""},
		{resourceSourceProjectBinding, ""},
	} {
		rows, err := i.parents.source.read(ctx, i.parents.tx, resourceSourceKey{kind: item.kind, typ: ref.Type, id: ref.ID})
		if err != nil {
			return err
		}
		if oldChild && item.live != "" {
			for _, row := range rows {
				var value map[string]json.RawMessage
				var active *bool
				if json.Unmarshal(row.value, &value) != nil || json.Unmarshal(value[item.live], &active) != nil || active == nil || *active {
					return kaname.ErrSourceUnconfirmed
				}
			}
		}
	}
	return ctx.Err()
}

func (i *childRegistrationGrantInventory) captureCarriers(ctx context.Context, ids map[string]bool) error {
	t := i.topology
	scopes := map[domain.ResourceRef]bool{t.root: true, {Type: "cluster", ID: domain.ClusterSingletonID}: true}
	for _, ref := range t.flat {
		scopes[ref] = true
	}
	for _, scope := range i.stage.newScopes {
		if !scope.Registered || !nativeQuestionToken(scope.AccountID) {
			return kaname.ErrSourceUnconfirmed
		}
		scopes[domain.ResourceRef{Type: "account", ID: scope.AccountID}] = true
		if scope.ProjectID != "" {
			scopes[domain.ResourceRef{Type: "project", ID: scope.ProjectID}] = true
		}
	}
	refs := slices.SortedFunc(maps.Keys(scopes), compareChildRegistrationRefs)
	keys := make([]resourceSourceKey, 0, len(refs)+3)
	for _, ref := range refs {
		keys = append(keys, resourceSourceKey{kind: resourceSourceChildScopeBindings, typ: ref.Type, id: ref.ID})
	}
	keys = append(keys,
		resourceSourceKey{kind: resourceSourceBindingsNamingObject, typ: t.child.ObjectType, id: t.root.ID},
		resourceSourceKey{kind: resourceSourceRegistrationOtherClusterBindings, typ: "cluster", id: domain.ClusterSingletonID},
		resourceSourceKey{kind: resourceSourceRegistrationOtherClusterRelations, typ: "cluster", id: domain.ClusterSingletonID})
	for _, key := range keys {
		rows, err := i.parents.source.read(ctx, i.parents.tx, key)
		if err != nil {
			return err
		}
		for _, row := range rows {
			binding, err := resourceCapturedBinding(row.value)
			if err != nil || binding.Status.Validate() != nil || !nativeQuestionToken(string(binding.ID)) ||
				(key.kind == resourceSourceChildScopeBindings && (string(binding.ResourceType) != key.typ || binding.ResourceID != key.id)) {
				return kaname.ErrSourceUnconfirmed
			}
			// The complete predicate still retains revoked generations. Only its
			// possible NEW sources and independent ledger holders need children.
			if binding.Status != domain.AccessBindingStatusRevoked {
				ids[string(binding.ID)] = true
			}
			if len(ids) > granteffect.MaxEffects {
				return kaname.ErrSourceReadLimit
			}
		}
	}
	return i.carriers.captureBindings(ctx, i.parents, ids)
}

func compareChildRegistrationRefs(a, b domain.ResourceRef) int {
	if a.Type != b.Type {
		return cmp.Compare(a.Type, b.Type)
	}
	return cmp.Compare(a.ID, b.ID)
}
