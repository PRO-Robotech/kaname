// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/hierarchy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// These predicates belong to the child inventory, which is separate from
// the resource proposal's SQL source-kind vocabulary.
const (
	resourceSourceChildServingEdges  resourceSourceKind = 59
	resourceSourceChildScopeBindings resourceSourceKind = 60
)

type childRegistrationNamedEdge struct {
	relation string
	parent   domain.ResourceRef // model coordinate
}

type childRegistrationSourceNode struct {
	object  domain.MirrorObject
	serving []domain.ResourceRef
	named   []childRegistrationNamedEdge
	sources initialRegistrationAncestorSources
}

type childRegistrationTopology struct {
	root      domain.ResourceRef // model coordinate
	child     domain.MirrorObject
	stored    []domain.ResourceRef
	flat      []domain.ResourceRef
	ancestors map[domain.ResourceRef]childRegistrationSourceNode
	effects   *granteffect.ChildRegistrationEffects
}

func captureChildRegistrationTopology(ctx context.Context, p *resourceParentCapture, stage *resourceChildStage) (*childRegistrationTopology, error) {
	childType, childID, ok := resourceFoldCoordinate(stage.authorization.target.ChildObject)
	if !ok || childType != stage.catalog.identity.ObjectType || len(stage.hierarchies) == 0 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	h := stage.hierarchies[0]
	if len(h.Links) == 0 || h.Links[0] != stage.authorization.target.ParentObject ||
		len(h.Links) > hierarchy.MaxStoredParentLinks || (h.ProjectID == "") != (h.AccountID == "") {
		return nil, kaname.ErrSourceUnconfirmed
	}
	t := &childRegistrationTopology{
		root: domain.ResourceRef{Type: childType, ID: childID},
		child: domain.MirrorObject{ObjectType: stage.catalog.identity.Dotted, ObjectID: childID,
			ParentProjectID: h.ProjectID, Labels: map[string]string{}, AccessLabels: map[string]string{}},
		ancestors: make(map[domain.ResourceRef]childRegistrationSourceNode),
	}
	if h.AccountID != "" {
		t.child.ParentAccountIDs = []string{h.AccountID}
	}
	for _, link := range h.Links {
		typ, id, ok := resourceFoldCoordinate(link)
		if !ok {
			return nil, kaname.ErrSourceUnconfirmed
		}
		t.stored = append(t.stored, domain.ResourceRef{Type: typ, ID: id})
	}
	if err := t.captureNodes(ctx, p); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *childRegistrationTopology) captureNodes(ctx context.Context, p *resourceParentCapture) error {
	queue := slices.Clone(t.stored)
	for index := 0; index < len(queue); index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		ref := queue[index]
		if ref == t.root {
			return kaname.ErrSourceUnconfirmed
		}
		if _, captured := t.ancestors[ref]; captured {
			continue
		}
		if len(t.ancestors)+1 >= domain.MaxParentHierarchyNodes {
			return kaname.ErrSourceReadLimit
		}
		node, err := captureChildRegistrationSourceNode(ctx, p, ref)
		if err != nil {
			return fmt.Errorf("child registration ancestor %s:%s: %w", ref.Type, ref.ID, err)
		}
		t.ancestors[ref] = node
		queue = append(queue, node.serving...)
		for _, edge := range node.named {
			queue = append(queue, edge.parent)
		}
		if len(queue) > domain.MaxParentHierarchyEdges+1 {
			return kaname.ErrSourceReadLimit
		}
		if err := chargeNativePolicyBudget(p.source.budget, 1+len(node.serving)+len(node.named), 0); err != nil {
			return err
		}
	}
	return t.prepareEffects(p.source.lifetime.bundle)
}

func (t *childRegistrationTopology) prepareEffects(bundle *granteffect.Bundle) error {
	// Bound the closure by the serving depth. A frontier with a new coordinate
	// past the limit cannot certify absence at that coordinate.
	type level struct {
		ref   domain.ResourceRef
		depth int
	}
	flatDepth := map[domain.ResourceRef]int{t.root: 0}
	queue := make([]level, 0, len(t.ancestors)+1)
	for _, ref := range t.stored {
		queue = append(queue, level{ref, 1})
	}
	for i := 0; i < len(queue); i++ {
		item := queue[i]
		if _, known := flatDepth[item.ref]; known {
			continue
		}
		if item.depth > hierarchy.MaxPointerHops {
			return kaname.ErrSourceReadLimit
		}
		node, captured := t.ancestors[item.ref]
		if !captured {
			return kaname.ErrSourceUnconfirmed
		}
		flatDepth[item.ref] = item.depth
		t.flat = append(t.flat, item.ref)
		for _, ref := range node.serving {
			queue = append(queue, level{ref, item.depth + 1})
		}
	}
	graph := make(map[domain.ResourceRef]granteffect.ChildRegistrationAncestor, len(t.ancestors))
	for _, node := range t.ancestors {
		dotted := domain.ResourceRef{Type: node.object.ObjectType, ID: node.object.ObjectID}
		pointers := make([]granteffect.ChildRegistrationPointer, 0, len(node.named))
		for _, pointer := range node.named {
			parent, captured := t.ancestors[pointer.parent]
			if !captured {
				return kaname.ErrSourceUnconfirmed
			}
			pointers = append(pointers, granteffect.ChildRegistrationPointer{
				Relation: pointer.relation, Parent: domain.ResourceRef{Type: parent.object.ObjectType, ID: parent.object.ObjectID},
			})
		}
		if _, duplicate := graph[dotted]; duplicate {
			return kaname.ErrSourceUnconfirmed
		}
		graph[dotted] = granteffect.ChildRegistrationAncestor{Object: node.object, Pointers: pointers}
	}
	effects, err := bundle.PrepareChildRegistration(t.child, graph)
	if err != nil {
		return childRegistrationInventoryError(err)
	}
	t.effects = effects
	return nil
}

func captureChildRegistrationSourceNode(ctx context.Context, p *resourceParentCapture, ref domain.ResourceRef) (childRegistrationSourceNode, error) {
	var node childRegistrationSourceNode
	policy, object, err := captureChildRegistrationAncestor(ctx, p, ref)
	if err != nil {
		return node, err
	}
	node.object = object
	node.sources, err = captureInitialRegistrationAncestorSources(ctx, p, domain.ScopeAnchor{Type: ref.Type, ID: ref.ID})
	if err != nil {
		return node, err
	}
	node.named, err = childRegistrationAncestorPointers(ref, object, policy, node.sources.facts)
	if err != nil {
		return node, err
	}
	raw, err := captureChildRegistrationEdges(ctx, p, ref, resourceSourceParentEdges)
	if err != nil {
		return node, err
	}
	view, err := captureChildRegistrationEdges(ctx, p, ref, resourceSourceChildServingEdges)
	if err != nil {
		return node, err
	}
	if len(raw) == 0 && (ref.Type == "project" || ref.Type == "account") {
		for _, edge := range node.named {
			raw = append(raw, resourceObjectParentEdge{Type: edge.parent.Type, ID: edge.parent.ID, Depth: 1})
		}
		slices.SortFunc(raw, compareChildRegistrationEdges)
	}
	if !slices.Equal(raw, view) {
		return node, kaname.ErrSourceUnconfirmed
	}
	for _, edge := range view {
		node.serving = append(node.serving, domain.ResourceRef{Type: edge.Type, ID: edge.ID})
	}
	return node, ctx.Err()
}

func captureChildRegistrationAncestor(ctx context.Context, p *resourceParentCapture, ref domain.ResourceRef) (domain.WritePolicy, domain.MirrorObject, error) {
	if ref.Type == "cluster" {
		rows, err := p.source.read(ctx, p.tx, resourceSourceKey{kind: resourceSourceRegistrationCluster, typ: ref.Type, id: ref.ID})
		if err != nil {
			return domain.WritePolicy{}, domain.MirrorObject{}, err
		}
		clusters, err := resourceDecodeRows[struct {
			ID string `json:"id"`
		}](rows)
		if err != nil || len(clusters) != 1 || ref.ID != domain.ClusterSingletonID || clusters[0].ID != ref.ID {
			return domain.WritePolicy{}, domain.MirrorObject{}, kaname.ErrSourceUnconfirmed
		}
		return domain.WritePolicy{}, domain.MirrorObject{ObjectType: domain.ScopeTypeClusterDotted, ObjectID: ref.ID}, nil
	}
	catalog, err := p.catalog(ctx, ref.Type)
	if err != nil {
		return domain.WritePolicy{}, domain.MirrorObject{}, err
	}
	selected, ok := catalog.selected()
	if !ok || !selected.live || selected.identity.ObjectType != ref.Type {
		return domain.WritePolicy{}, domain.MirrorObject{}, kaname.ErrSourceUnconfirmed
	}
	object, present, err := p.captureObjectProjection(ctx, selected.identity.Dotted, ref.ID)
	if err != nil {
		return domain.WritePolicy{}, domain.MirrorObject{}, err
	}
	if !present {
		return domain.WritePolicy{}, domain.MirrorObject{}, kaname.ErrSourceUnconfirmed
	}
	return selected.policy, object, nil
}

func compareChildRegistrationEdges(a, b resourceObjectParentEdge) int {
	if a.Depth != b.Depth {
		return cmp.Compare(a.Depth, b.Depth)
	}
	if a.Type != b.Type {
		return cmp.Compare(a.Type, b.Type)
	}
	return cmp.Compare(a.ID, b.ID)
}

func captureChildRegistrationEdges(ctx context.Context, p *resourceParentCapture, ref domain.ResourceRef, kind resourceSourceKind) ([]resourceObjectParentEdge, error) {
	rows, err := p.source.read(ctx, p.tx, resourceSourceKey{kind: kind, typ: ref.Type, id: ref.ID})
	if err != nil {
		return nil, err
	}
	if len(rows) > hierarchy.MaxImmediateParents {
		return nil, kaname.ErrSourceReadLimit
	}
	decoded, err := resourceDecodeRows[struct {
		ObjectType string `json:"object_type"`
		ObjectID   string `json:"object_id"`
		resourceObjectParentEdge
	}](rows)
	if err != nil {
		return nil, err
	}
	seen := make(map[domain.ResourceRef]bool, len(decoded))
	edges := make([]resourceObjectParentEdge, 0, len(decoded))
	for _, edge := range decoded {
		parent := domain.ResourceRef{Type: edge.Type, ID: edge.ID}
		if edge.ObjectType != ref.Type || edge.ObjectID != ref.ID || edge.Depth < 1 || edge.Depth > hierarchy.MaxStoredParentLinks ||
			!nativeQuestionToken(parent.Type) || !nativeQuestionToken(parent.ID) || seen[parent] {
			return nil, kaname.ErrSourceUnconfirmed
		}
		seen[parent] = true
		edges = append(edges, edge.resourceObjectParentEdge)
	}
	slices.SortFunc(edges, compareChildRegistrationEdges)
	return edges, nil
}

func childRegistrationAncestorPointers(ref domain.ResourceRef, object domain.MirrorObject, policy domain.WritePolicy,
	rows []resourceSourceRow,
) ([]childRegistrationNamedEdge, error) {
	facts, err := resourceDecodeRows[initialRegistrationFact](rows)
	if err != nil {
		return nil, err
	}
	pointers := make([]childRegistrationNamedEdge, 0, len(policy.Pointers))
	seen := make(map[childRegistrationNamedEdge]bool)
	for _, fact := range facts {
		if fact.ObjectType != ref.Type || fact.ObjectID != ref.ID || !nativeQuestionToken(fact.Relation) ||
			fact.Subject == "" || fact.Condition == nil || fact.Params == nil {
			return nil, kaname.ErrSourceUnconfirmed
		}
		declaration, declared := policy.Pointer(fact.Relation)
		if !declared {
			continue
		}
		typ, id, ok := resourceFoldCoordinate(fact.Subject)
		edge := childRegistrationNamedEdge{fact.Relation, domain.ResourceRef{Type: typ, ID: id}}
		if !ok || typ != declaration.Type || *fact.Condition != "" || len(fact.Params) != 0 || seen[edge] {
			return nil, kaname.ErrSourceUnconfirmed
		}
		seen[edge] = true
		pointers = append(pointers, edge)
		if len(pointers) > hierarchy.MaxImmediateParents {
			return nil, kaname.ErrSourceReadLimit
		}
	}
	return childRegistrationNativePointers(ref, object, pointers)
}

func childRegistrationNativePointers(ref domain.ResourceRef, object domain.MirrorObject, pointers []childRegistrationNamedEdge) ([]childRegistrationNamedEdge, error) {
	cluster := childRegistrationNamedEdge{"cluster", domain.ResourceRef{Type: "cluster", ID: domain.ClusterSingletonID}}
	switch ref.Type {
	case "project":
		if len(object.ParentAccountIDs) != 1 || len(pointers) > 2 {
			return nil, kaname.ErrSourceUnconfirmed
		}
		owner := childRegistrationNamedEdge{"account", domain.ResourceRef{Type: "account", ID: object.ParentAccountIDs[0]}}
		if !slices.Contains(pointers, owner) || (len(pointers) == 2 && !slices.Contains(pointers, cluster)) {
			return nil, kaname.ErrSourceUnconfirmed
		}
	case "account":
		if len(pointers) == 0 {
			return []childRegistrationNamedEdge{cluster}, nil
		}
		if !slices.Equal(pointers, []childRegistrationNamedEdge{cluster}) {
			return nil, kaname.ErrSourceUnconfirmed
		}
	}
	return pointers, nil
}
