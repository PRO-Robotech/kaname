// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/hierarchy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
)

const ordinaryRegistrationPathLimit = 64

type ordinaryRegistrationTopologyNode struct {
	object  domain.MirrorObject
	sources initialRegistrationAncestorSources
	policy  domain.WritePolicy
	facts   []registrationProgramFact
}

type ordinaryRegistrationTopology struct {
	root       domain.ResourceRef
	coordinate domain.ScopeAnchor
	source     *resourceSourceCapture
	nodes      map[domain.ScopeAnchor]*ordinaryRegistrationTopologyNode
	ordered    []domain.ScopeAnchor
	pathWork   int
	candidate  *registrationProgramFact
}

// Capture the reachable nodes for either side before ending the RR snapshot.
// The requested pointer is an additional lookup key here. Its presence in the
// NEW image is determined by the signed fold, including stale ordering.
func (p *resourceRegistrationPreparation) captureOrdinaryRegistrationTopology(ctx context.Context) (*ordinaryRegistrationTopology, error) {
	if p == nil || p.parents == nil || p.parents.source == nil || p.parents.source.sealed ||
		p.input.Action != kaname.ResourceDecisionRegister || !p.catalog.live ||
		p.row.ObjectType != p.catalog.identity.Dotted || !p.module.valid() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	t := &ordinaryRegistrationTopology{
		root:       domain.ResourceRef{Type: p.row.ObjectType, ID: p.row.ObjectID},
		coordinate: domain.ScopeAnchor{Type: p.catalog.identity.ObjectType, ID: p.row.ObjectID},
		source:     p.parents.source,
		nodes:      make(map[domain.ScopeAnchor]*ordinaryRegistrationTopologyNode),
	}
	condition := ""
	if _, ok := p.catalog.policy.Pointer(p.input.Tuple.Relation); ok {
		t.candidate = &registrationProgramFact{
			registrationProgramCoordinate: registrationProgramCoordinate{Type: t.coordinate.Type, ID: t.coordinate.ID},
			Relation:                      p.input.Tuple.Relation, Subject: p.input.Tuple.User, Condition: &condition,
			Params: map[string]json.RawMessage{},
		}
	}
	if err := t.capturePathNodes(ctx, p.parents, t.coordinate, nil); err != nil {
		return nil, err
	}
	return t, ctx.Err()
}

func (t *ordinaryRegistrationTopology) capturePathNodes(ctx context.Context, parents *resourceParentCapture, key domain.ScopeAnchor, path []domain.ScopeAnchor) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t.pathWork++
	if t.pathWork > ordinaryRegistrationPathLimit || len(path) > hierarchy.MaxPointerHops {
		return kaname.ErrSourceReadLimit
	}
	if slices.Contains(path, key) {
		return kaname.ErrSourceUnconfirmed
	}
	node := t.nodes[key]
	if node == nil {
		captured, err := t.captureTopologyNode(ctx, parents, key)
		if err != nil {
			return err
		}
		node = captured
		t.nodes[key] = node
		t.ordered = append(t.ordered, key)
	}

	facts := node.facts
	if key == t.coordinate && t.candidate != nil {
		facts = append(slices.Clone(facts), *t.candidate)
	}
	targets, err := ordinaryRegistrationPointerTargets(node.policy, facts)
	if err != nil {
		return err
	}
	for _, pointer := range node.policy.Pointers {
		hop := authzmodel.EffectHop{From: key.Type, Pointer: pointer.Name, To: pointer.Type}
		for _, target := range targets[hop] {
			if err := t.capturePathNodes(ctx, parents, target, append(slices.Clone(path), key)); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (t *ordinaryRegistrationTopology) captureTopologyNode(ctx context.Context, parents *resourceParentCapture, key domain.ScopeAnchor) (*ordinaryRegistrationTopologyNode, error) {
	node := &ordinaryRegistrationTopologyNode{}
	if key.Type == "cluster" && key.ID == domain.ClusterSingletonID {
		rows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: resourceSourceRegistrationCluster, typ: key.Type, id: key.ID})
		if err != nil {
			return nil, err
		}
		roots, err := resourceDecodeRows[struct {
			ID string `json:"id"`
		}](rows)
		if err != nil || len(roots) != 1 || roots[0].ID != key.ID {
			return nil, kaname.ErrSourceUnconfirmed
		}
		node.policy.ObjectType = key.Type
		node.object = domain.MirrorObject{ObjectType: "iam.cluster", ObjectID: key.ID}
	} else {
		captured, err := parents.catalog(ctx, key.Type)
		if err != nil {
			return nil, err
		}
		selected, known := captured.selected()
		if !known || !selected.live || selected.identity.ObjectType != key.Type {
			return nil, kaname.ErrSourceUnconfirmed
		}
		node.policy = selected.policy
		object, present, err := parents.captureObjectProjection(ctx, selected.identity.Dotted, key.ID)
		if err != nil {
			return nil, err
		}
		if !present && key != t.coordinate {
			return nil, kaname.ErrSourceUnconfirmed
		}
		node.object = object
		if key != t.coordinate && domain.FeedSourceForType(selected.identity.Dotted) == domain.FeedMirror {
			for _, kind := range []resourceSourceKind{resourceSourceParentEdges, resourceSourceRegistrationScopes, resourceSourceRegistrationPointers,
				resourceSourceObjectReceipts, resourceSourceObjectRetirement} {
				if _, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: kind, typ: key.Type, id: key.ID}); err != nil {
					return nil, err
				}
			}
		}
	}
	var err error
	node.sources, err = captureInitialRegistrationAncestorSources(ctx, parents, key)
	if err != nil {
		return nil, err
	}
	node.facts, err = resourceDecodeRows[registrationProgramFact](node.sources.facts)
	if err != nil {
		return nil, err
	}
	return node, nil
}

func ordinaryRegistrationPointerTargets(policy domain.WritePolicy, facts []registrationProgramFact) (map[authzmodel.EffectHop][]domain.ScopeAnchor, error) {
	out := make(map[authzmodel.EffectHop][]domain.ScopeAnchor)
	for _, fact := range facts {
		pointer, known := policy.Pointer(fact.Relation)
		if !known {
			continue
		}
		typ, id, valid := strings.Cut(fact.Subject, ":")
		if fact.Type != policy.ObjectType || !valid || typ != pointer.Type || !nativeQuestionToken(id) ||
			fact.Condition == nil || *fact.Condition != "" || fact.Params == nil || len(fact.Params) != 0 {
			return nil, kaname.ErrSourceUnconfirmed
		}
		hop := authzmodel.EffectHop{From: policy.ObjectType, Pointer: pointer.Name, To: pointer.Type}
		target := domain.ScopeAnchor{Type: typ, ID: id}
		if !slices.Contains(out[hop], target) {
			out[hop] = append(out[hop], target)
		}
	}
	return out, nil
}

// effectImages chooses the actual root pointer side from the physical fold.
// Every reachable ancestor was read in RR. An unmatched path cannot become
// evidence, including when a formerly unknown pointer is requested on replay.
func (t *ordinaryRegistrationTopology) effectImages(tuple service.RelationTuple, program registrationSemanticProgram) (*granteffect.ResourceRegistrationImage, granteffect.ResourceRegistrationImage, error) {
	if t == nil || t.source == nil || !t.source.sealed || t.nodes[t.coordinate] == nil {
		return nil, granteffect.ResourceRegistrationImage{}, kaname.ErrSourceUnconfirmed
	}
	root := t.nodes[t.coordinate]
	if !sameRegistrationFactCensus(root.facts, program.Before.Facts) {
		return nil, granteffect.ResourceRegistrationImage{}, kaname.ErrAuthorityClassificationChanged
	}
	coordinate := registrationProgramCoordinate{Type: t.coordinate.Type, ID: t.coordinate.ID}
	beforeFact, afterFact, err := registrationFoldProjection(coordinate, tuple, program.Before.Facts, program.FoldImages)
	if err != nil {
		return nil, granteffect.ResourceRegistrationImage{}, err
	}
	before, err := t.registrationImage(program.Before.Mirror, root.facts)
	if err != nil {
		return nil, granteffect.ResourceRegistrationImage{}, err
	}
	facts := root.facts
	if !sameRegistrationProgramFact(beforeFact, afterFact) {
		facts = make([]registrationProgramFact, 0, len(root.facts)+1)
		for _, fact := range root.facts {
			if fact.Relation != tuple.Relation || fact.Subject != tuple.User {
				facts = append(facts, fact)
			}
		}
		if afterFact != nil {
			facts = append(facts, *afterFact)
		}
	}
	after, err := t.registrationImage(program.After.Mirror, facts)
	if err != nil || after == nil {
		return nil, granteffect.ResourceRegistrationImage{}, kaname.ErrSourceUnconfirmed
	}
	return before, *after, nil
}

func sameRegistrationFactCensus(old, next []registrationProgramFact) bool {
	if len(old) != len(next) || next == nil {
		return false
	}
	facts := make(map[[2]string]*registrationProgramFact, len(old))
	for n := range old {
		fact := &old[n]
		key := [2]string{fact.Relation, fact.Subject}
		if facts[key] != nil {
			return false
		}
		facts[key] = fact
	}
	for n := range next {
		fact := &next[n]
		key := [2]string{fact.Relation, fact.Subject}
		prior := facts[key]
		if prior == nil || !sameRegistrationProgramFact(prior, fact) {
			return false
		}
		delete(facts, key)
	}
	return len(facts) == 0
}

func (t *ordinaryRegistrationTopology) registrationImage(mirrorJSON json.RawMessage, facts []registrationProgramFact) (*granteffect.ResourceRegistrationImage, error) {
	var mirror *registrationProgramMirror
	if json.Unmarshal(mirrorJSON, &mirror) != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if mirror == nil {
		return nil, nil
	}
	if mirror.Type != t.root.Type || mirror.ID != t.root.ID || mirror.Labels == nil || mirror.AccessLabels == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	object := domain.MirrorObject{ObjectType: mirror.Type, ObjectID: mirror.ID, ParentProjectID: mirror.Project,
		Labels: mirror.Labels, AccessLabels: mirror.AccessLabels}
	if mirror.Account != "" {
		object.ParentAccountIDs = []string{mirror.Account}
	} else if mirror.Project != "" {
		project := t.nodes[domain.ScopeAnchor{Type: "project", ID: mirror.Project}]
		if project == nil || len(project.object.ParentAccountIDs) != 1 {
			return nil, kaname.ErrSourceUnconfirmed
		}
		object.ParentAccountIDs = slices.Clone(project.object.ParentAccountIDs)
	}
	image := &granteffect.ResourceRegistrationImage{Object: object}
	if err := t.appendImagePaths(image, t.coordinate, facts, nil); err != nil {
		return nil, err
	}
	return image, nil
}

func (t *ordinaryRegistrationTopology) appendImagePaths(image *granteffect.ResourceRegistrationImage, key domain.ScopeAnchor,
	facts []registrationProgramFact, prefix []authzmodel.EffectHop,
) error {
	node := t.nodes[key]
	if node == nil {
		return kaname.ErrSourceUnconfirmed
	}
	targets, err := ordinaryRegistrationPointerTargets(node.policy, facts)
	if err != nil {
		return err
	}
	for _, pointer := range node.policy.Pointers {
		if len(prefix) >= hierarchy.MaxPointerHops ||
			len(image.Ancestors)+len(image.AbsentPaths) >= ordinaryRegistrationPathLimit {
			return kaname.ErrSourceReadLimit
		}
		hop := authzmodel.EffectHop{From: key.Type, Pointer: pointer.Name, To: pointer.Type}
		path := append(slices.Clone(prefix), hop)
		values := targets[hop]
		switch len(values) {
		case 0:
			image.AbsentPaths = append(image.AbsentPaths, path)
		case 1:
			parent := t.nodes[values[0]]
			if parent == nil || parent.object.ObjectID != values[0].ID {
				return kaname.ErrSourceUnconfirmed
			}
			image.Ancestors = append(image.Ancestors, granteffect.RegistrationAncestor{Path: path, Object: parent.object})
			if err := t.appendImagePaths(image, values[0], parent.facts, path); err != nil {
				return err
			}
		default:
			// The current effect image associates one object with each named
			// path. A multi-valued path cannot be put into that representation.
			return kaname.ErrSourceUnconfirmed
		}
	}
	return nil
}
