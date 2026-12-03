// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/hierarchy"
)

// ResourceRegistrationImage describes one held projection of an ordinary
// external resource. The writer supplies exact images and explicitly proves
// missing paths. An omitted path cannot be used as evidence of its absence.
type ResourceRegistrationImage struct {
	Object      domain.MirrorObject
	Ancestors   []RegistrationAncestor
	AbsentPaths [][]authzmodel.EffectHop
}

type resourceRegistrationEffectImage struct {
	nodes  map[string]domain.MirrorObject
	absent map[string]bool
}

// ResourceRegistrationChange specializes the same resource on its OLD and NEW
// topology. The writer holds both the carrier census and the evidence used to
// construct these images.
type ResourceRegistrationChange struct {
	compiler *Compiler
	root     domain.ResourceRef
	rootType string
	before   resourceRegistrationEffectImage
	after    resourceRegistrationEffectImage
}

// PrepareResourceRegistrationChange accepts nil OLD only for a resource whose
// absence the writer proved. NEW must name the same exact external coordinate.
func (b *Bundle) PrepareResourceRegistrationChange(root domain.ResourceRef, before *ResourceRegistrationImage, after ResourceRegistrationImage) (*ResourceRegistrationChange, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	c := b.compiler
	typ, known := c.facts.FGAObjectType(root.Type)
	if !known || strings.HasPrefix(root.Type, "iam.") || grantcapability.IsInternalObjectType(typ) ||
		domain.FeedSourceForType(root.Type) != domain.FeedMirror || !materializedToken(root.ID) {
		return nil, errors.New("invalid external registration coordinate")
	}
	change := &ResourceRegistrationChange{compiler: c, root: root, rootType: typ}
	var err error
	if before != nil {
		change.before, err = c.registrationEffectImage(root, typ, *before)
		if err != nil {
			return nil, fmt.Errorf("OLD registration image: %w", err)
		}
	}
	change.after, err = c.registrationEffectImage(root, typ, after)
	if err != nil {
		return nil, fmt.Errorf("NEW registration image: %w", err)
	}
	return change, nil
}

// Binding computes OLD and NEW effects for a single recipient of a standing
// carrier. Both sides use the same authored or held materialized rules.
func (r *ResourceRegistrationChange) Binding(binding Binding) MetadataDelta {
	if r == nil || r.compiler == nil {
		return MetadataDelta{}
	}
	if len(binding.Subjects) == 0 {
		return r.compiler.initialRegistrationFailure("binding recipient census omitted")
	}
	return r.delta(r.compiler.compileBinding(binding, nil, r.root.Type), r.before.nodes != nil, true)
}

// Direct computes an independently witnessed direct carrier. The booleans
// identify the sides on which the exact fact and its producer are established.
// A direct assertion can be introduced even when both resource images match.
func (r *ResourceRegistrationChange) Direct(source Direct, presentBefore, presentAfter bool) MetadataDelta {
	return r.direct(source, nil, presentBefore, presentAfter)
}

// ScopedDirect retains the producing grant's exact scope on the primitive.
// A verified old object outside that scope cannot supply coverage for NEW.
func (r *ResourceRegistrationChange) ScopedDirect(source Direct, scope domain.ScopeAnchor, presentBefore, presentAfter bool) MetadataDelta {
	return r.direct(source, &scope, presentBefore, presentAfter)
}

func (r *ResourceRegistrationChange) direct(source Direct, scope *domain.ScopeAnchor, presentBefore, presentAfter bool) MetadataDelta {
	if r == nil || r.compiler == nil {
		return MetadataDelta{}
	}
	before, oldFound := r.before.coordinate(r.compiler, source)
	after, newFound := r.after.coordinate(r.compiler, source)
	if (!presentBefore && !presentAfter) || (presentBefore && !oldFound) || (presentAfter && !newFound) {
		return r.compiler.initialRegistrationFailure("direct source is outside the held registration coordinates")
	}
	effects := r.compiler.CompileDirect(source)
	if scope != nil && effects.Complete() {
		if !domain.IsScopeAnchorKind(scope.Type) || domain.DeriveFromResourceType(scope.Type).ValidateAgainst(scope.Type, scope.ID) != nil ||
			(presentBefore && !before.IsContainedIn(*scope)) || (presentAfter && !after.IsContainedIn(*scope)) {
			return r.compiler.initialRegistrationFailure("direct source is outside the held registration scope")
		}
		scoped := Set{identity: effects.identity, steps: effects.steps}
		for _, effect := range effects.effects {
			if len(effect.Constraints) != 1 {
				return r.compiler.initialRegistrationFailure("direct source scope requires an exact primitive")
			}
			primitive := effect.Constraints[0]
			if primitive.Type != source.ObjectType || primitive.Region.Objects.Kind != grantcoverage.ObjectIDs ||
				!slices.Equal(primitive.Region.Objects.IDs, []string{source.ObjectID}) {
				return r.compiler.initialRegistrationFailure("direct source primitive differs from its held coordinate")
			}
			primitive.Within = scope
			effect.Constraints = []Constraint{primitive}
			r.compiler.append(&scoped, effect)
		}
		effects = scoped
	}
	return r.delta(effects, presentBefore, presentAfter)
}

func (r *ResourceRegistrationChange) delta(source Set, before, after bool) MetadataDelta {
	result := MetadataDelta{Before: Set{identity: r.compiler.identity}, After: Set{identity: r.compiler.identity}}
	if before {
		result.Before = r.compiler.specializeObject(source, r.rootType, r.before.nodes, r.before.absent).After
	}
	if after {
		result.After = r.compiler.specializeObject(source, r.rootType, r.after.nodes, r.after.absent).After
	}
	return result
}

func (i resourceRegistrationEffectImage) coordinate(c *Compiler, source Direct) (domain.MirrorObject, bool) {
	for _, obj := range i.nodes {
		typ, known := c.facts.FGAObjectType(obj.ObjectType)
		if obj.ObjectType == "iam.cluster" && obj.ObjectID == domain.ClusterSingletonID {
			typ, known = "cluster", true
		}
		if known && typ == source.ObjectType && obj.ObjectID == source.ObjectID {
			return obj, true
		}
	}
	return domain.MirrorObject{}, false
}

func (c *Compiler) registrationEffectImage(root domain.ResourceRef, rootType string, image ResourceRegistrationImage) (resourceRegistrationEffectImage, error) {
	rootObject := image.Object
	if rootObject.ObjectType != root.Type || rootObject.ObjectID != root.ID ||
		!registrationEffectObjectValid(rootObject) || len(image.Ancestors)+len(image.AbsentPaths) > maxInitialRegistrationAncestorPaths {
		return resourceRegistrationEffectImage{}, errors.New("invalid registration root or path count")
	}
	out := resourceRegistrationEffectImage{
		nodes:  map[string]domain.MirrorObject{"": cloneRegistrationEffectObject(rootObject)},
		absent: make(map[string]bool, len(image.AbsentPaths)),
	}
	coordinates := map[domain.ResourceRef]domain.MirrorObject{root: rootObject}
	for _, ancestor := range image.Ancestors {
		path, obj := ancestor.Path, ancestor.Object
		if err := c.validateRegistrationEffectPath(rootType, path); err != nil {
			return resourceRegistrationEffectImage{}, err
		}
		typ, known := c.facts.FGAObjectType(obj.ObjectType)
		if obj.ObjectType == "iam.cluster" && obj.ObjectID == domain.ClusterSingletonID {
			typ, known = "cluster", true
		}
		ref := domain.ResourceRef{Type: obj.ObjectType, ID: obj.ObjectID}
		key := authzmodel.EffectPathKey(path)
		if !known || path[len(path)-1].To != typ || ref == root || !registrationEffectObjectValid(obj) {
			return resourceRegistrationEffectImage{}, errors.New("invalid registration ancestor coordinate")
		}
		if _, exists := out.nodes[key]; exists {
			return resourceRegistrationEffectImage{}, errors.New("ambiguous registration ancestor path")
		}
		if prior, seen := coordinates[ref]; seen && !reflect.DeepEqual(prior, obj) {
			return resourceRegistrationEffectImage{}, errors.New("inconsistent registration ancestor images")
		}
		coordinates[ref], out.nodes[key] = obj, cloneRegistrationEffectObject(obj)
	}
	for _, path := range image.AbsentPaths {
		if err := c.validateRegistrationEffectPath(rootType, path); err != nil {
			return resourceRegistrationEffectImage{}, err
		}
		key := authzmodel.EffectPathKey(path)
		if _, present := out.nodes[key]; present || out.absent[key] {
			return resourceRegistrationEffectImage{}, errors.New("contradictory or duplicate registration absence")
		}
		out.absent[key] = true
	}
	for _, ancestor := range image.Ancestors {
		if err := registrationEffectPrefixes(out, ancestor.Path); err != nil {
			return resourceRegistrationEffectImage{}, err
		}
	}
	for _, path := range image.AbsentPaths {
		if err := registrationEffectPrefixes(out, path); err != nil {
			return resourceRegistrationEffectImage{}, err
		}
	}
	return out, nil
}

func (c *Compiler) validateRegistrationEffectPath(rootType string, path []authzmodel.EffectHop) error {
	if len(path) == 0 || len(path) > hierarchy.MaxPointerHops || path[0].From != rootType {
		return errors.New("invalid registration path")
	}
	for i, hop := range path {
		if hop.To == rootType || (i > 0 && path[i-1].To != hop.From) ||
			!c.plans.EffectDirectAccepts(hop.From, hop.Pointer, hop.To, "", "") {
			return errors.New("registration path does not match the held model")
		}
	}
	return nil
}

func registrationEffectPrefixes(image resourceRegistrationEffectImage, path []authzmodel.EffectHop) error {
	for n := 1; n < len(path); n++ {
		if _, present := image.nodes[authzmodel.EffectPathKey(path[:n])]; !present {
			return errors.New("registration path prefix was omitted")
		}
	}
	return nil
}

func registrationEffectObjectValid(object domain.MirrorObject) bool {
	if !materializedToken(object.ObjectID) || !initialRegistrationLabelsValid(object) ||
		(object.ParentProjectID != "" && domain.ScopeProject.ValidateAgainst("project", object.ParentProjectID) != nil) ||
		len(object.ParentAccountIDs) > hierarchy.MaxImmediateParents {
		return false
	}
	if object.ObjectType == "iam.cluster" {
		return object.ObjectID == domain.ClusterSingletonID && object.ParentProjectID == "" && len(object.ParentAccountIDs) == 0
	}
	for _, account := range object.ParentAccountIDs {
		if domain.ScopeAccount.ValidateAgainst("account", account) != nil {
			return false
		}
	}
	return true
}

func cloneRegistrationEffectObject(object domain.MirrorObject) domain.MirrorObject {
	object.Labels = maps.Clone(object.Labels)
	object.AccessLabels = maps.Clone(object.AccessLabels)
	object.ParentAccountIDs = slices.Clone(object.ParentAccountIDs)
	return object
}
