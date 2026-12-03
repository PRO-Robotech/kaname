// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"cmp"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
	"github.com/PRO-Robotech/kaname/internal/hierarchy"
)

// ChildRegistrationPointer is one effective, unconditional edge of a held
// ancestor. Parent uses the live dotted catalog coordinate.
type ChildRegistrationPointer struct {
	Relation string
	Parent   domain.ResourceRef
}

// ChildRegistrationAncestor contains the mirror and the complete set of
// outgoing pointers at its coordinate. An empty set must be explicit.
type ChildRegistrationAncestor struct {
	Object   domain.MirrorObject
	Pointers []ChildRegistrationPointer
}

// ChildRegistrationEffects specializes a source on a newly registered child
// and the effective edges reached through its one new parent pointer. The
// writer must prove OLD absence, hold the source census, and confirm that the
// named model graph and the serving scope graph admit the same effects.
type ChildRegistrationEffects struct {
	compiler *Compiler
	root     domain.ResourceRef
	graph    map[domain.ResourceRef]childRegistrationNode
}

type childRegistrationNode struct {
	model string
	ChildRegistrationAncestor
}

// PrepareChildRegistration checks the prospective mirror against the published
// policy. The child writer initializes both label maps and has no creator fact.
func (b *Bundle) PrepareChildRegistration(child domain.MirrorObject,
	ancestors map[domain.ResourceRef]ChildRegistrationAncestor,
) (*ChildRegistrationEffects, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	invalid := errors.New("invalid child registration hierarchy image")
	if len(ancestors) >= domain.MaxParentHierarchyNodes {
		return nil, ErrUnionLimit
	}
	if len(ancestors) == 0 {
		return nil, invalid
	}
	root := domain.ResourceRef{Type: child.ObjectType, ID: child.ObjectID}
	policy, ok := b.ChildRegistration(root.Type)
	if !ok || domain.FeedSourceForType(root.Type) != domain.FeedMirror ||
		len(child.Labels) != 0 || len(child.AccessLabels) != 0 || child.CreatedBy != "" {
		return nil, invalid
	}
	target, err := policy.Path.Resolve(root.ID)
	if err != nil {
		return nil, invalid
	}
	parentType, ok := b.ChildRegistrationParentDotted(policy.Path.ParentType, target.ParentAction)
	if !ok {
		return nil, invalid
	}
	_, parentID, _ := strings.Cut(target.ParentObject, ":")
	parent := domain.ResourceRef{Type: parentType, ID: parentID}
	if _, present := ancestors[root]; present {
		return nil, invalid
	}
	graph := make(map[domain.ResourceRef]childRegistrationNode, len(ancestors)+1)
	modelCoordinates := map[domain.ResourceRef]bool{{Type: policy.Path.ChildType, ID: root.ID}: true}
	edgeCount := 1
	for ref, ancestor := range ancestors {
		if len(ancestor.Pointers) > hierarchy.MaxImmediateParents {
			return nil, ErrUnionLimit
		}
		edgeCount += len(ancestor.Pointers)
		if edgeCount > domain.MaxParentHierarchyEdges {
			return nil, ErrUnionLimit
		}
		node, valid := b.compiler.childRegistrationNode(ref, ancestor)
		modelRef := domain.ResourceRef{Type: node.model, ID: ref.ID}
		if !valid || modelCoordinates[modelRef] {
			return nil, invalid
		}
		modelCoordinates[modelRef] = true
		graph[ref] = node
	}
	node, valid := b.compiler.childRegistrationNode(root, ChildRegistrationAncestor{Object: child,
		Pointers: []ChildRegistrationPointer{{Relation: "parent", Parent: parent}}})
	if !valid || node.model != policy.Path.ChildType || graph[parent].model != policy.Path.ParentType {
		return nil, invalid
	}
	graph[root] = node
	if !b.compiler.childRegistrationGraphClosed(root, graph) {
		return nil, invalid
	}
	return &ChildRegistrationEffects{compiler: b.compiler, root: root, graph: graph}, nil
}

func (c *Compiler) childRegistrationNode(ref domain.ResourceRef,
	ancestor ChildRegistrationAncestor,
) (childRegistrationNode, bool) {
	obj := ancestor.Object
	model, known := c.facts.FGAObjectType(ref.Type)
	if ref.Type == "iam.cluster" && ref.ID == domain.ClusterSingletonID {
		model, known = "cluster", true
	}
	if !known || grantcapability.IsInternalObjectType(model) || ref.Type != obj.ObjectType || ref.ID != obj.ObjectID ||
		!materializedToken(ref.ID) || ancestor.Pointers == nil || !initialRegistrationLabelsValid(obj) ||
		len(obj.ParentAccountIDs) > 1 ||
		(obj.ParentProjectID != "" && domain.ScopeProject.ValidateAgainst("project", obj.ParentProjectID) != nil) ||
		(len(obj.ParentAccountIDs) == 1 && domain.ScopeAccount.ValidateAgainst("account", obj.ParentAccountIDs[0]) != nil) {
		return childRegistrationNode{}, false
	}
	switch model {
	case "account":
		if !slices.Equal(obj.ParentAccountIDs, []string{obj.ObjectID}) || obj.ParentProjectID != "" {
			return childRegistrationNode{}, false
		}
	case "project":
		if obj.ParentProjectID != obj.ObjectID || len(obj.ParentAccountIDs) != 1 {
			return childRegistrationNode{}, false
		}
	case "cluster":
		if obj.ObjectID != domain.ClusterSingletonID || obj.ParentProjectID != "" || len(obj.ParentAccountIDs) != 0 {
			return childRegistrationNode{}, false
		}
	}
	ancestor.Object.ParentAccountIDs = slices.Clone(obj.ParentAccountIDs)
	ancestor.Object.Labels = maps.Clone(obj.Labels)
	ancestor.Object.AccessLabels = maps.Clone(obj.AccessLabels)
	ancestor.Pointers = slices.Clone(ancestor.Pointers)
	return childRegistrationNode{model: model, ChildRegistrationAncestor: ancestor}, true
}

// Keep missing paths distinct from a missing node in the source population.
// Reaching a shared ancestor through another valid branch is allowed.
func (c *Compiler) childRegistrationGraphClosed(root domain.ResourceRef,
	graph map[domain.ResourceRef]childRegistrationNode,
) bool {
	seen, current := make(map[domain.ResourceRef]bool), make(map[domain.ResourceRef]bool)
	var visit func(domain.ResourceRef) bool
	visit = func(ref domain.ResourceRef) bool {
		if seen[ref] {
			return true
		}
		if current[ref] {
			return false
		}
		current[ref] = true
		node := graph[ref]
		pointers := make(map[ChildRegistrationPointer]bool, len(node.Pointers))
		for _, pointer := range node.Pointers {
			parent, present := graph[pointer.Parent]
			hop := authzmodel.EffectHop{From: node.model, Pointer: pointer.Relation, To: parent.model}
			if !present || pointers[pointer] || !slices.Contains(c.parents[node.model], hop) || !visit(pointer.Parent) {
				return false
			}
			pointers[pointer] = true
		}
		delete(current, ref)
		seen[ref] = true
		return true
	}
	return visit(root) && len(seen) == len(graph)
}

// Binding evaluates the held role carrier for one recipient.
func (r *ChildRegistrationEffects) Binding(binding Binding) MetadataDelta {
	return r.childBinding(binding, domain.ScopeAnchor{})
}

// ServingBinding includes the scope used by Check/List. The caller has verified
// that the binding anchor occurs in the held flat closure. A physical mirror
// stores a primary project/account, while the grant arm joins every flat scope.
func (r *ChildRegistrationEffects) ServingBinding(binding Binding) MetadataDelta {
	if r == nil || r.compiler == nil {
		return MetadataDelta{}
	}
	for ref, node := range r.graph {
		if node.model == binding.Scope.Type && ref.ID == binding.Scope.ID {
			return r.childBinding(binding, binding.Scope)
		}
	}
	return r.compiler.initialRegistrationFailure("child registration carrier outside serving scope")
}

func (r *ChildRegistrationEffects) childBinding(binding Binding, serving domain.ScopeAnchor) MetadataDelta {
	if r == nil || r.compiler == nil {
		return MetadataDelta{}
	}
	if len(binding.Subjects) == 0 {
		return r.compiler.initialRegistrationFailure("child registration binding recipients omitted")
	}
	return r.specialize(r.compiler.compileBinding(binding, nil, r.root.Type), serving)
}

// Direct evaluates an independently witnessed fact at the root or an ancestor.
func (r *ChildRegistrationEffects) Direct(source Direct) MetadataDelta {
	if r == nil || r.compiler == nil {
		return MetadataDelta{}
	}
	for ref, node := range r.graph {
		if node.model == source.ObjectType && ref.ID == source.ObjectID {
			return r.specialize(r.compiler.CompileDirect(source), domain.ScopeAnchor{})
		}
	}
	return r.compiler.initialRegistrationFailure("direct source outside child registration hierarchy")
}

type childRegistrationPath struct {
	key, prefix string
	depth       int
	hop         authzmodel.EffectHop
	constraints []Constraint
}

func childRegistrationPaths(effect Effect, root []authzmodel.EffectHop) []childRegistrationPath {
	paths := make(map[string]*childRegistrationPath)
	for _, constraint := range effect.Constraints {
		if len(constraint.Path) <= len(root) || !slices.Equal(constraint.Path[:len(root)], root) {
			continue
		}
		prefix := ""
		path := constraint.Path[len(root):]
		for i, hop := range path {
			key := authzmodel.EffectPathKey(path[:i+1])
			if paths[key] == nil {
				paths[key] = &childRegistrationPath{key: key, prefix: prefix, depth: i + 1, hop: hop}
			}
			prefix = key
		}
		paths[prefix].constraints = append(paths[prefix].constraints, constraint)
	}
	out := make([]childRegistrationPath, 0, len(paths))
	for _, path := range paths {
		out = append(out, *path)
	}
	slices.SortFunc(out, func(a, b childRegistrationPath) int {
		if a.depth != b.depth {
			return cmp.Compare(a.depth, b.depth)
		}
		return cmp.Compare(a.key, b.key)
	})
	return out
}

func (r *ChildRegistrationEffects) specialize(source Set, serving domain.ScopeAnchor) MetadataDelta {
	if !source.Complete() {
		return MetadataDelta{Before: source, After: source}
	}
	node := r.graph[r.root]
	delta := MetadataDelta{Before: Set{identity: r.compiler.identity}, After: Set{identity: r.compiler.identity, steps: source.steps}}
	after := &delta.After
	limit := func() MetadataDelta {
		if !after.limited {
			after.limited = true
			after.obligations = append(after.obligations, Obligation{Code: "structural_limit", Detail: "child registration effect work"})
		}
		return delta
	}
	for _, effect := range source.effects {
		after.steps += 1 + len(effect.Constraints)
		if after.steps > MaxSteps {
			return limit()
		}
		root, relevant, err := initialRegistrationRootPath(effect, node.model)
		if err != nil {
			return r.compiler.initialRegistrationFailure(err.Error())
		}
		if !relevant {
			continue
		}
		refs := map[string]domain.ResourceRef{"": r.root}
		objects := map[string]domain.MirrorObject{"": childRegistrationServingObject(node.Object, serving)}
		if err := r.specializeEffect(after, effect, root, childRegistrationPaths(effect, root), refs, objects, serving); err != nil {
			if errors.Is(err, ErrUnionLimit) {
				return limit()
			}
			return r.compiler.initialRegistrationFailure(err.Error())
		}
	}
	return delta
}

// Resolve each required path against the same concrete images of its prefixes.
// Independently matching the endpoint and its ancestor would allow a selector
// to borrow a label from a different branch.
func (r *ChildRegistrationEffects) specializeEffect(out *Set, effect Effect, root []authzmodel.EffectHop,
	paths []childRegistrationPath, refs map[string]domain.ResourceRef, objects map[string]domain.MirrorObject, serving domain.ScopeAnchor,
) error {
	out.steps++
	if out.steps > MaxSteps {
		return ErrUnionLimit
	}
	if len(paths) == 0 {
		exact, matches, err := specializeInitialRegistrationEffect(effect, root, r.graph[r.root].model, objects, nil)
		if err != nil || !matches {
			return err
		}
		r.compiler.append(out, exact)
		if out.limited {
			return ErrUnionLimit
		}
		return nil
	}
	path := paths[0]
	for _, pointer := range r.graph[refs[path.prefix]].Pointers {
		parent := r.graph[pointer.Parent]
		out.steps += 1 + len(path.constraints)
		if out.steps > MaxSteps {
			return ErrUnionLimit
		}
		if pointer.Relation != path.hop.Pointer || parent.model != path.hop.To {
			continue
		}
		object := childRegistrationServingObject(parent.Object, serving)
		if slices.ContainsFunc(path.constraints, func(c Constraint) bool {
			return !initialRegistrationConstraintMatches(c, object)
		}) {
			continue
		}
		refs[path.key], objects[path.key] = pointer.Parent, object
		if err := r.specializeEffect(out, effect, root, paths[1:], refs, objects, serving); err != nil {
			return err
		}
	}
	delete(refs, path.key)
	delete(objects, path.key)
	return nil
}

// Match only the carrier's already-proven scope; identity, both label maps,
// and the symbolic Within carried into the authorizer remain untouched.
func childRegistrationServingObject(object domain.MirrorObject, scope domain.ScopeAnchor) domain.MirrorObject {
	switch scope.Type {
	case "project":
		object.ParentProjectID = scope.ID
	case "account":
		object.ParentAccountIDs = []string{scope.ID}
	}
	return object
}
