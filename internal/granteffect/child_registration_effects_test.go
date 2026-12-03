// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/stretchr/testify/require"
)

func childRegistrationEffectFixture(t *testing.T) (*Bundle, domain.MirrorObject, map[domain.ResourceRef]ChildRegistrationAncestor) {
	t.Helper()
	compiler := childRegistrationRoleFixture(t, true)
	bundle := &Bundle{compiler: compiler, modelSource: modelFixture, canonicalCatalog: []byte("{}")}
	parent := domain.ResourceRef{Type: "registry.registries", ID: "parent-a"}
	account := domain.ResourceRef{Type: "iam.account", ID: "acc-a"}
	child := domain.MirrorObject{ObjectType: "registry.repositories", ObjectID: "parent-a/child-a", ParentAccountIDs: []string{account.ID}}
	return bundle, child, map[domain.ResourceRef]ChildRegistrationAncestor{
		parent: {
			Object: domain.MirrorObject{ObjectType: parent.Type, ObjectID: parent.ID, ParentAccountIDs: []string{account.ID},
				Labels: map[string]string{"team": "ordinary"}, AccessLabels: map[string]string{"team": "protected"}},
			Pointers: []ChildRegistrationPointer{{Relation: "account", Parent: account}},
		},
		account: {
			Object:   domain.MirrorObject{ObjectType: account.Type, ObjectID: account.ID, ParentAccountIDs: []string{account.ID}},
			Pointers: []ChildRegistrationPointer{},
		},
	}
}

func TestChildRegistrationSpecializesInheritedFactAtExactCoordinates(t *testing.T) {
	bundle, child, ancestors := childRegistrationEffectFixture(t)
	proof, err := bundle.PrepareChildRegistration(child, ancestors)
	require.NoError(t, err)
	user := domain.Subject{Type: domain.SubjectTypeUser, ID: "user-a"}
	grant := Direct{SourceID: "held-grant", ObjectType: "strange_box", ObjectID: "parent-a", Relation: "child_registrar", Recipient: user}
	delta := completeMetadata(t, proof.Direct(grant))
	require.Empty(t, delta.Before.Effects())
	require.Len(t, delta.After.Effects(), 1)
	effect := delta.After.Effects()[0]
	require.Equal(t, "strange_item", effect.Type)
	require.Equal(t, grantcoverage.Action{Kind: grantcoverage.Relation, Name: "registration_via_parent"}, effect.Action)
	require.Equal(t, []Constraint{
		{Path: []authzmodel.EffectHop{{From: "strange_item", Pointer: "parent", To: "strange_box"}}, Type: "strange_box", Region: exact("strange_box", "parent-a")[0].Region},
		exact("strange_item", child.ObjectID)[0],
	}, effect.Constraints)
	grant.ObjectID = "parent-b"
	require.False(t, proof.Direct(grant).After.Complete())
	grant = Direct{SourceID: "held-account", ObjectType: "account", ObjectID: "acc-a", Relation: "admin", Recipient: user}
	delta = completeMetadata(t, proof.Direct(grant))
	require.NotEmpty(t, delta.After.Effects())
	for _, effect := range delta.After.Effects() {
		require.Len(t, effect.Constraints, 2)
		require.Equal(t, []string{"acc-a"}, effect.Constraints[0].Region.Objects.IDs)
		require.Equal(t, []string{child.ObjectID}, effect.Constraints[1].Region.Objects.IDs)
	}
}

func TestChildRegistrationChecksBothLabelMapsAndDirectSelectors(t *testing.T) {
	bundle, child, ancestors := childRegistrationEffectFixture(t)
	proof, err := bundle.PrepareChildRegistration(child, ancestors)
	require.NoError(t, err)
	// Verify the proof keeps the held image even if its caller changes a map.
	parent := ancestors[domain.ResourceRef{Type: "registry.registries", ID: "parent-a"}]
	parent.Object.AccessLabels["team"] = "changed"
	childRule := domain.Rule{Module: "registry", Resources: []string{"repositories"}, Verbs: []string{"get"}}
	for _, tc := range []struct {
		name string
		rule domain.Rule
		id   string
		want bool
	}{
		{"target names the child", childRule, child.ObjectID, true},
		{"target names a different child", childRule, "parent-a/another", false},
		{"nested protects the parent", domain.Rule{Module: "registry", Resources: []string{"registries"}, Verbs: []string{"get"},
			MatchAccessLabels: map[string]string{"team": "protected"}, Children: []domain.Rule{{Resources: []string{"repositories"}, Verbs: []string{"get"}}}}, "", true},
		{"ordinary value in protected predicate", domain.Rule{Module: "registry", Resources: []string{"registries"}, Verbs: []string{"get"},
			MatchAccessLabels: map[string]string{"team": "ordinary"}, Children: []domain.Rule{{Resources: []string{"repositories"}, Verbs: []string{"get"}}}}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := binding(tc.rule)
			binding.Subjects = []domain.Subject{binding.Recipient}
			if tc.id != "" {
				binding.Target = domain.AccessTarget{Resources: []domain.ResourceRef{{Type: child.ObjectType, ID: tc.id}}}
			}
			delta := completeMetadata(t, proof.Binding(binding))
			require.Empty(t, delta.Before.Effects())
			require.Equal(t, tc.want, len(delta.After.Effects()) != 0)
		})
	}
}

func TestChildRegistrationRequiresCompleteAncestorPointerImages(t *testing.T) {
	parent := domain.ResourceRef{Type: "registry.registries", ID: "parent-a"}
	account := domain.ResourceRef{Type: "iam.account", ID: "acc-a"}
	for _, tc := range []struct {
		name string
		edit func(domain.MirrorObject, map[domain.ResourceRef]ChildRegistrationAncestor) domain.MirrorObject
	}{
		{"parent not available", func(child domain.MirrorObject, graph map[domain.ResourceRef]ChildRegistrationAncestor) domain.MirrorObject {
			delete(graph, parent)
			return child
		}},
		{"ancestor pointed to but omitted", func(child domain.MirrorObject, graph map[domain.ResourceRef]ChildRegistrationAncestor) domain.MirrorObject {
			delete(graph, account)
			return child
		}},
		{"uncaptured pointers", func(child domain.MirrorObject, graph map[domain.ResourceRef]ChildRegistrationAncestor) domain.MirrorObject {
			node := graph[account]
			node.Pointers = nil
			graph[account] = node
			return child
		}},
		{"different pointer", func(child domain.MirrorObject, graph map[domain.ResourceRef]ChildRegistrationAncestor) domain.MirrorObject {
			graph[parent].Pointers[0].Relation = "project"
			return child
		}},
		{"label on new child", func(child domain.MirrorObject, _ map[domain.ResourceRef]ChildRegistrationAncestor) domain.MirrorObject {
			child.AccessLabels = map[string]string{"team": "protected"}
			return child
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle, child, ancestors := childRegistrationEffectFixture(t)
			_, err := bundle.PrepareChildRegistration(tc.edit(child, ancestors), ancestors)
			require.Error(t, err)
		})
	}
	bundle, child, ancestors := childRegistrationEffectFixture(t)
	node := ancestors[parent]
	node.Pointers = []ChildRegistrationPointer{}
	ancestors[parent] = node
	delete(ancestors, account)
	proof, err := bundle.PrepareChildRegistration(child, ancestors)
	require.NoError(t, err, "explicitly absent pointer is a complete image")
	binding := binding(domain.Rule{Module: "registry", Resources: []string{"repositories"}, Verbs: []string{"get"}})
	binding.Subjects = []domain.Subject{binding.Recipient}
	delta := completeMetadata(t, proof.Binding(binding))
	require.NotEmpty(t, delta.After.Effects())
}

func TestChildRegistrationRequiresOneConcreteAncestorForEachPath(t *testing.T) {
	bundle, child, ancestors := childRegistrationEffectFixture(t)
	parent := domain.ResourceRef{Type: "registry.registries", ID: "parent-a"}
	first := domain.ResourceRef{Type: "iam.account", ID: "acc-a"}
	second := domain.ResourceRef{Type: "iam.account", ID: "acc-b"}
	node := ancestors[parent]
	node.Pointers = append(node.Pointers, ChildRegistrationPointer{Relation: "account", Parent: second})
	ancestors[parent] = node
	ancestors[second] = ChildRegistrationAncestor{
		Object: domain.MirrorObject{ObjectType: second.Type, ObjectID: second.ID, ParentAccountIDs: []string{second.ID},
			AccessLabels: map[string]string{"team": "a"}},
		Pointers: []ChildRegistrationPointer{},
	}
	path := []authzmodel.EffectHop{
		{From: "strange_item", Pointer: "parent", To: "strange_box"},
		{From: "strange_box", Pointer: "account", To: "account"},
	}
	named := exact("account", first.ID)[0]
	named.Path = path
	protected := universe()
	protected.AccessLabels = map[string]string{"team": "a"}
	source := Set{identity: bundle.Identity(), effects: []Effect{{Kind: Use, Type: "strange_item",
		Action: grantcoverage.Action{Kind: grantcoverage.Verb, Name: "get"}, Constraints: []Constraint{
			named, {Type: "account", Path: path, Region: protected},
		}}}}
	proof, err := bundle.PrepareChildRegistration(child, ancestors)
	require.NoError(t, err)
	delta := completeMetadata(t, proof.specialize(source, domain.ScopeAnchor{}))
	require.Empty(t, delta.After.Effects(), "both constraints have to describe the same account")
	node = ancestors[first]
	node.Object.AccessLabels = map[string]string{"team": "a"}
	ancestors[first] = node
	proof, err = bundle.PrepareChildRegistration(child, ancestors)
	require.NoError(t, err)
	delta = completeMetadata(t, proof.specialize(source, domain.ScopeAnchor{}))
	require.Len(t, delta.After.Effects(), 1)
	require.Equal(t, []string{first.ID}, delta.After.Effects()[0].Constraints[1].Region.Objects.IDs)
}

func TestChildRegistrationSpecializesSecondaryServingScopeAndProtectedContainer(t *testing.T) {
	bundle, child, graph := childRegistrationEffectFixture(t)
	// The selected mirror points at its physical primary account. Check/List
	// can still serve an account-scoped carrier on a held second branch.
	child.ParentAccountIDs = []string{"acc-primary"}
	proof, err := bundle.PrepareChildRegistration(child, graph)
	require.NoError(t, err)
	parent := domain.ResourceRef{Type: "strange_box", ID: "parent-a"}
	account := domain.ResourceRef{Type: "account", ID: "acc-a"}
	require.NoError(t, proof.CheckServingParity([]domain.ResourceRef{parent, account}, []domain.ResourceRef{parent, account},
		[]string{"strange_box"}, NewProofBudget()))
	carrier := binding(domain.Rule{Module: "registry", Resources: []string{"registries"}, Verbs: []string{"get"},
		MatchAccessLabels: map[string]string{"team": "protected"},
		Children:          []domain.Rule{{Resources: []string{"repositories"}, Verbs: []string{"get"}}}})
	carrier.Scope = domain.ScopeAnchor(account)
	carrier.Subjects = []domain.Subject{carrier.Recipient}
	require.Empty(t, completeMetadata(t, proof.Binding(carrier)).After.Effects())
	serving := completeMetadata(t, proof.ServingBinding(carrier))
	require.NotEmpty(t, serving.After.Effects())
	for _, effect := range serving.After.Effects() {
		require.Contains(t, effect.Constraints, Constraint{
			Type: "strange_item", Region: exact("strange_item", child.ObjectID)[0].Region, Within: &carrier.Scope,
		})
	}
	carrier.Scope = domain.ScopeAnchor{Type: "account", ID: "acc-absent"}
	require.False(t, proof.ServingBinding(carrier).After.Complete())
}
