// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestResourceRegistrationChangeSameMirrorCanAddDirectEffect(t *testing.T) {
	bundle, initial := initialRegistrationFixture(t)
	image := ResourceRegistrationImage{Object: initial.New, Ancestors: initial.Ancestors}
	change, err := bundle.PrepareResourceRegistrationChange(initial.Root, &image, image)
	require.NoError(t, err)
	recipient := domain.Subject{Type: domain.SubjectTypeUser, ID: "user-a"}
	direct := Direct{SourceID: "registration-direct", ObjectType: "strange_box", ObjectID: initial.Root.ID, Relation: "admin", Recipient: recipient}
	add := completeMetadata(t, change.Direct(direct, false, true))
	require.Empty(t, add.Before.Effects())
	require.NotEmpty(t, add.After.Effects())
	proves(t, add.Before, add.After, false)

	replay := completeMetadata(t, change.Direct(direct, true, true))
	proves(t, replay.Before, replay.After, true)
	remove := completeMetadata(t, change.Direct(direct, true, false))
	require.NotEmpty(t, remove.Before.Effects())
	require.Empty(t, remove.After.Effects())

	direct.ObjectID = "unknown"
	require.False(t, change.Direct(direct, false, true).After.Complete())
}

func TestResourceRegistrationChangeOldNewLabelSelectors(t *testing.T) {
	bundle, initial := initialRegistrationFixture(t)
	old := ResourceRegistrationImage{Object: initial.New, Ancestors: initial.Ancestors}
	next := old
	next.Object.Labels = map[string]string{"team": "new"}
	next.Object.AccessLabels = map[string]string{"team": "protected-new"}
	change, err := bundle.PrepareResourceRegistrationChange(initial.Root, &old, next)
	require.NoError(t, err)

	for _, rule := range []domain.Rule{
		{Module: "registry", Resources: []string{"registries"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "new"}},
		{Module: "registry", Resources: []string{"registries"}, Verbs: []string{"get"}, MatchAccessLabels: map[string]string{"team": "protected-new"}},
	} {
		b := binding(rule)
		b.Subjects = []domain.Subject{b.Recipient}
		delta := completeMetadata(t, change.Binding(b))
		require.Empty(t, delta.Before.Effects())
		require.NotEmpty(t, delta.After.Effects())
		proves(t, delta.Before, delta.After, false)
	}
	b := binding(domain.Rule{Module: "registry", Resources: []string{"registries"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "ordinary"}})
	b.Subjects = []domain.Subject{b.Recipient}
	removed := completeMetadata(t, change.Binding(b))
	require.NotEmpty(t, removed.Before.Effects())
	require.Empty(t, removed.After.Effects())
}

func TestResourceRegistrationChangeHeldParentExpansion(t *testing.T) {
	bundle, initial := initialRegistrationFixture(t)
	child := initial.New
	child.ObjectType, child.ObjectID = "registry.repositories", "repository-a"
	ref := domain.ResourceRef{Type: child.ObjectType, ID: child.ObjectID}
	parent := authzmodel.EffectHop{From: "strange_item", Pointer: "parent", To: "strange_box"}
	next := ResourceRegistrationImage{
		Object:    child,
		Ancestors: []RegistrationAncestor{{Path: []authzmodel.EffectHop{parent}, Object: initial.New}},
	}
	for _, ancestor := range initial.Ancestors {
		ancestor.Path = append([]authzmodel.EffectHop{parent}, ancestor.Path...)
		next.Ancestors = append(next.Ancestors, ancestor)
	}

	old := ResourceRegistrationImage{Object: child, AbsentPaths: [][]authzmodel.EffectHop{{parent}}}
	change, err := bundle.PrepareResourceRegistrationChange(ref, &old, next)
	require.NoError(t, err)
	b := binding(domain.Rule{Module: "registry", Resources: []string{"registries"}, Verbs: []string{"get"},
		Children: []domain.Rule{{Resources: []string{"repositories"}, Verbs: []string{"get"}}}})
	b.Subjects = []domain.Subject{b.Recipient}
	delta := completeMetadata(t, change.Binding(b))
	require.Empty(t, delta.Before.Effects())
	require.NotEmpty(t, delta.After.Effects())

	old.AbsentPaths = nil
	unconfirmed, err := bundle.PrepareResourceRegistrationChange(ref, &old, next)
	require.NoError(t, err)
	require.False(t, unconfirmed.Binding(b).Before.Complete())

	contradiction := next
	contradiction.AbsentPaths = [][]authzmodel.EffectHop{{parent}}
	_, err = bundle.PrepareResourceRegistrationChange(ref, nil, contradiction)
	require.Error(t, err)
	next.Ancestors = next.Ancestors[1:]
	_, err = bundle.PrepareResourceRegistrationChange(ref, nil, next)
	require.Error(t, err)
}

func TestResourceRegistrationChangeDirectCoveragePreservesActualScope(t *testing.T) {
	bundle, initial := initialRegistrationFixture(t)
	old := ResourceRegistrationImage{Object: initial.New}
	next := old
	next.Object.ParentProjectID = "prj-other"
	change, err := bundle.PrepareResourceRegistrationChange(initial.Root, &old, next)
	require.NoError(t, err)
	source := Direct{
		SourceID: "registration", ObjectType: "strange_box", ObjectID: initial.Root.ID, Relation: "admin",
		Recipient: domain.Subject{Type: domain.SubjectTypeUser, ID: "user-a"},
	}
	priorScope := domain.ScopeAnchor{Type: "project", ID: old.Object.ParentProjectID}
	nextScope := domain.ScopeAnchor{Type: "project", ID: next.Object.ParentProjectID}
	prior := completeMetadata(t, change.ScopedDirect(source, priorScope, true, false))
	current := completeMetadata(t, change.ScopedDirect(source, nextScope, false, true))
	proves(t, prior.Before, current.After, false)
	require.False(t, change.ScopedDirect(source, priorScope, true, true).After.Complete())
}
