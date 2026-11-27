// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryRegistrationTopologySelectsOnlySignedAppliedPointer(t *testing.T) {
	ref, tuple, program := registrationSemanticProgramFixture(t)
	tuple.Relation, tuple.User = "parent", "registry:parent_a"
	root := domain.ScopeAnchor{Type: "registry_repository", ID: "r"}
	target := domain.ScopeAnchor{Type: "registry", ID: "parent_a"}
	node := &ordinaryRegistrationTopologyNode{
		policy: domain.WritePolicy{ObjectType: root.Type, Pointers: []domain.ParentPointer{{Name: "parent", Type: "registry"}}},
		facts:  program.Before.Facts,
	}
	topology := &ordinaryRegistrationTopology{root: ref, coordinate: root, source: &resourceSourceCapture{sealed: true}, nodes: map[domain.ScopeAnchor]*ordinaryRegistrationTopologyNode{
		root: node,
		target: {
			policy: domain.WritePolicy{ObjectType: target.Type},
			object: domain.MirrorObject{ObjectType: "registry.registry", ObjectID: target.ID},
		},
	}}
	hop := authzmodel.EffectHop{From: root.Type, Pointer: "parent", To: target.Type}
	_, stale, err := topology.effectImages(tuple, program)
	require.NoError(t, err)
	require.Empty(t, stale.Ancestors)
	require.Equal(t, [][]authzmodel.EffectHop{{hop}}, stale.AbsentPaths)

	required := true
	program.FoldImages = append(program.FoldImages, registrationProgramImage{
		Table: "relation_fact", Operation: "INSERT", Required: &required, Old: json.RawMessage(`null`),
		New: json.RawMessage(`{"object_type":"registry_repository","object_id":"r","relation":"parent","subject":"registry:parent_a","condition_name":"","condition_params":{}}`),
	})
	before, current, err := topology.effectImages(tuple, program)
	require.NoError(t, err)
	require.Empty(t, before.Ancestors)
	require.Equal(t, [][]authzmodel.EffectHop{{hop}}, before.AbsentPaths)
	require.Len(t, current.Ancestors, 1)
	require.Equal(t, []authzmodel.EffectHop{hop}, current.Ancestors[0].Path)
	require.Equal(t, "parent_a", current.Ancestors[0].Object.ObjectID)

	program.Before.Facts = program.Before.Facts[:0]
	_, _, err = topology.effectImages(tuple, program)
	require.ErrorIs(t, err, kaname.ErrAuthorityClassificationChanged)
}

func TestOrdinaryRegistrationTopologyRefusesUnwitnessedOrAmbiguousPointers(t *testing.T) {
	ref, tuple, program := registrationSemanticProgramFixture(t)
	root := domain.ScopeAnchor{Type: "registry_repository", ID: "r"}
	node := &ordinaryRegistrationTopologyNode{
		policy: domain.WritePolicy{ObjectType: root.Type, Pointers: []domain.ParentPointer{{Name: "parent", Type: "registry"}}},
		facts:  program.Before.Facts,
	}
	topology := &ordinaryRegistrationTopology{root: ref, coordinate: root, source: &resourceSourceCapture{sealed: true},
		nodes: map[domain.ScopeAnchor]*ordinaryRegistrationTopologyNode{root: node}}
	primary, secondary := program.Before.Facts[0], program.Before.Facts[0]
	primary.Relation, primary.Subject = "parent", "registry:parent_a"
	secondary.Relation, secondary.Subject = "parent", "registry:parent_b"

	for _, facts := range [][]registrationProgramFact{{primary}, {primary, secondary}} {
		node.facts = facts
		program.Before.Facts = facts
		_, _, err := topology.effectImages(tuple, program)
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	}
}

func TestOrdinaryRegistrationStoredTopologyRequiresIndependentProjectionEvidence(t *testing.T) {
	_, _, program := registrationSemanticProgramFixture(t)
	program.Before.Edges = program.Before.Edges[:0]
	project := program.After.Scopes[0].Project
	account := program.After.Scopes[0].Account
	root := domain.MirrorObject{ParentProjectID: project, ParentAccountIDs: []string{account}}
	old := &granteffect.ResourceRegistrationImage{Object: root}
	next := &granteffect.ResourceRegistrationImage{Object: root, Ancestors: []granteffect.RegistrationAncestor{{
		Path:   []authzmodel.EffectHop{{From: "registry_repository", Pointer: "parent", To: "registry"}},
		Object: domain.MirrorObject{ObjectType: "registry.registry", ObjectID: "p"},
	}}}
	require.NoError(t, confirmOrdinaryStoredTopology(old, next, program, nil))

	// The folded path already stood in OLD, but the materializer did not
	// previously see the new persisted edge. Its prior role effect is unknown.
	old.Ancestors = next.Ancestors
	require.ErrorIs(t, confirmOrdinaryStoredTopology(old, next, program, nil), kaname.ErrSourceUnconfirmed)

	program.Before.Edges = program.After.Edges
	program.Before.Scopes = program.Before.Scopes[:0]
	require.ErrorIs(t, confirmOrdinaryStoredTopology(old, next, program, nil), kaname.ErrSourceUnconfirmed)
}
