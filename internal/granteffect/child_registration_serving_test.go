// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestChildRegistrationServingParityUsesStoredEdgesForNestedSelectors(t *testing.T) {
	bundle, child, graph := childRegistrationEffectFixture(t)
	image, err := bundle.PrepareChildRegistration(child, graph)
	require.NoError(t, err)
	parent := domain.ResourceRef{Type: "strange_box", ID: "parent-a"}
	account := domain.ResourceRef{Type: "account", ID: "acc-a"}
	flat := []domain.ResourceRef{parent, account}
	require.NoError(t, image.CheckServingParity(flat, flat, []string{"account"}, NewProofBudget()))
	require.NoError(t, image.CheckServingParity(flat, flat[:1], []string{"strange_box"}, NewProofBudget()))
	require.ErrorContains(t, image.CheckServingParity(flat, flat[:1], []string{"account"}, NewProofBudget()), "nested selector")
	require.Error(t, image.CheckServingParity([]domain.ResourceRef{parent, parent}, flat[:1], nil, NewProofBudget()))
	require.Error(t, image.CheckServingParity(flat[:1], flat[:1], nil, NewProofBudget()))
	require.ErrorIs(t, image.CheckServingParity(flat, flat, nil, &ProofBudget{}), ErrUnionLimit)
}

func TestChildRegistrationServingParityChecksEachInheritedFactPath(t *testing.T) {
	_, child, graph := childRegistrationEffectFixture(t)
	rows := childRegistrationRoleRows()
	rows.Live.Resources[1].ChildRegistration = &catalog.ChildRegistrationRule{
		Verb: "registerchild", ParentSegments: 1, MaxChildren: 24, MaxCreates: 4, WindowSeconds: 60,
	}
	rows.Live.Verbs = append(rows.Live.Verbs, catalog.VerbRow{Module: "registry", Resource: "repositories",
		Verb: "registerchild", ContainerParent: "strange_box", ContainerRelation: "child_registrar"})
	model := strings.Replace(modelFixture, "type strange_box\n  relations\n",
		"type strange_box\n  relations\n    define child_registrar: [user]\n", 1)
	model = strings.Replace(model, "type strange_item\n  relations\n",
		"type strange_item\n  relations\n    define shadow: [account]\n    define shadow_editor: editor from shadow\n", 1)
	compiler, err := New(model, rows)
	require.NoError(t, err)
	bundle := &Bundle{compiler: compiler, modelSource: model, canonicalCatalog: []byte("{}")}
	image, err := bundle.PrepareChildRegistration(child, graph)
	require.NoError(t, err)
	flat := []domain.ResourceRef{{Type: "strange_box", ID: "parent-a"}, {Type: "account", ID: "acc-a"}}
	// The same account is present in the flat closure via parent.account.
	// Check would nevertheless use an editor fact there for shadow_editor.
	require.ErrorContains(t, image.CheckServingParity(flat, flat, nil, NewProofBudget()), "inherited fact paths")
}
