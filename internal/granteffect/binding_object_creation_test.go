// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestAccountBindingObjectCreationUsesSeparateMapsAndPhysicalParent(t *testing.T) {
	rows := bundleRows()
	rows.Live.Resources[0].ParentTypes = []string{"cluster"}
	rows.Live.Resources[0].ParentNames = []string{"cluster"}
	rows.Live.Resources = append(rows.Live.Resources,
		catalog.ResourceRow{Module: "iam", Resource: "accessBinding", ObjectType: "iam_access_binding",
			ParentTypes: []string{"project", "account", "cluster"}, ParentNames: []string{"project", "account", "cluster"}},
		catalog.ResourceRow{Module: "iam", Resource: "project", ObjectType: "project",
			ParentTypes: []string{"account", "cluster"}, ParentNames: []string{"account", "cluster"}},
	)
	rows.Live.Verbs = append(rows.Live.Verbs,
		catalog.VerbRow{Module: "iam", Resource: "accessBinding", Verb: "get", PerObject: true},
		catalog.VerbRow{Module: "iam", Resource: "project", Verb: "get", PerObject: true},
	)
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, rows, ProjectorVersion)
	require.NoError(t, err)
	target := domain.AccessBinding{
		ID: "acb-new", Scope: domain.ScopeAccount, ResourceType: "account", ResourceID: "acc-a",
		Labels: domain.Labels{"team": "display"}, AccessLabels: domain.Labels{"team": "protected"},
	}
	account := domain.Account{ID: "acc-a", Labels: domain.Labels{}, AccessLabels: domain.Labels{"parent": "allowed"}}
	image, err := bundle.PrepareAccountBindingObjectCreation(target, account, domain.ClusterSingletonID)
	require.NoError(t, err)
	target.AccessLabels["team"] = "changed-after-capture"
	protected := domain.Rule{Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
		MatchAccessLabels: map[string]string{"team": "protected"}}
	ordinary := domain.Rule{Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
		MatchLabels: map[string]string{"team": "display"}}
	fold := func(rule domain.Rule, scope domain.ScopeAnchor, want bool) {
		t.Helper()
		carrier := binding(rule)
		carrier.Scope = scope
		carrier.Subjects = []domain.Subject{carrier.Recipient}
		got := completeMetadata(t, image.Binding(carrier))
		require.Empty(t, got.Before.Effects())
		require.Equal(t, want, len(got.After.Effects()) != 0)
		for _, effect := range got.After.Effects() {
			require.Equal(t, "iam_access_binding", effect.Type)
		}
	}
	accountScope := domain.ScopeAnchor{Type: "account", ID: string(account.ID)}
	fold(protected, accountScope, true)
	fold(ordinary, accountScope, true)
	protected.MatchAccessLabels = map[string]string{"team": "display"}
	fold(protected, accountScope, false)
	ordinary.MatchLabels = map[string]string{"team": "protected"}
	fold(ordinary, accountScope, false)

	protected.MatchAccessLabels = map[string]string{"team": "protected"}
	fold(protected, domain.ScopeAnchor{Type: "project", ID: "prj-other"}, false)
	container := domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"},
		MatchAccessLabels: map[string]string{"parent": "allowed"},
		Children:          []domain.Rule{{Resources: protected.Resources, Verbs: protected.Verbs, MatchAccessLabels: protected.MatchAccessLabels}}}
	fold(container, accountScope, true)
	container.MatchAccessLabels = map[string]string{"parent": "other"}
	fold(container, accountScope, false)

	target.ResourceID = "acc-other"
	_, err = bundle.PrepareAccountBindingObjectCreation(target, account, domain.ClusterSingletonID)
	require.Error(t, err)
}
