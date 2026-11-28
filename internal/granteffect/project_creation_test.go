// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/stretchr/testify/require"
)

func projectCreationBundle(t *testing.T) *Bundle {
	t.Helper()
	rows := bundleRows()
	rows.Live.Resources[0].ParentTypes = []string{"cluster"}
	rows.Live.Resources[0].ParentNames = []string{"cluster"}
	rows.Live.Resources = append(rows.Live.Resources, catalog.ResourceRow{
		Module: "iam", Resource: "project", ObjectType: "project",
		ParentTypes: []string{"account", "cluster"}, ParentNames: []string{"account", "cluster"},
	})
	rows.Live.Verbs = append(rows.Live.Verbs, catalog.VerbRow{Module: "iam", Resource: "project", Verb: "get", PerObject: true})
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, rows, ProjectorVersion)
	require.NoError(t, err)
	return bundle
}

func TestProjectCreationSpecializesBothAncestorsAndMatchingBindings(t *testing.T) {
	bundle := projectCreationBundle(t)
	project := domain.Project{ID: "prj-new", AccountID: "acc-a", Name: "new-project",
		Labels: domain.Labels{"team": "blue"}, AccessLabels: domain.Labels{"team": "red"}}
	account := domain.Account{ID: project.AccountID, Labels: domain.Labels{}, AccessLabels: domain.Labels{}}
	image, err := bundle.PrepareProjectCreation(project, account, domain.ClusterSingletonID)
	require.NoError(t, err)
	recipient := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-recipient"}
	check := func(delta MetadataDelta, want bool) []Effect {
		t.Helper()
		gets := projectCreationGetEffects(t, bundle, delta, project.ID)
		if want {
			require.NotEmpty(t, gets)
		} else {
			require.Empty(t, delta.After.Effects())
		}
		return gets
	}
	direct := Direct{SourceID: "account-owner", ObjectType: "account", ObjectID: string(account.ID), Relation: "owner", Recipient: recipient}
	ownerEffects := check(image.Direct(direct), true)
	require.Equal(t, []authzmodel.EffectHop{{From: "project", Pointer: "account", To: "account"}}, ownerEffects[0].Constraints[0].Path)
	direct = Direct{SourceID: "cluster-admin", ObjectType: "cluster", ObjectID: domain.ClusterSingletonID, Relation: "system_admin", Recipient: recipient}
	clusterEffects := check(image.Direct(direct), true)
	paths := make(map[string]bool)
	for _, effect := range clusterEffects {
		paths[authzmodel.EffectPathKey(effect.Constraints[0].Path)] = true
	}
	require.Len(t, paths, 2, "both direct and account-to-cluster inheritance reach the project")

	source := binding(domain.Rule{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "blue"}})
	source.Recipient, source.Subjects = recipient, []domain.Subject{recipient}
	source.Role.IsSystem = true
	for _, scope := range []domain.ScopeAnchor{{Type: "account", ID: string(account.ID)}, {Type: "cluster", ID: domain.ClusterSingletonID}} {
		source.Scope = scope
		check(image.Binding(source), true)
	}
	source.Scope.ID = "acc-foreign"
	source.Scope.Type = "account"
	check(image.Binding(source), false)
	source.Scope.ID = string(account.ID)
	source.Role.Rules[0].MatchLabels["team"] = "green"
	check(image.Binding(source), false)
}

func TestProjectCreationSpecializesFrozenLabelMapsIndependently(t *testing.T) {
	bundle := projectCreationBundle(t)
	account := domain.Account{ID: "acc-a", Labels: domain.Labels{}, AccessLabels: domain.Labels{}}
	for _, tc := range []struct {
		name                        string
		ordinary, protected         domain.LabelVal
		wantOrdinary, wantProtected bool
	}{
		{name: "protected only", ordinary: "red", protected: "blue", wantProtected: true},
		{name: "ordinary only", ordinary: "blue", protected: "red", wantOrdinary: true},
		{name: "same value on both maps", ordinary: "blue", protected: "blue", wantOrdinary: true, wantProtected: true},
		{name: "missing protected key", ordinary: "blue", wantOrdinary: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			project := domain.Project{ID: "prj-new", AccountID: account.ID, Name: "new-project",
				Labels: domain.Labels{"team": tc.ordinary}, AccessLabels: domain.Labels{}}
			if tc.protected != "" {
				project.AccessLabels["team"] = tc.protected
			}
			image, err := bundle.PrepareProjectCreation(project, account, domain.ClusterSingletonID)
			require.NoError(t, err)
			project.Labels["team"] = "green"
			project.AccessLabels["team"] = "green"

			for _, scope := range []domain.ScopeAnchor{{Type: "account", ID: string(account.ID)}, {Type: "cluster", ID: domain.ClusterSingletonID}} {
				ordinary := binding(domain.Rule{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"},
					MatchLabels: map[string]string{"team": "blue"}})
				protected := binding(domain.Rule{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"},
					MatchAccessLabels: map[string]string{"team": "blue"}})
				for _, selected := range []struct {
					binding Binding
					want    bool
				}{{ordinary, tc.wantOrdinary}, {protected, tc.wantProtected}} {
					carrier := selected.binding
					carrier.Scope = scope
					carrier.Subjects = []domain.Subject{carrier.Recipient}
					effects := projectCreationGetEffects(t, bundle, image.Binding(carrier), project.ID)
					require.Equal(t, selected.want, len(effects) > 0, "scope %s, arm %v", scope.Type, carrier.Role.Rules[0].Arm())
					for _, effect := range effects {
						require.Equal(t, carrier.SourceID, effect.Provenance.SourceID)
						require.Equal(t, carrier.Role.Rules[0].Fingerprint(), effect.Provenance.AuthoredRuleFP)
					}
				}
			}
		})
	}
}

func TestProjectCreationSpecializesNestedProtectedSelectorsAtTheirOwnNodes(t *testing.T) {
	bundle := projectCreationBundle(t)
	account := domain.Account{ID: "acc-a", Labels: domain.Labels{"boundary": "parent"}, AccessLabels: domain.Labels{"boundary": "parent"}}
	project := domain.Project{ID: "prj-new", AccountID: account.ID, Name: "new-project",
		Labels: domain.Labels{"boundary": "child"}, AccessLabels: domain.Labels{"boundary": "child"}}
	carrier := binding(domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"},
		MatchAccessLabels: map[string]string{"boundary": "parent"},
		Children: []domain.Rule{{Resources: []string{"project"}, Verbs: []string{"get"},
			MatchAccessLabels: map[string]string{"boundary": "child"}}}})
	carrier.Subjects = []domain.Subject{carrier.Recipient}
	carrier.Target = domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.account", ID: string(account.ID)}}}

	image, err := bundle.PrepareProjectCreation(project, account, domain.ClusterSingletonID)
	require.NoError(t, err)
	effects := projectCreationGetEffects(t, bundle, image.Binding(carrier), project.ID)
	require.NotEmpty(t, effects)
	for _, effect := range effects {
		require.Len(t, effect.Constraints, 2)
		parent := effect.Constraints[1]
		require.Equal(t, "account", parent.Type)
		require.Equal(t, []authzmodel.EffectHop{{From: "project", Pointer: "account", To: "account"}}, parent.Path)
		require.Equal(t, grantcoverage.Objects{Kind: grantcoverage.ObjectIDs, IDs: []string{string(account.ID)}}, parent.Region.Objects)
	}

	carrier.Target.Resources[0].ID = "acc-foreign"
	require.Empty(t, projectCreationGetEffects(t, bundle, image.Binding(carrier), project.ID))
	carrier.Target.Resources[0].ID = string(account.ID)
	delete(account.AccessLabels, "boundary")
	require.NotEmpty(t, projectCreationGetEffects(t, bundle, image.Binding(carrier), project.ID))
	image, err = bundle.PrepareProjectCreation(project, account, domain.ClusterSingletonID)
	require.NoError(t, err)
	require.Empty(t, projectCreationGetEffects(t, bundle, image.Binding(carrier), project.ID))
}

func projectCreationGetEffects(t *testing.T, bundle *Bundle, delta MetadataDelta, id domain.ProjectID) []Effect {
	t.Helper()
	completeMetadata(t, delta)
	require.Equal(t, bundle.Identity(), delta.Before.Identity())
	require.Equal(t, bundle.Identity(), delta.After.Identity())
	require.Empty(t, delta.Before.Effects())
	var effects []Effect
	for _, effect := range delta.After.Effects() {
		if effect.Type == "project" && effect.Action == (grantcoverage.Action{Kind: grantcoverage.Verb, Name: "get"}) {
			rootFound := false
			for _, root := range effect.Constraints {
				if root.Type == "project" && len(root.Path) == 0 {
					require.Equal(t, grantcoverage.Objects{Kind: grantcoverage.ObjectIDs, IDs: []string{string(id)}}, root.Region.Objects)
					rootFound = true
				}
			}
			require.True(t, rootFound)
			effects = append(effects, effect)
		}
	}
	return effects
}
