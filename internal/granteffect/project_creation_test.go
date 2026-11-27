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

func TestProjectCreationSpecializesBothAncestorsAndMatchingBindings(t *testing.T) {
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
	project := domain.Project{ID: "prj-new", AccountID: "acc-a", Name: "new-project", Labels: domain.Labels{"team": "blue"}}
	account := domain.Account{ID: project.AccountID, Labels: domain.Labels{}, AccessLabels: domain.Labels{}}
	image, err := bundle.PrepareProjectCreation(project, account, domain.ClusterSingletonID)
	require.NoError(t, err)
	recipient := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-recipient"}
	check := func(delta MetadataDelta, want bool) []Effect {
		t.Helper()
		completeMetadata(t, delta)
		require.Empty(t, delta.Before.Effects())
		if !want {
			require.Empty(t, delta.After.Effects())
			return nil
		}
		var gets []Effect
		for _, effect := range delta.After.Effects() {
			if effect.Type != "project" || effect.Action != (grantcoverage.Action{Kind: grantcoverage.Verb, Name: "get"}) {
				continue
			}
			gets = append(gets, effect)
			exactProject := false
			for _, constraint := range effect.Constraints {
				if constraint.Type == "project" && len(constraint.Path) == 0 {
					require.Equal(t, []string{string(project.ID)}, constraint.Region.Objects.IDs)
					exactProject = true
				}
			}
			require.True(t, exactProject)
		}
		require.NotEmpty(t, gets)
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
