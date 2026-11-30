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

func TestGroupCreationSpecializesNativeGroup(t *testing.T) {
	rows := bundleRows()
	rows.Live.Resources[0].ParentTypes = []string{"cluster"}
	rows.Live.Resources[0].ParentNames = []string{"cluster"}
	rows.Live.Resources = append(rows.Live.Resources, catalog.ResourceRow{Module: "iam", Resource: "group", ObjectType: "iam_group", ParentTypes: []string{"account"}, ParentNames: []string{"account"}})
	rows.Live.Verbs = append(rows.Live.Verbs, catalog.VerbRow{Module: "iam", Resource: "group", Verb: "get", PerObject: true})
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, rows, ProjectorVersion)
	require.NoError(t, err)
	group := domain.Group{ID: "grp-new", AccountID: "acc-a", Labels: domain.Labels{"team": "blue"}}
	account := domain.Account{ID: group.AccountID, Labels: domain.Labels{"env": "display"}, AccessLabels: domain.Labels{"env": "protected"}}
	image, err := bundle.PrepareGroupCreation(group, account, domain.ClusterSingletonID)
	require.NoError(t, err)
	// The image is independent of subsequent request and reader-map reuse.
	group.Labels["team"] = "other"
	account.AccessLabels["env"] = "other"
	accountPath := []authzmodel.EffectHop{{From: "iam_group", Pointer: "account", To: "account"}}

	rule := domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"team": "blue"}}
	target := binding(rule)
	target.Subjects = []domain.Subject{target.Recipient, {Type: domain.SubjectTypeServiceAccount, ID: "sva-target"}}

	check := func(delta MetadataDelta, want, nested bool) {
		t.Helper()
		result := completeMetadata(t, delta)
		require.Empty(t, result.Before.Effects())
		var matched bool
		for _, e := range result.After.Effects() {
			require.Equal(t, "iam_group", e.Type)
			if e.Action != (grantcoverage.Action{Kind: grantcoverage.Verb, Name: "get"}) {
				continue
			}
			var root, parent bool
			for _, c := range e.Constraints {
				if len(c.Path) == 0 && c.Type == "iam_group" {
					require.Equal(t, []string{string(group.ID)}, c.Region.Objects.IDs)
					root = true
				}
				if c.Type == "account" {
					require.Equal(t, accountPath, c.Path)
					require.Equal(t, []string{string(account.ID)}, c.Region.Objects.IDs)
					parent = true
				}
			}
			require.True(t, root)
			if nested {
				require.True(t, parent)
			}
			matched = true
		}
		require.Equal(t, want, matched)
		if !want {
			require.Empty(t, result.After.Effects())
		}
	}
	for _, recipient := range target.Subjects {
		target.Recipient = recipient
		check(image.Binding(target), true, false)
	}
	target.Target = domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.group", ID: "grp-other"}}}
	check(image.Binding(target), false, false)
	target.Target = domain.AccessTarget{AllInScope: true}
	target.Scope.ID = "acc-other"
	check(image.Binding(target), false, false)
	target.Scope.ID = string(account.ID)
	protected := rule
	protected.MatchLabels = nil
	protected.MatchAccessLabels = map[string]string{"team": "blue"}
	target.Role.Rules = domain.Rules{protected}
	check(image.Binding(target), false, false)

	// The parent's protected selector and the child's ordinary selector both
	// have to match, even when the target names the parent explicitly.
	container := domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"},
		MatchAccessLabels: map[string]string{"env": "protected"},
		Children:          []domain.Rule{{Resources: []string{"group"}, Verbs: []string{"get"}, MatchLabels: rule.MatchLabels}}}
	target.Role.Rules = domain.Rules{container}
	target.Target = domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.account", ID: string(account.ID)}}}
	check(image.Binding(target), true, true)
	container.MatchAccessLabels = map[string]string{"env": "display"}
	target.Role.Rules = domain.Rules{container}
	check(image.Binding(target), false, false)
	target.Subjects = nil
	require.False(t, image.Binding(target).After.Complete())

	wildcard := binding(domain.Rule{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}})
	wildcard.Role.ID, wildcard.Role.IsSystem = domain.SystemRoleID("admin"), true
	wildcard.Recipient = domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva-admin"}
	wildcard.Subjects = []domain.Subject{wildcard.Recipient}
	require.True(t, hasObligation(bundle.Compile(wildcard), "wildcard_type_producer"))
	check(image.Binding(wildcard), true, false)
	wildcard.Scope.ID = "acc-other"
	check(image.Binding(wildcard), false, false)
	wildcard.Scope.ID = string(account.ID)
	wildcard.Role.Rules = domain.Rules{{Module: "iam", Resources: []string{"*"}, Verbs: []string{"get"}}}
	require.True(t, hasObligation(image.Binding(wildcard).After, "wildcard_type_producer"))

	source := Direct{SourceID: "account-owner", ObjectType: "account", ObjectID: string(account.ID), Relation: "owner", Recipient: domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-owner"}}
	check(image.Direct(source), true, true)
	source.ObjectID = "acc-other"
	require.False(t, image.Direct(source).After.Complete())
	source.ObjectType, source.ObjectID, source.Relation = "cluster", domain.ClusterSingletonID, "system_admin"
	cluster := completeMetadata(t, image.Direct(source))
	require.NotEmpty(t, cluster.After.Effects())
	for _, e := range cluster.After.Effects() {
		require.Equal(t, "iam_group", e.Type)
	}
	require.Empty(t, cluster.Before.Effects())

	_, err = bundle.PrepareGroupCreation(group, account, "")
	require.Error(t, err)
	account.ID = "acc-other"
	_, err = bundle.PrepareGroupCreation(group, account, domain.ClusterSingletonID)
	require.Error(t, err)
	account.ID = group.AccountID
	group.AccessLabels = domain.Labels{"team": "blue"}
	protectedImage, err := bundle.PrepareGroupCreation(group, account, domain.ClusterSingletonID)
	require.NoError(t, err)
	group.AccessLabels["team"] = "other"
	target.Subjects = []domain.Subject{target.Recipient}
	target.Target = domain.AccessTarget{AllInScope: true}
	target.Role.Rules = domain.Rules{protected}
	check(protectedImage.Binding(target), true, false)
	target.Role.Rules = domain.Rules{rule}
	check(protectedImage.Binding(target), false, false)
}
