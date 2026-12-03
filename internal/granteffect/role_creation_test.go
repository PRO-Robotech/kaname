// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/stretchr/testify/require"
)

func TestAccountRoleCreationIncludesInheritedAdministrativeTier(t *testing.T) {
	halves := bundleRows()
	halves.Live.Resources[0].ParentTypes = []string{"cluster"}
	halves.Live.Resources[0].ParentNames = []string{"cluster"}
	halves.Live.Resources = append(halves.Live.Resources, catalog.ResourceRow{Module: "iam", Resource: "role", ObjectType: "iam_role", ParentTypes: []string{"account"}, ParentNames: []string{"account"}})
	for _, verb := range []string{"list", "update", "delete"} {
		halves.Live.Verbs = append(halves.Live.Verbs, catalog.VerbRow{Module: "iam", Resource: "role", Verb: verb, PerObject: true})
	}
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, halves, ProjectorVersion)
	require.NoError(t, err)
	account := domain.Account{ID: "acc-home", Labels: domain.Labels{}, AccessLabels: domain.Labels{}}
	role := domain.Role{ID: "rol-fresh", AccountID: account.ID}
	image, err := bundle.PrepareAccountRoleCreation(role, account, domain.ClusterSingletonID)
	require.NoError(t, err)
	encoded, err := image.AncestorProofImage()
	require.NoError(t, err)
	var proof struct {
		RootType string
		Nodes    map[string]domain.MirrorObject
	}
	require.NoError(t, json.Unmarshal(encoded, &proof))
	require.Equal(t, "iam_role", proof.RootType)
	require.Equal(t, string(role.ID), proof.Nodes[""].ObjectID)
	var accountNode, clusterNode bool
	for _, node := range proof.Nodes {
		if node.ObjectType == "iam.account" && node.ObjectID == string(account.ID) {
			accountNode = true
		}
		if node.ObjectType == "iam.cluster" && node.ObjectID == domain.ClusterSingletonID {
			clusterNode = true
		}
	}
	require.True(t, accountNode)
	require.True(t, clusterNode)
	holder := Direct{SourceID: "held-account-admin", ObjectType: "account", ObjectID: string(account.ID), Relation: "admin", Recipient: domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-holder"}}
	clusterAdmin := holder
	clusterAdmin.SourceID, clusterAdmin.ObjectType, clusterAdmin.ObjectID, clusterAdmin.Relation = "held-cluster-admin", "cluster", domain.ClusterSingletonID, "system_admin"
	for _, source := range []Direct{holder, clusterAdmin} {
		delta := completeMetadata(t, image.Direct(source))
		require.Empty(t, delta.Before.Effects())
		found := map[string]bool{}
		for _, e := range delta.After.Effects() {
			require.Equal(t, "iam_role", e.Type)
			if e.Action.Kind == grantcoverage.Verb {
				found[e.Action.Name] = true
			}
		}
		for _, verb := range []string{"list", "update", "delete"} {
			require.True(t, found[verb], "missing %s from %s", verb, source.SourceID)
		}
	}
	holder.ObjectID = "acc-other"
	require.False(t, image.Direct(holder).After.Complete())
	role.AccountID, role.ProjectID = "", "prj-scope"
	_, err = bundle.PrepareAccountRoleCreation(role, account, domain.ClusterSingletonID)
	require.Error(t, err)
}
