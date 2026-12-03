// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func initialRegistrationTestEdge(typ, id, parentType, parentID string, depth int) map[string]any {
	return map[string]any{"object_type": typ, "object_id": id, "parent_type": parentType, "parent_id": parentID, "depth": depth}
}

func TestInitialRegistrationClusterPaths(t *testing.T) {
	const project, account, cluster = "prj-next------------", "acc-next------------", domain.ClusterSingletonID
	projectAccount := initialRegistrationTestEdge("project", project, "account", account, 1)
	projectCluster := initialRegistrationTestEdge("project", project, "cluster", cluster, 1)
	accountCluster := initialRegistrationTestEdge("account", account, "cluster", cluster, 1)
	scopeKey := func(kind resourceSourceKind, typ, id string) resourceSourceKey {
		return resourceSourceKey{kind: kind, typ: typ, id: id}
	}
	projectView := scopeKey(resourceSourceRegistrationParents, "project", project)
	accountView := scopeKey(resourceSourceRegistrationParents, "account", account)
	accountRaw := scopeKey(resourceSourceParentEdges, "account", account)
	projectRaw := scopeKey(resourceSourceParentEdges, "project", project)
	singleton := scopeKey(resourceSourceRegistrationCluster, "cluster", cluster)

	t.Run("account fallback without folded cluster and both model paths", func(t *testing.T) {
		p := initialRegistrationCaptureFixture(t)
		parentCaptureRows(t, p.parents, scopeKey(resourceSourcePointerFacts, "account", account),
			map[string]any{"object_type": "account", "object_id": account, "relation": "owner", "subject": "user:usr-owner-----------", "condition_name": "", "condition_params": map[string]any{}})
		parentCaptureRows(t, p.parents, scopeKey(resourceSourcePointerFacts, "project", project),
			map[string]any{"object_type": "project", "object_id": project, "relation": "account", "subject": "account:" + account, "condition_name": "", "condition_params": map[string]any{}},
			map[string]any{"object_type": "project", "object_id": project, "relation": "cluster", "subject": "cluster:" + cluster, "condition_name": "", "condition_params": map[string]any{}})
		parentCaptureRows(t, p.parents, projectView, projectAccount, projectCluster)
		capture, err := p.captureInitialRegistrationLabels(t.Context())
		require.NoError(t, err)
		var paths [][]authzmodel.EffectHop
		for _, ancestor := range capture.image.Ancestors {
			if ancestor.Object.ObjectType == domain.ScopeTypeClusterDotted {
				require.Equal(t, cluster, ancestor.Object.ObjectID)
				paths = append(paths, ancestor.Path)
			}
		}
		toProject := authzmodel.EffectHop{From: "object", Pointer: "project", To: "project"}
		require.ElementsMatch(t, [][]authzmodel.EffectHop{
			{toProject, {From: "project", Pointer: "cluster", To: "cluster"}},
			{toProject, {From: "project", Pointer: "account", To: "account"}, {From: "account", Pointer: "cluster", To: "cluster"}},
		}, paths)
		require.Len(t, capture.ancestors, 3)
	})
	t.Run("stored edges select their actual frontier", func(t *testing.T) {
		p := initialRegistrationCaptureFixture(t)
		directCluster := initialRegistrationTestEdge("project", project, "cluster", cluster, 2)
		parentCaptureRows(t, p.parents, projectRaw, projectAccount, directCluster)
		parentCaptureRows(t, p.parents, projectView, projectAccount, directCluster)
		parentCaptureRows(t, p.parents, accountRaw, accountCluster)
		capture, err := p.captureInitialRegistrationLabels(t.Context())
		require.NoError(t, err)
		require.Len(t, capture.image.Ancestors, 4)
	})
	for _, tc := range []struct {
		name string
		key  resourceSourceKey
		rows []any
	}{
		{"missing singleton", singleton, nil},
		{"wrong singleton", singleton, []any{map[string]string{"id": "other"}}},
		{"missing account fallback", accountView, nil},
		{"missing owning project path", projectView, nil},
		{"unexplained extra project path", projectView, []any{projectAccount, projectCluster}},
		{"competing physical account parent", accountRaw, []any{initialRegistrationTestEdge("account", account, "cluster", "other", 1)}},
		{"competing project owner", projectRaw, []any{initialRegistrationTestEdge("project", project, "account", "other", 1)}},
		{"duplicate projected parent", accountView, []any{accountCluster, accountCluster}},
		{"cluster has an unproven parent", scopeKey(resourceSourceParentEdges, "cluster", cluster), []any{initialRegistrationTestEdge("cluster", cluster, "account", account, 1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := initialRegistrationCaptureFixture(t)
			parentCaptureRows(t, p.parents, tc.key, tc.rows...)
			capture, err := p.captureInitialRegistrationLabels(t.Context())
			require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
			require.Nil(t, capture)
		})
	}
	t.Run("matching native and stored edges still require the owning account", func(t *testing.T) {
		p := initialRegistrationCaptureFixture(t)
		foreign := initialRegistrationTestEdge("project", project, "account", "other", 1)
		parentCaptureRows(t, p.parents, projectRaw, foreign)
		parentCaptureRows(t, p.parents, projectView, foreign)
		capture, err := p.captureInitialRegistrationLabels(t.Context())
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
		require.Nil(t, capture)
	})
	t.Run("fanout sentinel refuses the entire image", func(t *testing.T) {
		p := initialRegistrationCaptureFixture(t)
		parentCaptureRows(t, p.parents, projectView, projectAccount, projectAccount, projectAccount, projectAccount, projectAccount)
		capture, err := p.captureInitialRegistrationLabels(t.Context())
		require.ErrorIs(t, err, kaname.ErrSourceReadLimit)
		require.Nil(t, capture)
	})
	t.Run("capture shares remaining row budget", func(t *testing.T) {
		p := initialRegistrationCaptureFixture(t)
		delete(p.parents.source.entries, accountView)
		require.NoError(t, p.parents.source.budget.Charge(p.parents.source.budget.RemainingRows(), 0))
		capture, err := p.captureInitialRegistrationLabels(t.Context())
		require.ErrorIs(t, err, kaname.ErrSourceReadLimit)
		require.Nil(t, capture)
	})
}
