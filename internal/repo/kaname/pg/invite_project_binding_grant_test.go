// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestInviteProjectBindingPathRequiresCanonicalFoldedAndAdoptedEdges(t *testing.T) {
	project := domain.ScopeAnchor{Type: "project", ID: "prj-invite----------"}
	account := domain.ScopeAnchor{Type: "account", ID: "acc-invite----------"}
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	edge := func(from, to domain.ScopeAnchor, depth int) resourceSourceRow {
		return resourceSourceRow{value: json.RawMessage(fmt.Sprintf(`{"object_type":%q,"object_id":%q,"parent_type":%q,"parent_id":%q,"depth":%d}`, from.Type, from.ID, to.Type, to.ID, depth))}
	}
	folded := func(from, to domain.ScopeAnchor) resourceSourceRow {
		return resourceSourceRow{value: json.RawMessage(fmt.Sprintf(`{"object_type":%q,"object_id":%q,"relation":%q,"subject":%q,"condition_name":"","condition_params":{}}`, from.Type, from.ID, to.Type, to.Type+":"+to.ID))}
	}
	for _, tc := range []struct {
		name          string
		projectFolded bool
		projectDepth  int
		accountDepth  int
		fail          bool
	}{
		{name: "account path only", accountDepth: 1},
		{name: "direct cluster path", projectFolded: true, projectDepth: 1, accountDepth: 1},
		{name: "missing adopted cluster edge", projectFolded: true, accountDepth: 1, fail: true},
		{name: "extra adopted cluster edge", projectDepth: 1, accountDepth: 1, fail: true},
		{name: "wrong adopted cluster depth", projectFolded: true, projectDepth: 2, accountDepth: 1, fail: true},
		{name: "wrong adopted account parent depth", accountDepth: 2, fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			source, tx, _ := resourceSourceFixture(t)
			parents, err := newResourceParentCapture(tx, source)
			require.NoError(t, err)
			source.entries[resourceSourceKey{kind: resourceSourceRegistrationCluster, typ: cluster.Type, id: cluster.ID}] = []resourceSourceRow{
				{value: json.RawMessage(fmt.Sprintf(`{"id":%q}`, cluster.ID))},
			}
			projectSources := initialRegistrationAncestorSources{coordinate: project, facts: []resourceSourceRow{folded(project, account)}}
			if tc.projectFolded {
				projectSources.facts = append(projectSources.facts, folded(project, cluster))
			}
			projectEdges := []resourceSourceRow{edge(project, account, 1)}
			if tc.projectDepth != 0 {
				projectEdges = append(projectEdges, edge(project, cluster, tc.projectDepth))
			}
			for _, kind := range []resourceSourceKind{resourceSourceParentEdges, resourceSourceRegistrationParents} {
				source.entries[resourceSourceKey{kind: kind, typ: project.Type, id: project.ID}] = projectEdges
				source.entries[resourceSourceKey{kind: kind, typ: account.Type, id: account.ID}] = []resourceSourceRow{edge(account, cluster, tc.accountDepth)}
			}
			direct, err := captureInviteProjectBindingPaths(ctx, parents, projectSources, initialRegistrationAncestorSources{coordinate: account}, cluster)
			if tc.fail {
				require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.projectFolded, direct)
		})
	}
}
