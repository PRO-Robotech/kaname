// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"maps"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/hierarchy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// The owning project and account rows have already been captured. A cluster
// node must exist for the account fallback even when its folded pointer is
// absent. The model can also reach the same singleton directly from project.
func (p *resourceParentCapture) captureInitialRegistrationPaths(ctx context.Context, project, account initialRegistrationAncestorSources, cluster domain.ScopeAnchor) (bool, error) {
	owns, err := project.hasPointer("account", account.coordinate)
	if err != nil || !owns {
		return false, kaname.ErrSourceUnconfirmed
	}
	foldedCluster, err := project.hasPointer("cluster", cluster)
	if err != nil {
		return false, err
	}
	projectFallback := map[domain.ScopeAnchor]int{account.coordinate: 1}
	if foldedCluster {
		projectFallback[cluster] = 1
	}
	actual, err := p.initialRegistrationParents(ctx, project.coordinate, projectFallback)
	if err != nil {
		return false, err
	}
	_, hasAccount := actual[account.coordinate]
	_, hasCluster := actual[cluster]
	if !hasAccount || (foldedCluster && !hasCluster) {
		return false, kaname.ErrSourceUnconfirmed
	}

	for parent := range actual {
		if parent != account.coordinate && parent != cluster {
			return false, kaname.ErrSourceUnconfirmed
		}
	}

	if err := p.captureInitialAccountClusterPath(ctx, account, cluster); err != nil {
		return false, err
	}
	return hasCluster, nil
}

func (p *resourceParentCapture) captureInitialAccountClusterPath(ctx context.Context, account initialRegistrationAncestorSources, cluster domain.ScopeAnchor) error {
	rows, err := p.source.read(ctx, p.tx, resourceSourceKey{kind: resourceSourceRegistrationCluster, typ: cluster.Type, id: cluster.ID})
	if err != nil {
		return err
	}
	roots, err := resourceDecodeRows[struct {
		ID string `json:"id"`
	}](rows)
	if err != nil || len(roots) != 1 || roots[0].ID != domain.ClusterSingletonID || roots[0].ID != cluster.ID {
		return kaname.ErrSourceUnconfirmed
	}

	// An optional folded account pointer must be canonical and unconditional.
	if _, err := account.hasPointer("cluster", cluster); err != nil {
		return err
	}
	actual, err := p.initialRegistrationParents(ctx, account.coordinate, map[domain.ScopeAnchor]int{cluster: 1})
	if err != nil {
		return err
	}
	if len(actual) != 1 || actual[cluster] == 0 {
		return kaname.ErrSourceUnconfirmed
	}
	actual, err = p.initialRegistrationParents(ctx, cluster, nil)
	if err != nil {
		return err
	}
	if len(actual) != 0 {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

// Match the serving view to the complete raw predicate, including an empty
// raw result that selects the fallback. The shared source capture records and
// rechecks both on the writer connection and charges each query to its budget.
func (p *resourceParentCapture) initialRegistrationParents(ctx context.Context, coordinate domain.ScopeAnchor, fallback map[domain.ScopeAnchor]int) (map[domain.ScopeAnchor]int, error) {
	read := func(kind resourceSourceKind) (map[domain.ScopeAnchor]int, error) {
		rows, err := p.source.read(ctx, p.tx, resourceSourceKey{kind: kind, typ: coordinate.Type, id: coordinate.ID})
		if err != nil {
			return nil, err
		}
		if len(rows) > hierarchy.MaxImmediateParents {
			return nil, kaname.ErrSourceReadLimit
		}
		edges, err := resourceDecodeRows[struct {
			ObjectType string `json:"object_type"`
			ObjectID   string `json:"object_id"`
			resourceObjectParentEdge
		}](rows)
		if err != nil {
			return nil, err
		}
		parents := make(map[domain.ScopeAnchor]int, len(edges))
		for _, edge := range edges {
			parent := domain.ScopeAnchor{Type: edge.Type, ID: edge.ID}
			if edge.ObjectType != coordinate.Type || edge.ObjectID != coordinate.ID || !nativeQuestionToken(parent.Type) ||
				!nativeQuestionToken(parent.ID) || edge.Depth < 1 || edge.Depth > hierarchy.MaxStoredParentLinks || parents[parent] != 0 {
				return nil, kaname.ErrSourceUnconfirmed
			}
			parents[parent] = edge.Depth
		}
		return parents, nil
	}
	raw, err := read(resourceSourceParentEdges)
	if err != nil {
		return nil, err
	}
	expected := raw
	if len(raw) == 0 {
		expected = fallback
	}
	actual, err := read(resourceSourceRegistrationParents)
	if err != nil {
		return nil, err
	}
	if !maps.Equal(expected, actual) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return actual, nil
}
