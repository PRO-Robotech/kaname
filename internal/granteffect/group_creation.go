// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"errors"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// GroupCreationEffects specializes sources onto one new native group. The
// writer must establish the group's absence, hold these exact parent images and
// enumerate every source at its decision point. Compiling one source does not
// attest to completeness of that enumeration.
type GroupCreationEffects struct {
	compiler *Compiler
	nodes    map[string]domain.MirrorObject
}

// PrepareGroupCreation accepts the account read for the prospective INSERT and
// its witnessed cluster pointer. The prospective group has both label maps
// and has no project or creator coordinate.
func (b *Bundle) PrepareGroupCreation(group domain.Group, account domain.Account, accountCluster domain.ClusterID) (*GroupCreationEffects, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	if !metadataGroupID.MatchString(string(group.ID)) || account.ID != group.AccountID ||
		domain.ScopeAccount.ValidateAgainst("account", string(account.ID)) != nil ||
		!materializedToken(string(account.ID)) || accountCluster.Validate() != nil ||
		account.Labels == nil || account.AccessLabels == nil || group.Labels.Validate() != nil ||
		group.AccessLabels.Validate() != nil || account.Labels.Validate() != nil || account.AccessLabels.Validate() != nil {
		return nil, errors.New("invalid native group creation image")
	}
	const groupType = "iam_group"
	root := domain.MirrorObject{ObjectType: "iam.group", ObjectID: string(group.ID),
		Labels: groupCreationLabels(group.Labels), AccessLabels: groupCreationLabels(group.AccessLabels)}
	nodes, ok := b.compiler.nativeAccountChildCreationNodes(groupType, root, account, accountCluster)
	if !ok {
		return nil, errors.New("group creation hierarchy differs from the held model and catalog")
	}
	for _, node := range nodes {
		if !initialRegistrationLabelsValid(node) {
			return nil, errors.New("invalid held group creation labels")
		}
	}
	return &GroupCreationEffects{compiler: b.compiler, nodes: nodes}, nil
}

// nativeAccountChildCreationNodes builds the canonical two-hop topology from
// the supplied native owner image and its witnessed cluster pointer.
func (c *Compiler) nativeAccountChildCreationNodes(rootType string, root domain.MirrorObject, account domain.Account, cluster domain.ClusterID) (map[string]domain.MirrorObject, bool) {
	rootModel, knownRoot := c.facts.FGAObjectType(root.ObjectType)
	accountModel, knownAccount := c.facts.FGAObjectType("iam.account")
	accountPath := []authzmodel.EffectHop{{From: rootType, Pointer: "account", To: "account"}}
	accountClusterPath := []authzmodel.EffectHop{{From: "account", Pointer: "cluster", To: "cluster"}}
	if !knownRoot || rootModel != rootType || !knownAccount || accountModel != "account" ||
		!slices.Equal(c.parents[rootType], accountPath) || !slices.Equal(c.parents["account"], accountClusterPath) {
		return nil, false
	}
	clusterPath := append(accountPath, accountClusterPath...)
	parents := []string{string(account.ID)}
	root.ParentAccountIDs = parents
	return map[string]domain.MirrorObject{
		"": root,
		authzmodel.EffectPathKey(accountPath): {ObjectType: "iam.account", ObjectID: string(account.ID), ParentAccountIDs: parents,
			Labels: groupCreationLabels(account.Labels), AccessLabels: groupCreationLabels(account.AccessLabels)},
		authzmodel.EffectPathKey(clusterPath): {ObjectType: "iam.cluster", ObjectID: string(cluster)},
	}, true
}

func groupCreationLabels(labels domain.Labels) map[string]string {
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		out[string(k)] = string(v)
	}
	return out
}

// Binding computes OLD-empty -> NEW for one recipient of a held binding.
func (g *GroupCreationEffects) Binding(binding Binding) MetadataDelta {
	if g == nil || g.compiler == nil {
		return MetadataDelta{}
	}
	if len(binding.Subjects) == 0 {
		return g.compiler.initialRegistrationFailure("binding recipient census omitted")
	}
	source := g.compiler.compileBinding(binding, nil, g.nodes[""].ObjectType)
	return g.compiler.specializeInitialObject(source, "iam_group", g.nodes)
}

// Direct covers structural or materialized sources at the exact new group,
// its owning account, or that account's cluster.
func (g *GroupCreationEffects) Direct(source Direct) MetadataDelta {
	if g == nil || g.compiler == nil {
		return MetadataDelta{}
	}
	if !g.compiler.nativeAccountChildCreationCoordinate(source, g.nodes) {
		return g.compiler.initialRegistrationFailure("direct source is outside the held group coordinates")
	}
	return g.compiler.specializeInitialObject(g.compiler.CompileDirect(source), "iam_group", g.nodes)
}

func (c *Compiler) nativeAccountChildCreationCoordinate(source Direct, nodes map[string]domain.MirrorObject) bool {
	for _, node := range nodes {
		modelType, _ := c.facts.FGAObjectType(node.ObjectType)
		if node.ObjectType == "iam.cluster" {
			modelType = "cluster"
		}
		if source.ObjectType == modelType && source.ObjectID == node.ObjectID {
			return true
		}
	}
	return false
}
