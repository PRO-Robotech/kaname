// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"errors"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// PrepareProjectCreation freezes both label maps of the prospective project
// and the held hierarchy. The writer proves OLD absence and authorizes the
// exact NEW row. Project.Create emits the account and singleton cluster pointers.
func (b *Bundle) PrepareProjectCreation(project domain.Project, account domain.Account, cluster domain.ClusterID) (*AccountChildCreationEffects, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	if project.AccountID != account.ID || project.Validate() != nil ||
		domain.ScopeProject.ValidateAgainst("project", string(project.ID)) != nil || !materializedToken(string(project.ID)) ||
		domain.ScopeAccount.ValidateAgainst("account", string(account.ID)) != nil || !materializedToken(string(account.ID)) ||
		account.Labels == nil || account.AccessLabels == nil || cluster.Validate() != nil {
		return nil, errors.New("invalid native project creation image")
	}
	const rootType = "project"
	c := b.compiler
	accountHop := authzmodel.EffectHop{From: rootType, Pointer: "account", To: "account"}
	clusterHop := authzmodel.EffectHop{From: rootType, Pointer: "cluster", To: "cluster"}
	accountClusterHop := authzmodel.EffectHop{From: "account", Pointer: "cluster", To: "cluster"}
	projectModel, knownProject := c.facts.FGAObjectType("iam.project")
	accountModel, knownAccount := c.facts.FGAObjectType("iam.account")
	if !knownProject || projectModel != rootType || !knownAccount || accountModel != "account" ||
		len(c.parents[rootType]) != 2 || !slices.Contains(c.parents[rootType], accountHop) || !slices.Contains(c.parents[rootType], clusterHop) ||
		!slices.Equal(c.parents["account"], []authzmodel.EffectHop{accountClusterHop}) {
		return nil, errors.New("project creation hierarchy differs from the held model and catalog")
	}
	parents := []string{string(account.ID)}
	clusterNode := domain.MirrorObject{ObjectType: "iam.cluster", ObjectID: string(cluster)}
	nodes := map[string]domain.MirrorObject{
		"": {ObjectType: "iam.project", ObjectID: string(project.ID), ParentProjectID: string(project.ID),
			ParentAccountIDs: parents, Labels: groupCreationLabels(project.Labels),
			AccessLabels: groupCreationLabels(project.AccessLabels)},
		authzmodel.EffectPathKey([]authzmodel.EffectHop{accountHop}): {
			ObjectType: "iam.account", ObjectID: string(account.ID), ParentAccountIDs: parents,
			Labels: groupCreationLabels(account.Labels), AccessLabels: groupCreationLabels(account.AccessLabels)},
		authzmodel.EffectPathKey([]authzmodel.EffectHop{clusterHop}):                    clusterNode,
		authzmodel.EffectPathKey([]authzmodel.EffectHop{accountHop, accountClusterHop}): clusterNode,
	}
	for _, node := range nodes {
		if !initialRegistrationLabelsValid(node) {
			return nil, errors.New("invalid held project creation labels")
		}
	}
	return &AccountChildCreationEffects{rootType: rootType, compiler: c, nodes: nodes}, nil
}
