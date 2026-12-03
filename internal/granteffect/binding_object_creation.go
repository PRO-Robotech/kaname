// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"errors"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// PrepareAccountBindingObjectCreation specializes the prospective binding as
// a resource. Its authored role and recipients form a separate grant.
func (b *Bundle) PrepareAccountBindingObjectCreation(binding domain.AccessBinding, account domain.Account, cluster domain.ClusterID) (*AccountChildCreationEffects, error) {
	if binding.Scope != domain.ScopeAccount {
		return nil, errors.New("invalid account binding anchor")
	}
	return b.PrepareBindingObjectCreation(binding, domain.Project{}, account, cluster, false)
}

// PrepareBindingObjectCreation specializes the exact emitted owner path. A
// project binding reaches its account only through its physical project.
func (b *Bundle) PrepareBindingObjectCreation(binding domain.AccessBinding, project domain.Project, account domain.Account, cluster domain.ClusterID,
	directProjectCluster bool,
) (*AccountChildCreationEffects, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	invalid := errors.New("invalid native access binding creation image")
	id := string(binding.ID)
	if !metadataAccessBindingID.MatchString(id) ||
		binding.Scope.ValidateAgainst(string(binding.ResourceType), binding.ResourceID) != nil ||
		cluster.Validate() != nil || binding.Labels.Validate() != nil || binding.AccessLabels.Validate() != nil {
		return nil, invalid
	}
	const model, dotted = "iam_access_binding", "iam.accessBinding"
	accountHop := authzmodel.EffectHop{From: model, Pointer: "account", To: "account"}
	projectHop := authzmodel.EffectHop{From: model, Pointer: "project", To: "project"}
	clusterHop := authzmodel.EffectHop{From: model, Pointer: "cluster", To: "cluster"}
	accountCluster := authzmodel.EffectHop{From: "account", Pointer: "cluster", To: "cluster"}
	projectAccount := authzmodel.EffectHop{From: "project", Pointer: "account", To: "account"}
	projectCluster := authzmodel.EffectHop{From: "project", Pointer: "cluster", To: "cluster"}
	c := b.compiler
	if !c.matchesNativeObjectParents(dotted, accountHop, projectHop, clusterHop) ||
		!c.matchesNativeObjectParents("iam.account", accountCluster) ||
		!c.matchesNativeObjectParents("iam.project", projectAccount, projectCluster) {
		return nil, errors.New("access binding creation hierarchy differs from the held model and catalog")
	}
	root := domain.MirrorObject{ObjectType: dotted, ObjectID: id,
		Labels: groupCreationLabels(binding.Labels), AccessLabels: groupCreationLabels(binding.AccessLabels)}
	cl := domain.MirrorObject{ObjectType: "iam.cluster", ObjectID: string(cluster)}
	path := func(hops ...authzmodel.EffectHop) string { return authzmodel.EffectPathKey(hops) }
	nodes := make(map[string]domain.MirrorObject)
	absent := map[string]bool{path(accountHop): true, path(projectHop): true, path(clusterHop): true}
	var a domain.MirrorObject
	if binding.Scope != domain.ScopeCluster {
		accountID := string(account.ID)
		if domain.ScopeAccount.ValidateAgainst("account", accountID) != nil || account.Labels == nil || account.AccessLabels == nil {
			return nil, invalid
		}
		root.ParentAccountIDs = []string{accountID}
		a = domain.MirrorObject{ObjectType: "iam.account", ObjectID: accountID, ParentAccountIDs: root.ParentAccountIDs,
			Labels: groupCreationLabels(account.Labels), AccessLabels: groupCreationLabels(account.AccessLabels)}
	}
	switch binding.Scope {
	case domain.ScopeAccount:
		if binding.ResourceID != a.ObjectID || project.ID != "" || directProjectCluster {
			return nil, invalid
		}
		delete(absent, path(accountHop))
		nodes[path(accountHop)], nodes[path(accountHop, accountCluster)] = a, cl
	case domain.ScopeProject:
		if binding.ResourceID != string(project.ID) || project.AccountID != account.ID || project.Labels == nil || project.AccessLabels == nil {
			return nil, invalid
		}
		root.ParentProjectID = string(project.ID)
		p := domain.MirrorObject{ObjectType: "iam.project", ObjectID: root.ParentProjectID, ParentProjectID: root.ParentProjectID,
			ParentAccountIDs: root.ParentAccountIDs, Labels: groupCreationLabels(project.Labels), AccessLabels: groupCreationLabels(project.AccessLabels)}
		delete(absent, path(projectHop))
		nodes[path(projectHop)], nodes[path(projectHop, projectAccount)], nodes[path(projectHop, projectAccount, accountCluster)] = p, a, cl
		if directProjectCluster {
			nodes[path(projectHop, projectCluster)] = cl
		} else {
			absent[path(projectHop, projectCluster)] = true
		}
	case domain.ScopeCluster:
		if binding.ResourceID != string(cluster) || account.ID != "" || project.ID != "" || directProjectCluster {
			return nil, invalid
		}
		delete(absent, path(clusterHop))
		nodes[path(clusterHop)] = cl
	}
	nodes[""] = root
	for _, node := range nodes {
		if !initialRegistrationLabelsValid(node) {
			return nil, invalid
		}
	}
	return &AccountChildCreationEffects{rootType: model, compiler: c, nodes: nodes, absentPaths: absent}, nil
}
