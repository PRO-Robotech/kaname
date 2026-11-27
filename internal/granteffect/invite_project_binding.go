// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"errors"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

const inviteProjectBindingType = "iam_access_binding"

// InviteProjectBindingEffects is the prospective access binding object created
// by a project invite. The writer establishes OLD absence and holds the live
// ancestor objects, structural pointers, and complete source census.
type InviteProjectBindingEffects struct {
	compiler *Compiler
	nodes    map[string]domain.MirrorObject
	absent   map[string]bool
}

// PrepareInviteProjectBinding builds the native INSERT image. The new object
// starts with empty labels, empty access labels and no creator. Its sole
// immediate pointer is #project. directProjectCluster records the presence of
// the held project's optional direct pointer to the same singleton cluster.
func (b *Bundle) PrepareInviteProjectBinding(binding domain.AccessBinding, project domain.Project, account domain.Account, cluster domain.ClusterID, directProjectCluster bool) (*InviteProjectBindingEffects, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	projectID, accountID := string(project.ID), string(account.ID)
	if !metadataAccessBindingID.MatchString(string(binding.ID)) || binding.ResourceType != "project" || binding.ResourceID != projectID ||
		len(binding.Labels) != 0 || len(binding.AccessLabels) != 0 || project.AccountID != account.ID ||
		!materializedToken(projectID) || domain.ScopeProject.ValidateAgainst("project", projectID) != nil ||
		!materializedToken(accountID) || domain.ScopeAccount.ValidateAgainst("account", accountID) != nil || cluster.Validate() != nil ||
		project.Labels == nil || project.AccessLabels == nil || account.Labels == nil || account.AccessLabels == nil {
		return nil, errors.New("invalid native invite project binding image")
	}

	c := b.compiler
	accountCluster := authzmodel.EffectHop{From: "account", Pointer: "cluster", To: "cluster"}
	projectAccount := authzmodel.EffectHop{From: "project", Pointer: "account", To: "account"}
	projectCluster := authzmodel.EffectHop{From: "project", Pointer: "cluster", To: "cluster"}
	bindingAccount := authzmodel.EffectHop{From: inviteProjectBindingType, Pointer: "account", To: "account"}
	bindingProject := authzmodel.EffectHop{From: inviteProjectBindingType, Pointer: "project", To: "project"}
	bindingCluster := authzmodel.EffectHop{From: inviteProjectBindingType, Pointer: "cluster", To: "cluster"}
	if !c.matchesNativeObjectParents("iam.account", accountCluster) ||
		!c.matchesNativeObjectParents("iam.project", projectAccount, projectCluster) ||
		!c.matchesNativeObjectParents("iam.accessBinding", bindingAccount, bindingProject, bindingCluster) {
		return nil, errors.New("invite project binding hierarchy differs from the held model and catalog")
	}

	accountIDs := []string{accountID}
	a := domain.MirrorObject{ObjectType: "iam.account", ObjectID: accountID, ParentAccountIDs: accountIDs,
		Labels: groupCreationLabels(account.Labels), AccessLabels: groupCreationLabels(account.AccessLabels)}
	p := domain.MirrorObject{ObjectType: "iam.project", ObjectID: projectID, ParentProjectID: projectID, ParentAccountIDs: accountIDs,
		Labels: groupCreationLabels(project.Labels), AccessLabels: groupCreationLabels(project.AccessLabels)}
	if !initialRegistrationLabelsValid(a) || !initialRegistrationLabelsValid(p) {
		return nil, errors.New("invalid held invite project binding ancestor labels")
	}
	root := domain.MirrorObject{ObjectType: "iam.accessBinding", ObjectID: string(binding.ID), ParentProjectID: projectID, ParentAccountIDs: accountIDs}
	cl := domain.MirrorObject{ObjectType: "iam.cluster", ObjectID: string(cluster)}
	path := func(hops ...authzmodel.EffectHop) string { return authzmodel.EffectPathKey(hops) }
	nodes := map[string]domain.MirrorObject{
		"": root, path(bindingProject): p, path(bindingProject, projectAccount): a,
		path(bindingProject, projectAccount, accountCluster): cl,
	}
	absent := map[string]bool{path(bindingAccount): true, path(bindingAccount, accountCluster): true, path(bindingCluster): true}
	if directProjectCluster {
		nodes[path(bindingProject, projectCluster)] = cl
	} else {
		absent[path(bindingProject, projectCluster)] = true
	}
	return &InviteProjectBindingEffects{compiler: c, nodes: nodes, absent: absent}, nil
}

// Binding specializes one held authored or materialized carrier, including
// the proposed invite role when it selects the prospective binding object.
func (e *InviteProjectBindingEffects) Binding(binding Binding) MetadataDelta {
	if e == nil || e.compiler == nil {
		return MetadataDelta{}
	}
	if len(binding.Subjects) == 0 {
		return e.compiler.initialRegistrationFailure("invite project binding recipient census omitted")
	}
	return e.delta(e.compiler.compileBinding(binding, nil, e.nodes[""].ObjectType))
}

// Direct specializes a held source on the project, account or cluster.
func (e *InviteProjectBindingEffects) Direct(source Direct) MetadataDelta {
	if e == nil || e.compiler == nil {
		return MetadataDelta{}
	}
	if source.ObjectType == inviteProjectBindingType || !e.compiler.nativeAccountChildCreationCoordinate(source, e.nodes) {
		return e.compiler.initialRegistrationFailure("direct source outside held invite project binding ancestors")
	}
	return e.delta(e.compiler.CompileDirect(source))
}

func (e *InviteProjectBindingEffects) delta(source Set) MetadataDelta {
	delta := e.compiler.specializeObject(source, inviteProjectBindingType, e.nodes, e.absent)
	for _, effect := range delta.After.effects {
		if effect.Type != inviteProjectBindingType {
			return e.compiler.initialRegistrationFailure("unexpected invite project binding descendant effect")
		}
	}
	return delta
}
