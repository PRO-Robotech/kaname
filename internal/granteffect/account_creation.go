// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"errors"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// AccountCreationEffects describes the three native objects inserted atomically.
// The writer establishes their OLD absence, captures sources and checks authority.
type AccountCreationEffects struct {
	compiler *Compiler
	roots    []accountCreationRoot
}

type accountCreationRoot struct {
	model  string
	nodes  map[string]domain.MirrorObject
	absent map[string]bool
}

// PrepareAccountCreation freezes both label maps on the prospective account.
// The writer proves OLD absence and authorizes the exact NEW image. The two
// children have empty labels, and none of the three has a creator selector.
func (b *Bundle) PrepareAccountCreation(account domain.Account, project domain.ProjectID, binding domain.AccessBindingID, actor domain.Subject) (*AccountCreationEffects, error) {
	return b.prepareAccountCreation(account, project, binding, "", actor)
}

func (b *Bundle) prepareAccountCreation(account domain.Account, project domain.ProjectID, binding, projectBinding domain.AccessBindingID, actor domain.Subject) (*AccountCreationEffects, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	if !materializedToken(string(account.ID)) || domain.ScopeAccount.ValidateAgainst("account", string(account.ID)) != nil ||
		!materializedToken(string(project)) || domain.ScopeProject.ValidateAgainst("project", string(project)) != nil ||
		!metadataAccessBindingID.MatchString(string(binding)) || !metadataUserID.MatchString(string(account.OwnerUserID)) ||
		actor != (domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(account.OwnerUserID)}) ||
		(projectBinding != "" && (projectBinding == binding || !metadataAccessBindingID.MatchString(string(projectBinding)))) {
		return nil, errors.New("invalid native account creation image")
	}

	const bindingType = "iam_access_binding"
	accountCluster := authzmodel.EffectHop{From: "account", Pointer: "cluster", To: "cluster"}
	projectAccount := authzmodel.EffectHop{From: "project", Pointer: "account", To: "account"}
	projectCluster := authzmodel.EffectHop{From: "project", Pointer: "cluster", To: "cluster"}
	bindingAccount := authzmodel.EffectHop{From: bindingType, Pointer: "account", To: "account"}
	bindingProject := authzmodel.EffectHop{From: bindingType, Pointer: "project", To: "project"}
	bindingCluster := authzmodel.EffectHop{From: bindingType, Pointer: "cluster", To: "cluster"}

	for _, topology := range []struct {
		dotted string
		hops   []authzmodel.EffectHop
	}{
		{"iam.account", []authzmodel.EffectHop{accountCluster}},
		{"iam.project", []authzmodel.EffectHop{projectAccount, projectCluster}},
		{"iam.accessBinding", []authzmodel.EffectHop{bindingAccount, bindingProject, bindingCluster}},
	} {
		if !b.compiler.matchesNativeObjectParents(topology.dotted, topology.hops...) {
			return nil, errors.New("account creation hierarchy differs from held catalog")
		}
	}
	accountIDs := []string{string(account.ID)}
	a := domain.MirrorObject{ObjectType: "iam.account", ObjectID: string(account.ID), ParentAccountIDs: accountIDs,
		Labels: groupCreationLabels(account.Labels), AccessLabels: groupCreationLabels(account.AccessLabels)}
	if !initialRegistrationLabelsValid(a) {
		return nil, errors.New("invalid prospective account labels")
	}
	p := domain.MirrorObject{ObjectType: "iam.project", ObjectID: string(project), ParentProjectID: string(project), ParentAccountIDs: accountIDs}
	o := domain.MirrorObject{ObjectType: "iam.accessBinding", ObjectID: string(binding), ParentAccountIDs: accountIDs}
	cluster := domain.MirrorObject{ObjectType: "iam.cluster", ObjectID: domain.ClusterSingletonID}
	path := func(hops ...authzmodel.EffectHop) string { return authzmodel.EffectPathKey(hops) }
	roots := []accountCreationRoot{
		{model: "account", nodes: map[string]domain.MirrorObject{"": a, path(accountCluster): cluster}},
		{model: "project", nodes: map[string]domain.MirrorObject{"": p, path(projectAccount): a, path(projectCluster): cluster, path(projectAccount, accountCluster): cluster}},
		{model: bindingType, nodes: map[string]domain.MirrorObject{"": o, path(bindingAccount): a, path(bindingAccount, accountCluster): cluster},
			absent: map[string]bool{path(bindingCluster): true, path(bindingProject): true, path(bindingProject, projectCluster): true,
				path(bindingProject, projectAccount): true, path(bindingProject, projectAccount, accountCluster): true}},
	}
	if projectBinding != "" {
		admin := domain.MirrorObject{ObjectType: "iam.accessBinding", ObjectID: string(projectBinding), ParentProjectID: string(project), ParentAccountIDs: accountIDs}
		roots = append(roots, accountCreationRoot{model: bindingType, nodes: map[string]domain.MirrorObject{
			"": admin, path(bindingProject): p, path(bindingProject, projectCluster): cluster,
			path(bindingProject, projectAccount): a, path(bindingProject, projectAccount, accountCluster): cluster,
		}, absent: map[string]bool{path(bindingAccount): true, path(bindingAccount, accountCluster): true, path(bindingCluster): true}})
	}
	return &AccountCreationEffects{compiler: b.compiler, roots: roots}, nil
}

func (c *Compiler) matchesNativeObjectParents(dotted string, expected ...authzmodel.EffectHop) bool {
	model, ok := c.facts.FGAObjectType(dotted)
	hops := c.parents[model]
	if !ok || len(expected) == 0 || model != expected[0].From || len(hops) != len(expected) {
		return false
	}
	for _, hop := range expected {
		if !slices.Contains(hops, hop) {
			return false
		}
	}
	return true
}

// Binding computes the OLD-empty delta for one held recipient.
func (a *AccountCreationEffects) Binding(binding Binding) MetadataDelta {
	if a == nil || a.compiler == nil {
		return MetadataDelta{}
	}
	if len(binding.Subjects) == 0 || len(binding.Subjects) > domain.MaxSubjectsPerBinding || !materializedToken(binding.Scope.ID) {
		return a.compiler.initialRegistrationFailure("invalid account creation binding scope or recipient census")
	}
	for _, subject := range binding.Subjects {
		if !materializedToken(string(subject.ID)) {
			return a.compiler.initialRegistrationFailure("invalid account creation binding subject")
		}
	}
	// The compiler can resolve a platform wildcard at a concrete live type.
	// Check its projection on every root before sharing that compilation.
	if rule, platform := PlatformRoleWildcard(binding.Role); platform {
		projection := a.compiler.facts.MaterializedTypeProjection(rule, domain.DeriveFromResourceType(binding.Scope.Type))
		for _, root := range a.roots {
			if !projection.WildcardSuppressed && !slices.Contains(projection.ObjectTypes, root.nodes[""].ObjectType) {
				return a.compiler.initialRegistrationFailure("platform wildcard lacks account creation root projection")
			}
		}
	}
	return a.delta(a.compiler.compileBinding(binding, nil, "iam.account"))
}

// Direct computes the OLD-empty delta of a fact on a new object or its cluster.
func (a *AccountCreationEffects) Direct(source Direct) MetadataDelta {
	if a == nil || a.compiler == nil {
		return MetadataDelta{}
	}
	if !materializedToken(string(source.Recipient.ID)) {
		return a.compiler.initialRegistrationFailure("invalid account creation direct recipient")
	}
	for _, root := range a.roots {
		if a.compiler.nativeAccountChildCreationCoordinate(source, root.nodes) {
			return a.delta(a.compiler.CompileDirect(source))
		}
	}
	return a.compiler.initialRegistrationFailure("direct source outside account creation hierarchy")
}

func (a *AccountCreationEffects) delta(source Set) MetadataDelta {
	if !source.Complete() {
		return MetadataDelta{Before: a.compiler.initialRegistrationFailure("incomplete account creation source").Before, After: source}
	}
	after := Set{identity: a.compiler.identity, steps: source.steps}
	for _, e := range source.effects {
		after.steps += 1 + len(e.Constraints)
		if after.steps > MaxSteps {
			return a.compiler.initialRegistrationFailure("account creation work limit")
		}
		matchedRoot := false
		for _, root := range a.roots {
			if e.Type != root.model {
				continue
			}
			if matchedRoot {
				after.steps += 1 + len(e.Constraints)
				if after.steps > MaxSteps {
					return a.compiler.initialRegistrationFailure("account creation work limit")
				}
			}
			matchedRoot = true
			// Only these new objects may acquire effects through the new pointers.
			// Match the full path from each actual object, including absent branches.
			exactEffect, matches, err := specializeInitialRegistrationEffect(e, nil, root.model, root.nodes, root.absent)
			if err != nil {
				return a.compiler.initialRegistrationFailure(err.Error())
			}
			if matches {
				a.compiler.append(&after, exactEffect)
				if after.limited {
					return MetadataDelta{Before: a.compiler.initialRegistrationFailure("account creation output limit").Before, After: after}
				}
			}
		}
	}
	return MetadataDelta{Before: Set{identity: a.compiler.identity}, After: after}
}
