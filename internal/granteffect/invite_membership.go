// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"errors"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
)

// InviteMembershipEffects describes the hierarchy change on the iam.user
// object. The writer must independently prove native parent ownership, the
// complete old membership set, and the singleton cluster path of each account.
// Recipient activation and the optional project binding are separate effects.
type InviteMembershipEffects struct {
	compiler      *Compiler
	before, after []map[string]domain.MirrorObject
	absentPaths   map[string]bool
}

// PrepareInviteMembership constructs both images from the same held user and
// accounts. A non-nil empty previous slice means an existing unscoped user.
// For a new user the INSERT assigns empty labels and protected labels.
func (b *Bundle) PrepareInviteMembership(user domain.User, exists bool, previous []domain.Account, invited domain.Account, cluster domain.ClusterID) (*InviteMembershipEffects, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	invalid := errors.New("invalid native invite membership image")
	if user.Labels.Validate() != nil || user.AccessLabels.Validate() != nil || !metadataUserID.MatchString(string(user.ID)) || cluster.Validate() != nil ||
		(exists && (previous == nil || user.Labels == nil || user.AccessLabels == nil)) ||
		(!exists && (user.AccountID != invited.ID || len(previous) != 0 || len(user.Labels) != 0 || len(user.AccessLabels) != 0)) {
		return nil, invalid
	}
	if len(previous) > maxInitialRegistrationAncestorPaths {
		return nil, ErrUnionLimit
	}
	rootModel, rootOK := b.compiler.facts.FGAObjectType("iam.user")
	accountModel, accountOK := b.compiler.facts.FGAObjectType("iam.account")
	accountPath := []authzmodel.EffectHop{{From: "iam_user", Pointer: "account", To: "account"}}
	clusterPath := []authzmodel.EffectHop{{From: "account", Pointer: "cluster", To: "cluster"}}
	if !rootOK || rootModel != "iam_user" || !accountOK || accountModel != "account" ||
		!slices.Equal(b.compiler.parents[rootModel], accountPath) || !slices.Equal(b.compiler.parents[accountModel], clusterPath) {
		return nil, invalid
	}
	accountKey := authzmodel.EffectPathKey(accountPath)
	clusterKey := authzmodel.EffectPathKey(append(accountPath, clusterPath...))
	r := &InviteMembershipEffects{compiler: b.compiler, absentPaths: map[string]bool{accountKey: true, clusterKey: true}}
	root := domain.MirrorObject{ObjectType: "iam.user", ObjectID: string(user.ID), Labels: groupCreationLabels(user.Labels), AccessLabels: groupCreationLabels(user.AccessLabels)}
	if !initialRegistrationLabelsValid(root) {
		return nil, invalid
	}
	oldIDs := make([]string, 0, len(previous))
	accounts := make(map[string]domain.MirrorObject, len(previous)+1)
	for i, account := range append(slices.Clone(previous), invited) {
		id := string(account.ID)
		if !materializedToken(id) || domain.ScopeAccount.ValidateAgainst("account", id) != nil || account.Labels == nil || account.AccessLabels == nil || account.Labels.Validate() != nil || account.AccessLabels.Validate() != nil {
			return nil, invalid
		}
		node := domain.MirrorObject{ObjectType: "iam.account", ObjectID: id, ParentAccountIDs: []string{id},
			Labels: groupCreationLabels(account.Labels), AccessLabels: groupCreationLabels(account.AccessLabels)}
		if !initialRegistrationLabelsValid(node) {
			return nil, invalid
		}
		if prior, seen := accounts[id]; seen {
			if i < len(previous) || !maps.Equal(node.Labels, prior.Labels) || !maps.Equal(node.AccessLabels, prior.AccessLabels) {
				return nil, invalid
			}
		}
		accounts[id] = node
		if i < len(previous) {
			oldIDs = append(oldIDs, id)
		}
	}
	paths := func(ids []string) []map[string]domain.MirrorObject {
		node := root
		node.ParentAccountIDs = ids
		if len(ids) == 0 {
			return []map[string]domain.MirrorObject{{"": node}}
		}
		paths := make([]map[string]domain.MirrorObject, 0, len(ids))
		for _, id := range ids {
			paths = append(paths, map[string]domain.MirrorObject{"": node, accountKey: accounts[id], clusterKey: {ObjectType: "iam.cluster", ObjectID: string(cluster)}})
		}
		return paths
	}
	if exists {
		r.before = paths(oldIDs)
	}
	newIDs := oldIDs
	if !slices.Contains(oldIDs, string(invited.ID)) {
		newIDs = append(slices.Clone(oldIDs), string(invited.ID))
	}
	if len(newIDs) > maxInitialRegistrationAncestorPaths {
		return nil, ErrUnionLimit
	}
	r.after = paths(newIDs)
	return r, nil
}

func (r *InviteMembershipEffects) Binding(binding Binding, work *ProofBudget) MetadataDelta {
	if r == nil || r.compiler == nil {
		return MetadataDelta{}
	}
	if len(binding.Subjects) == 0 {
		return r.compiler.initialRegistrationFailure("invite binding recipient census omitted")
	}
	// Resolve the platform wildcard through the held user and its actual
	// account/cluster paths on each side of the membership change.
	return r.delta(r.compiler.compileBinding(binding, nil, "iam.user"), work)
}

func (r *InviteMembershipEffects) Direct(source Direct, work *ProofBudget) MetadataDelta {
	if r == nil || r.compiler == nil {
		return MetadataDelta{}
	}
	for _, path := range r.after {
		for _, node := range path {
			typ, _ := r.compiler.facts.FGAObjectType(node.ObjectType)
			if node.ObjectType == "iam.cluster" {
				typ = "cluster"
			}
			if typ == source.ObjectType && node.ObjectID == source.ObjectID {
				return r.delta(r.compiler.CompileDirect(source), work)
			}
		}
	}
	return r.compiler.initialRegistrationFailure("direct source outside held invitation hierarchy")
}

func (r *InviteMembershipEffects) limit() Set {
	return Set{identity: r.compiler.identity, limited: true, obligations: []Obligation{{Code: "structural_limit", Detail: "invite hierarchy proof budget"}}}
}

func (r *InviteMembershipEffects) delta(source Set, work *ProofBudget) MetadataDelta {
	if !source.Complete() {
		return MetadataDelta{Before: source, After: source}
	}
	// All OLD and NEW paths specialize this same compiled source.
	// Charge the compiler once and the additional work for every path.
	if !work.Charge(source.steps) {
		limit := r.limit()
		return MetadataDelta{Before: limit, After: limit}
	}
	side := func(paths []map[string]domain.MirrorObject) Set {
		if len(paths) == 0 {
			return Set{identity: r.compiler.identity}
		}
		var union UnionBuilder
		for _, path := range paths {
			var absent map[string]bool
			if len(path) == 1 {
				absent = r.absentPaths
			}
			if !work.Charge(1 + len(source.effects)) {
				return r.limit()
			}
			set := r.compiler.specializeObject(source, "iam_user", path, absent).After
			if !set.Complete() {
				return set
			}
			if !work.Charge(set.steps-source.steps) || union.Add(set) != nil {
				return r.limit()
			}
		}
		return union.Build()
	}
	return MetadataDelta{Before: side(r.before), After: side(r.after)}
}

// AddedEffects preserves every condition and structural constraint on an
// uncovered cell. OLD may include other independently held, sufficiently
// long-lived grants for this same recipient.
func (r *InviteMembershipEffects) AddedEffects(old, next Set, work *ProofBudget) (Set, error) {
	if r == nil || r.compiler == nil || work == nil || !old.Complete() || !next.Complete() ||
		old.identity != r.compiler.identity || next.identity != old.identity {
		return Set{}, errors.New("unconfirmed invite membership comparison")
	}
	if !work.Charge(1 + len(old.effects) + len(next.effects)) {
		return Set{}, ErrUnionLimit
	}
	if len(old.effects) == 0 {
		return next, nil
	}
	added := Set{identity: next.identity}
	for _, effect := range next.effects {
		cells, ok := splitFinite(effect, &work.remaining)
		if !ok {
			return Set{}, ErrUnionLimit
		}
		for _, cell := range cells {
			proposed := Set{identity: next.identity, effects: []Effect{cell}}
			verdict := work.Prove(old, proposed)
			switch {
			case verdict.Status == grantcoverage.Proved:
				continue
			case verdict.Reason == grantcoverage.ReasonWorkLimit || verdict.Reason == grantcoverage.ReasonLimit:
				return Set{}, ErrUnionLimit
			default:
				r.compiler.append(&added, cell)
				if added.limited {
					return Set{}, ErrUnionLimit
				}
			}
		}
	}
	return added, nil
}
