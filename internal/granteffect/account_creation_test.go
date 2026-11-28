// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/stretchr/testify/require"
)

func accountCreationRows() catalog.Halves {
	rows := bundleRows()
	rows.Live.Resources[0].ParentTypes = []string{"cluster"}
	rows.Live.Resources[0].ParentNames = []string{"cluster"}
	// Подстановка владельца выводит admin, когда аккаунт объявляет delete.
	rows.Live.Verbs = append(rows.Live.Verbs,
		catalog.VerbRow{Module: "iam", Resource: "account", Verb: "delete", PerObject: true})
	for _, res := range []catalog.ResourceRow{
		{Module: "iam", Resource: "project", ObjectType: "project", ParentTypes: []string{"account", "cluster"}, ParentNames: []string{"account", "cluster"}},
		{Module: "iam", Resource: "accessBinding", ObjectType: "iam_access_binding", ParentTypes: []string{"project", "account", "cluster"}, ParentNames: []string{"project", "account", "cluster"}},
	} {
		rows.Live.Resources = append(rows.Live.Resources, res)
		rows.Live.Verbs = append(rows.Live.Verbs, catalog.VerbRow{Module: "iam", Resource: res.Resource, Verb: "get", PerObject: true})
	}
	return rows
}

func TestAccountCreationDirectSpecializesEachNativeRootAndPointer(t *testing.T) {
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, accountCreationRows(), ProjectorVersion)
	require.NoError(t, err)
	owner := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-owner"}
	account := domain.Account{ID: "acc-new", OwnerUserID: domain.UserID(owner.ID)}
	image, err := bundle.PrepareAccountCreation(account, "prj-new", "acb-new", owner)
	require.NoError(t, err)

	source := Direct{SourceID: "cluster-admin", ObjectType: "cluster", ObjectID: domain.ClusterSingletonID, Relation: "system_admin", Recipient: owner}
	result := completeMetadata(t, image.Direct(source))
	require.Empty(t, result.Before.Effects())
	ids := map[string]string{"account": "acc-new", "project": "prj-new", "iam_access_binding": "acb-new"}
	paths := map[string]map[string]bool{}
	for _, e := range result.After.Effects() {
		require.Contains(t, ids, e.Type)
		require.Len(t, e.Constraints, 2)
		ancestor, focal := e.Constraints[0], e.Constraints[1]
		require.Empty(t, focal.Path)
		require.Equal(t, []string{ids[e.Type]}, focal.Region.Objects.IDs)
		require.Equal(t, []string{domain.ClusterSingletonID}, ancestor.Region.Objects.IDs)
		route := ""
		for _, hop := range ancestor.Path {
			route += "/" + hop.Pointer
		}
		if paths[e.Type] == nil {
			paths[e.Type] = map[string]bool{}
		}
		paths[e.Type][route] = true
	}
	require.Equal(t, map[string]map[string]bool{
		"account": {"/cluster": true}, "project": {"/cluster": true, "/account/cluster": true},
		"iam_access_binding": {"/account/cluster": true},
	}, paths)

	source.ObjectType, source.ObjectID, source.Relation = "project", "prj-new", "admin"
	result = completeMetadata(t, image.Direct(source))
	require.NotEmpty(t, result.After.Effects())
	for _, e := range result.After.Effects() {
		require.Equal(t, "project", e.Type, "the account-scoped binding has no project pointer")
	}
	source.ObjectID = "prj-foreign"
	require.False(t, image.Direct(source).After.Complete())
}

func TestAccountCreationBindingMatchesLabelsTargetsAndScope(t *testing.T) {
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, accountCreationRows(), ProjectorVersion)
	require.NoError(t, err)
	owner := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-owner"}
	account := domain.Account{ID: "acc-new", OwnerUserID: domain.UserID(owner.ID), Labels: domain.Labels{"team": "blue"}}
	image, err := bundle.PrepareAccountCreation(account, "prj-new", "acb-new", owner)
	require.NoError(t, err)
	account.Labels["team"] = "mutated"

	for _, tc := range []struct {
		resource, id string
		scope        domain.ScopeAnchor
		want         bool
	}{
		{"account", "acc-new", domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}, true},
		{"project", "prj-new", domain.ScopeAnchor{Type: "account", ID: "acc-new"}, true},
		{"project", "prj-new", domain.ScopeAnchor{Type: "project", ID: "prj-other"}, false},
		{"accessBinding", "acb-new", domain.ScopeAnchor{Type: "account", ID: "acc-new"}, true},
		{"accessBinding", "acb-new", domain.ScopeAnchor{Type: "project", ID: "prj-new"}, false},
		{"accessBinding", "acb-other", domain.ScopeAnchor{Type: "account", ID: "acc-new"}, false},
	} {
		rule := domain.Rule{Module: "iam", Resources: []string{tc.resource}, Verbs: []string{"get"}}
		if tc.resource == "account" {
			rule.MatchLabels = map[string]string{"team": "blue"}
		}
		source := binding(rule)
		source.Target = domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam." + tc.resource, ID: tc.id}}}
		source.Scope, source.Subjects = tc.scope, []domain.Subject{source.Recipient}
		delta := completeMetadata(t, image.Binding(source))
		require.Empty(t, delta.Before.Effects())
		typ, _ := bundle.compiler.facts.FGAObjectType("iam." + tc.resource)
		got := false
		for _, e := range delta.After.Effects() {
			got = got || (e.Type == typ && e.Action == (grantcoverage.Action{Kind: grantcoverage.Verb, Name: "get"}))
		}
		require.Equal(t, tc.want, got, "%+v", tc)
		if !tc.want {
			require.Empty(t, delta.After.Effects())
		}
	}

	wildcard := binding(domain.Rule{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}})
	wildcard.Scope.ID = string(account.ID)
	wildcard.Role.ID, wildcard.Role.IsSystem, wildcard.CapabilityVersion = domain.OwnerRoleID, true, 0
	wildcard.Subjects = []domain.Subject{wildcard.Recipient}
	delta := completeMetadata(t, image.Binding(wildcard))
	producers := map[string]bool{}
	for _, e := range delta.After.Effects() {
		producers[e.Provenance.Primitive] = true
	}
	require.True(t, producers["scope_self"])
	require.True(t, producers["object_rule"])
	wildcard.Subjects = nil
	require.False(t, image.Binding(wildcard).After.Complete())
}

func TestAccountCreationProtectedLabelsFreezeClusterSelectorInputs(t *testing.T) {
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, accountCreationRows(), ProjectorVersion)
	require.NoError(t, err)
	owner := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-owner"}
	for _, tc := range []struct {
		name                        string
		ordinary, protected         domain.Labels
		wantOrdinary, wantProtected bool
	}{
		{name: "nil maps"},
		{name: "empty protected", ordinary: domain.Labels{"team": "blue"}, protected: domain.Labels{}, wantOrdinary: true},
		{name: "ordinary only", ordinary: domain.Labels{"team": "blue"}, protected: domain.Labels{"team": "red"}, wantOrdinary: true},
		{name: "protected only", ordinary: domain.Labels{"team": "red"}, protected: domain.Labels{"team": "blue"}, wantProtected: true},
		{name: "both match", ordinary: domain.Labels{"team": "blue"}, protected: domain.Labels{"team": "blue"}, wantOrdinary: true, wantProtected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := domain.Account{ID: "acc-new", OwnerUserID: domain.UserID(owner.ID), Labels: tc.ordinary, AccessLabels: tc.protected}
			image, err := bundle.PrepareAccountCreation(account, "prj-new", "acb-new", owner)
			require.NoError(t, err)
			for _, labels := range []domain.Labels{account.Labels, account.AccessLabels} {
				if labels != nil {
					labels["team"] = "mutated"
				}
			}

			selectors := []struct {
				rule domain.Rule
				want bool
			}{
				{domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"},
					MatchLabels: map[string]string{"team": "blue"}}, tc.wantOrdinary},
				{domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"},
					MatchAccessLabels: map[string]string{"team": "blue"}}, tc.wantProtected},
			}
			for _, selector := range selectors {
				source := binding(selector.rule)
				source.Scope = domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
				source.Subjects = []domain.Subject{source.Recipient}
				delta := completeMetadata(t, image.Binding(source))
				require.Equal(t, bundle.Identity(), delta.Before.Identity())
				require.Equal(t, bundle.Identity(), delta.After.Identity())
				require.Empty(t, delta.Before.Effects())
				effects := delta.After.Effects()
				if !selector.want {
					require.Empty(t, effects, "selector arm %v", selector.rule.Arm())
				}
				foundGet := false
				for _, e := range effects {
					if e.Type != "account" || e.Action != (grantcoverage.Action{Kind: grantcoverage.Verb, Name: "get"}) {
						continue
					}
					foundGet = true
					require.Equal(t, source.SourceID, e.Provenance.SourceID)
					require.Equal(t, selector.rule.Fingerprint(), e.Provenance.AuthoredRuleFP)
					foundRoot := false
					for _, constraint := range e.Constraints {
						if constraint.Type == "account" && len(constraint.Path) == 0 {
							require.Equal(t, grantcoverage.Objects{Kind: grantcoverage.ObjectIDs, IDs: []string{string(account.ID)}}, constraint.Region.Objects)
							foundRoot = true
						}
					}
					require.True(t, foundRoot)
				}
				require.Equal(t, selector.want, foundGet, "selector arm %v", selector.rule.Arm())
			}
		})
	}
}

func TestAccountOwnerScopeSelfExactEffectsAndWorkBudget(t *testing.T) {
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, accountCreationRows(), ProjectorVersion)
	require.NoError(t, err)
	b := binding(domain.Rule{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}})
	b.Role.ID = domain.OwnerRoleID
	b.Role.IsSystem = true
	b.Role.ClusterID = domain.ClusterSingletonID
	b.Role.Lifecycle.State = domain.RoleLifecycleDeclared
	b.Role.Permissions, err = domain.CompileRules(b.Role.Rules)
	require.NoError(t, err)
	b.Recipient.ID = "usr-owner"
	b.Subjects = []domain.Subject{b.Recipient}
	account := domain.MirrorObject{
		ObjectType: domain.ScopeTypeAccountDotted, ObjectID: b.Scope.ID,
		ParentAccountIDs: []string{b.Scope.ID}, Labels: map[string]string{"team": "blue"},
	}
	tuple := domain.MembershipTuple{Object: "account:" + account.ObjectID, Relation: "admin", User: "user:" + string(b.Recipient.ID)}
	physical := complete(t, bundle.CompileScopedMaterializedTuple(domain.AccessBindingID(b.SourceID), account, b.Scope, b.Recipient, tuple))
	require.NotEmpty(t, physical.effects)

	materialized := b.Role
	materialized.Permissions = nil
	for _, version := range []int{0, 1} {
		b.CapabilityVersion = version
		fullWork := NewProofBudget()
		require.True(t, fullWork.Charge(1+physical.steps))
		for _, role := range []domain.Role{b.Role, materialized} {
			input := b
			input.Role = role
			full := complete(t, bundle.compiler.compileBinding(input, nil, account.ObjectType))
			require.True(t, fullWork.Charge(1+full.steps+len(full.effects)))
			fullScopeSelf := full
			fullScopeSelf.effects = nil
			for _, effect := range full.effects {
				if effect.Provenance.Primitive == "scope_self" {
					fullScopeSelf.effects = append(fullScopeSelf.effects, effect)
				}
			}
			require.NotEmpty(t, fullScopeSelf.effects)
			exact := complete(t, bundle.compiler.compileAccountOwnerScopeSelf(input))
			require.True(t, EqualEffects(fullScopeSelf, exact))
			require.Equal(t, grantcoverage.Proved, fullWork.Prove(fullScopeSelf, physical).Status)
		}
		work := NewProofBudget()
		proof := bundle.ProveAccountOwnerScopeSelf(b, materialized, account, b.Recipient, tuple, work)
		require.Equal(t, grantcoverage.Proved, proof.Status, "capability version %d, proof: %+v", version, proof)
		require.Greater(t, work.remaining, fullWork.remaining)
		tight := &ProofBudget{remaining: MaxSteps - work.remaining - 1}
		proof = bundle.ProveAccountOwnerScopeSelf(b, materialized, account, b.Recipient, tuple, tight)
		require.Equal(t, grantcoverage.ReasonWorkLimit, proof.Reason)
	}
}

func TestAccountCreationRejectsInconsistentNativeInputs(t *testing.T) {
	rows := accountCreationRows()
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, rows, ProjectorVersion)
	require.NoError(t, err)
	owner := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-owner"}
	account := domain.Account{ID: "acc-new", OwnerUserID: domain.UserID(owner.ID)}
	for _, actor := range []domain.Subject{{Type: domain.SubjectTypeServiceAccount, ID: owner.ID}, {Type: domain.SubjectTypeUser, ID: "usr-foreign"}} {
		_, err = bundle.PrepareAccountCreation(account, "prj-new", "acb-new", actor)
		require.Error(t, err)
	}
	_, err = bundle.PrepareAccountCreation(account, "acc-other", "acb-new", owner)
	require.Error(t, err)
	_, err = bundle.PrepareAccountCreation(account, "prj-new", "acb:new", owner)
	require.Error(t, err)
	account.AccessLabels = domain.Labels{"team": "invalid\x00value"}
	_, err = bundle.PrepareAccountCreation(account, "prj-new", "acb-new", owner)
	require.Error(t, err)
	account.AccessLabels = nil
	rows.Live.Resources[1].ParentTypes = []string{"account"}
	rows.Live.Resources[1].ParentNames = []string{"account"}
	bundle, err = NewBundle(t.Context(), authzmodel.DSL, rows, ProjectorVersion)
	require.NoError(t, err)
	_, err = bundle.PrepareAccountCreation(account, "prj-new", "acb-new", owner)
	require.Error(t, err)
}
