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

func serviceAccountCreationFixture(t *testing.T) (*Bundle, domain.ServiceAccount, domain.Account) {
	t.Helper()
	rows := bundleRows()
	rows.Live.Resources[0].ParentTypes = []string{"cluster"}
	rows.Live.Resources[0].ParentNames = []string{"cluster"}
	rows.Live.Resources = append(rows.Live.Resources, catalog.ResourceRow{
		Module: "iam", Resource: "serviceAccount", ObjectType: serviceAccountCreationType,
		ParentTypes: []string{"account"}, ParentNames: []string{"account"},
	})
	rows.Live.Verbs = append(rows.Live.Verbs,
		catalog.VerbRow{Module: "iam", Resource: "account", Verb: "delete", PerObject: true},
		catalog.VerbRow{Module: "iam", Resource: "serviceAccount", Verb: "get", PerObject: true},
	)
	bundle, err := NewBundle(t.Context(), authzmodel.DSL, rows, ProjectorVersion)
	require.NoError(t, err)
	sa := domain.ServiceAccount{ID: "sva-new", AccountID: "acc-a",
		Labels: domain.Labels{"team": "display"}, AccessLabels: domain.Labels{"team": "protected"},
		CreatedBy: domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva-creator"}}
	account := domain.Account{ID: sa.AccountID, Labels: domain.Labels{"zone": "visible"}, AccessLabels: domain.Labels{"zone": "managed"}}
	return bundle, sa, account
}

func requireServiceAccountCreationGet(t *testing.T, delta MetadataDelta, id domain.ServiceAccountID, want bool) []Effect {
	t.Helper()
	completeMetadata(t, delta)
	require.Empty(t, delta.Before.Effects())
	effects := delta.After.Effects()
	if !want {
		require.Empty(t, effects)
		return nil
	}
	get := false
	for _, effect := range effects {
		require.Equal(t, serviceAccountCreationType, effect.Type)
		focal := false
		for _, constraint := range effect.Constraints {
			if len(constraint.Path) == 0 && constraint.Type == serviceAccountCreationType {
				require.Equal(t, []string{string(id)}, constraint.Region.Objects.IDs)
				focal = true
			}
		}
		require.True(t, focal, "every effect must be limited to the new service account")
		get = get || effect.Action == (grantcoverage.Action{Kind: grantcoverage.Verb, Name: "get"})
	}
	require.True(t, get)
	return effects
}

func TestServiceAccountCreationSpecializesBindingAtExactNativeImage(t *testing.T) {
	bundle, sa, account := serviceAccountCreationFixture(t)
	image, err := bundle.PrepareServiceAccountCreation(sa, account, domain.ClusterSingletonID)
	require.NoError(t, err)

	// Reader and request maps can be reused after the image is prepared.
	sa.Labels["team"], sa.AccessLabels["team"], account.AccessLabels["zone"] = "changed", "changed", "changed"
	reader := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: "sva-reader"}
	leaf := domain.Rule{Module: "iam", Resources: []string{"serviceAccount"}, Verbs: []string{"get"}}
	check := func(rule domain.Rule, recipient domain.Subject, want bool) {
		t.Helper()
		source := binding(rule)
		source.Recipient, source.Subjects = recipient, []domain.Subject{sa.CreatedBy, reader}
		requireServiceAccountCreationGet(t, image.Binding(source), sa.ID, want)
	}

	rule := leaf
	rule.CreatedBySubject = true
	check(rule, sa.CreatedBy, true)
	check(rule, reader, false)
	humanCreator := sa
	humanCreator.CreatedBy.Type = domain.SubjectTypeUser
	humanImage, err := bundle.PrepareServiceAccountCreation(humanCreator, account, domain.ClusterSingletonID)
	require.NoError(t, err)
	source := binding(rule)
	source.Recipient, source.Subjects = sa.CreatedBy, []domain.Subject{sa.CreatedBy}
	requireServiceAccountCreationGet(t, humanImage.Binding(source), sa.ID, false)

	rule = leaf
	rule.MatchLabels = map[string]string{"team": "display"}
	check(rule, reader, true)
	rule.MatchLabels = map[string]string{"team": "protected"}
	check(rule, reader, false)
	rule = leaf
	rule.MatchAccessLabels = map[string]string{"team": "protected"}
	check(rule, reader, true)
	rule.MatchAccessLabels = map[string]string{"team": "display"}
	check(rule, reader, false)

	child := domain.Rule{Resources: leaf.Resources, Verbs: leaf.Verbs, MatchLabels: map[string]string{"team": "display"}}
	parent := domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"},
		MatchAccessLabels: map[string]string{"zone": "managed"}, Children: []domain.Rule{child}}
	source = binding(parent)
	source.Recipient, source.Subjects = reader, []domain.Subject{reader}
	source.Target = domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.account", ID: string(account.ID)}}}
	for _, effect := range requireServiceAccountCreationGet(t, image.Binding(source), sa.ID, true) {
		require.Len(t, effect.Constraints, 2)
		require.Equal(t, []authzmodel.EffectHop{{From: serviceAccountCreationType, Pointer: "account", To: "account"}}, effect.Constraints[1].Path)
		require.Equal(t, []string{string(account.ID)}, effect.Constraints[1].Region.Objects.IDs)
	}
	parent.MatchAccessLabels = map[string]string{"zone": "visible"}
	source.Role.Rules = domain.Rules{parent}
	requireServiceAccountCreationGet(t, image.Binding(source), sa.ID, false)

	for _, subjects := range [][]domain.Subject{nil, {sa.CreatedBy}, {reader, reader}, {reader, {Type: domain.SubjectTypeUser, ID: "*"}}} {
		source.Subjects = subjects
		require.False(t, image.Binding(source).After.Complete())
	}
}

func TestServiceAccountCreationUsesOnlyHeldDirectCoordinates(t *testing.T) {
	bundle, sa, account := serviceAccountCreationFixture(t)
	image, err := bundle.PrepareServiceAccountCreation(sa, account, domain.ClusterSingletonID)
	require.NoError(t, err)
	recipient := domain.Subject{Type: domain.SubjectTypeUser, ID: "usr-reader"}
	for _, source := range []Direct{
		{SourceID: "object-reader", ObjectType: serviceAccountCreationType, ObjectID: string(sa.ID), Relation: "v_get", Recipient: recipient},
		{SourceID: "account-owner", ObjectType: "account", ObjectID: string(account.ID), Relation: "owner", Recipient: recipient},
		{SourceID: "cluster-admin", ObjectType: "cluster", ObjectID: domain.ClusterSingletonID, Relation: "system_admin", Recipient: recipient},
	} {
		for _, effect := range requireServiceAccountCreationGet(t, image.Direct(source), sa.ID, true) {
			origin := effect.Constraints[0]
			require.Equal(t, source.ObjectType, origin.Type)
			require.Equal(t, []string{source.ObjectID}, origin.Region.Objects.IDs)
		}
		source.ObjectID += "-foreign"
		require.False(t, image.Direct(source).After.Complete())
	}
	_, err = bundle.PrepareServiceAccountCreation(sa, account, "")
	require.Error(t, err)
	withoutCreator := sa
	withoutCreator.CreatedBy = domain.Subject{}
	_, err = bundle.PrepareServiceAccountCreation(withoutCreator, account, domain.ClusterSingletonID)
	require.Error(t, err)
	account.AccessLabels = nil
	_, err = bundle.PrepareServiceAccountCreation(sa, account, domain.ClusterSingletonID)
	require.Error(t, err)
}

func TestServiceAccountCreationSpecializesHeldPlatformOwnerWildcard(t *testing.T) {
	bundle, sa, account := serviceAccountCreationFixture(t)
	image, err := bundle.PrepareServiceAccountCreation(sa, account, domain.ClusterSingletonID)
	require.NoError(t, err)
	wildcard := domain.Rule{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}
	source := binding(wildcard)
	source.Role.ID, source.Role.IsSystem, source.CapabilityVersion = domain.OwnerRoleID, true, 0
	source.Subjects = []domain.Subject{source.Recipient}
	require.True(t, hasObligation(bundle.Compile(source), "wildcard_type_producer"))

	fromScope := false
	for _, effect := range requireServiceAccountCreationGet(t, image.Binding(source), sa.ID, true) {
		fromScope = fromScope || effect.Provenance.Primitive == "scope_self"
	}
	require.True(t, fromScope, "scope-self admin reachability must be preserved")

	source.Target = domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.serviceAccount", ID: string(sa.ID)}}}
	allVerbs := false
	for _, effect := range requireServiceAccountCreationGet(t, image.Binding(source), sa.ID, true) {
		require.Equal(t, "object_rule", effect.Provenance.Primitive)
		require.Equal(t, wildcard.Fingerprint(), effect.Provenance.AuthoredRuleFP)
		require.Equal(t, source.Role.ID, effect.Provenance.RoleID)
		allVerbs = allVerbs || effect.Action.Kind == grantcoverage.AllVerbs
	}
	require.True(t, allVerbs)
	source.Target.Resources[0].ID = "sva-other"
	requireServiceAccountCreationGet(t, image.Binding(source), sa.ID, false)
	source.Target = domain.AccessTarget{AllInScope: true}
	source.Scope.ID = "acc-other"
	requireServiceAccountCreationGet(t, image.Binding(source), sa.ID, false)

	source.Scope.ID = string(account.ID)
	source.Role.Rules = domain.Rules{{Module: "iam", Resources: []string{"*"}, Verbs: []string{"get"}}}
	require.True(t, hasObligation(image.Binding(source).After, "wildcard_type_producer"))
}
