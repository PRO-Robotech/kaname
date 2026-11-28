// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/resourceeffect"
	"github.com/stretchr/testify/require"
)

func TestServiceAccountRestoreMirrorDottedUsesExactPublishedType(t *testing.T) {
	const modelType = "erp_invoice"
	_, compiled := authzmap.DottedType(modelType)
	require.False(t, compiled)
	live := []catalog.ResourceRow{
		{Module: "billing", Resource: "invoice", ObjectType: modelType},
		{Module: "iam", Resource: "published", ObjectType: "iam_published"},
	}
	dotted, ok := serviceAccountRestoreMirrorDotted(live, modelType)
	require.True(t, ok)
	require.Equal(t, "billing.invoice", dotted)
	for _, unrecognized := range []string{"billing.invoice", "billing_invoice", "iam_published"} {
		dotted, ok = serviceAccountRestoreMirrorDotted(live, unrecognized)
		require.False(t, ok, unrecognized)
		require.Empty(t, dotted)
	}
	dotted, ok = serviceAccountRestoreMirrorDotted(append(live, catalog.ResourceRow{Module: "other", Resource: "invoice", ObjectType: modelType}), modelType)
	require.False(t, ok)
	require.Empty(t, dotted)
}

func TestServiceAccountRestoreNestedProjectProducesTupleFromOwnerGraph(t *testing.T) {
	const projectType, accountType = domain.ScopeTypeProjectDotted, domain.ScopeTypeAccountDotted
	facts, err := catalog.NewFacts(catalog.Halves{Live: catalog.Rows{
		Modules: []string{"iam"},
		Resources: []catalog.ResourceRow{
			{Module: "iam", Resource: "project", ObjectType: "project"},
			{Module: "iam", Resource: "account", ObjectType: "account"},
		},
		Verbs: []catalog.VerbRow{{Module: "iam", Resource: "project", Verb: "get", PerObject: true}},
	}})
	require.NoError(t, err)
	child := domain.RuleSelector{RuleFP: "child", Arm: domain.ArmLabels, ObjectTypes: []string{projectType}, Verbs: []string{"get"},
		MatchLabels: map[string]string{"team": "blue"}, Container: &domain.ContainerSelector{Type: accountType, OwnerFP: "owner", Arm: domain.ArmNames, ResourceNames: []string{"acc_owner-----------"}}}
	bs := reconcile.BindingScope{Scope: domain.ScopeAnchor{Type: "account", ID: "acc_owner-----------"}, Active: true,
		Subjects: []domain.Subject{{Type: domain.SubjectTypeServiceAccount, ID: "sva_bound-----------"}}, Policy: domain.TenantPolicy(),
		Target: domain.AccessTarget{Resources: []domain.ResourceRef{{Type: accountType, ID: "acc_owner-----------"}}}, Selectors: []domain.RuleSelector{child}}
	project := domain.MirrorObject{ObjectType: projectType, ObjectID: "project", ParentAccountIDs: []string{"acc_owner-----------"},
		Labels: map[string]string{"team": "native"}, AccessLabels: map[string]string{"team": "protected"}}
	mirror := project
	mirror.Labels, mirror.AccessLabels = map[string]string{"team": "blue"}, nil
	owner := domain.MirrorObject{ObjectType: accountType, ObjectID: "acc_owner-----------", ParentAccountIDs: []string{"acc_owner-----------"}}
	graph := resourceeffect.ProjectGraphProjection{Object: &mirror, Ancestors: []domain.MirrorObject{owner}}
	tuple := domain.MembershipTuple{User: "service_account:sva_bound-----------", Relation: "v_get", Object: "project:project"}
	produced, err := reconcile.ProducesObjectTuple(facts, bs, project, nil, tuple)
	require.NoError(t, err)
	require.False(t, produced)
	produced, err = serviceAccountRestoreProjectTuple(facts, bs, project, graph, tuple)
	require.NoError(t, err)
	require.True(t, produced)

	bs.Selectors[0].Arm = domain.ArmAccessLabels
	bs.Selectors[0].MatchAccessLabels = map[string]string{"team": "protected"}
	produced, err = serviceAccountRestoreProjectTuple(facts, bs, project, graph, tuple)
	require.NoError(t, err)
	require.True(t, produced)
	graph.Ancestors = nil
	produced, err = serviceAccountRestoreProjectTuple(facts, bs, project, graph, tuple)
	require.NoError(t, err)
	require.False(t, produced)
}
