// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/hierarchy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestUserChildGrantInventoryValidatesNativeAncestorFacts(t *testing.T) {
	ref := domain.ResourceRef{Type: "project", ID: "prj-a---------------"}
	object := domain.MirrorObject{ObjectType: "iam.project", ObjectID: ref.ID, ParentAccountIDs: []string{"acc-a000000000000000"}}
	policy := domain.WritePolicy{Pointers: []domain.ParentPointer{{Name: "account", Type: "account"}}}
	valid := childInventoryTestFact(t, ref, "account", "account:acc-a000000000000000", "")
	want := []childRegistrationNamedEdge{{relation: "account", parent: domain.ResourceRef{Type: "account", ID: "acc-a000000000000000"}}}
	got, err := childRegistrationAncestorPointers(ref, object, policy, []resourceSourceRow{valid})
	require.NoError(t, err)
	require.Equal(t, want, got)
	for _, rows := range [][]resourceSourceRow{
		{},
		{childInventoryTestFact(t, ref, "account", "account:acc-b000000000000000", "")},
		{childInventoryTestFact(t, ref, "account", "user:acc-a000000000000000", "")},
		{childInventoryTestFact(t, ref, "account", "account:acc-a000000000000000", "fresh")},
		{valid, valid},
	} {
		_, err := childRegistrationAncestorPointers(ref, object, policy, rows)
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	}
}

func TestUserChildGrantInventoryKeepsFactAndHolderEvidenceSeparate(t *testing.T) {
	ref := domain.ResourceRef{Type: "account", ID: "acc-a000000000000000"}
	object := domain.MirrorObject{ObjectType: "iam.account", ObjectID: ref.ID}
	recipient := domain.Subject{Type: domain.SubjectTypeUser, ID: "user-a"}
	viewer := domain.MembershipTuple{Object: "account:acc-a000000000000000", Relation: "viewer", User: "user:user-a"}
	conditional := domain.MembershipTuple{Object: viewer.Object, Relation: "editor", User: viewer.User}
	facts := make(map[domain.MembershipTuple]bool)
	rows := []resourceSourceRow{
		childInventoryTestFact(t, ref, viewer.Relation, viewer.User, ""),
		childInventoryTestFact(t, ref, conditional.Relation, conditional.User, "fresh"),
	}
	require.NoError(t, childRegistrationIndexFacts(ref, rows, facts))
	require.Equal(t, map[domain.MembershipTuple]bool{viewer: true, conditional: false}, facts)
	require.ErrorIs(t, childRegistrationIndexFacts(ref, rows[:1], facts), kaname.ErrSourceUnconfirmed)
	other := domain.ResourceRef{Type: ref.Type, ID: "acc-b000000000000000"}
	require.ErrorIs(t, childRegistrationIndexFacts(other, rows, facts), kaname.ErrSourceUnconfirmed)

	binding := domain.AccessBinding{ID: "ab-a", Status: domain.AccessBindingStatusActive, Scope: domain.ScopeAccount,
		ResourceType: "account", ResourceID: ref.ID, System: true, GrantedRelation: "viewer", Subjects: []domain.Subject{recipient}}
	row := initialRegistrationLedgerHolder{tuple: viewer, binding: binding, recipient: recipient}
	got, err := childRegistrationClassifyHolder(row, object, facts[viewer], true)
	require.NoError(t, err)
	require.True(t, got.roleless && got.folded && got.subjectPresent)
	got, err = childRegistrationClassifyHolder(row, object, facts[viewer], false)
	require.NoError(t, err)
	require.False(t, got.subjectPresent, "legacy first subject is not a current holder row")
	row.tuple.Relation = "editor"
	_, err = childRegistrationClassifyHolder(row, object, facts[conditional], true)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)

	row.binding.RoleID, row.binding.GrantedRelation = "role-a--------------", ""
	row.role.ID, row.member = row.binding.RoleID, domain.ResourceRef{Type: object.ObjectType, ID: object.ObjectID}
	got, err = childRegistrationClassifyHolder(row, object, facts[conditional], true)
	require.NoError(t, err)
	require.False(t, got.roleless || got.folded, "a conditional fact cannot attest an emitted role tuple")
	row.member.Type = "iam.project"
	_, err = childRegistrationClassifyHolder(row, object, false, true)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
}

func childInventoryTestFact(t *testing.T, ref domain.ResourceRef, relation, subject, condition string) resourceSourceRow {
	t.Helper()
	value, err := json.Marshal(initialRegistrationFact{ObjectType: ref.Type, ObjectID: ref.ID, Relation: relation,
		Subject: subject, Condition: &condition, Params: make(map[string]json.RawMessage)})
	require.NoError(t, err)
	return resourceSourceRow{state: string(value), value: value}
}

func TestUserChildGrantInventoryReadsServingViewAndAllBindingScopes(t *testing.T) {
	key := resourceSourceKey{kind: resourceSourceChildServingEdges, typ: "ext_container", id: "parent"}
	query, args, err := resourceSourceSQL(key, 100)
	require.NoError(t, err)
	require.Contains(t, query, "FROM kaname.resource_scope_edge r")
	require.Equal(t, []any{key.typ, key.id, hierarchy.MaxImmediateParents + 1}, args)
	key.kind = resourceSourceChildScopeBindings
	query, args, err = resourceSourceSQL(key, 100)
	require.NoError(t, err)
	require.Contains(t, query, "FROM ONLY kaname.access_bindings r WHERE r.resource_type=$1 AND r.resource_id=$2")
	require.Equal(t, []any{key.typ, key.id, 100}, args)
}

func TestUserChildCanonicalGrantUsesSelectedServedDestinationAccounts(t *testing.T) {
	serving := []domain.ResourceRef{
		{Type: "cluster", ID: domain.ClusterSingletonID},
		{Type: "project", ID: "prj-a---------------"},
		{Type: "account", ID: "acc-a000000000000000"},
		{Type: "account", ID: "acc-b000000000000000"},
		{Type: "account", ID: "acc-unselected000000"},
	}
	scopes := []domain.ContainerScope{
		{Registered: true, ProjectID: "prj-a---------------", AccountID: "acc-a000000000000000"},
		{Registered: true, ProjectID: "prj-aa--------------", AccountID: "acc-a000000000000000"},
		{Registered: true, AccountID: "acc-b000000000000000"},
	}
	got, err := childDestinationAccounts(scopes, serving)
	require.NoError(t, err)
	require.Equal(t, []domain.ScopeAnchor{{Type: "account", ID: "acc-a000000000000000"}, {Type: "account", ID: "acc-b000000000000000"}}, got)
	for _, unconfirmed := range [][]domain.ContainerScope{
		nil,
		{{Registered: true, AccountID: "acc-unserved00000000"}},
		{{Registered: false, AccountID: "acc-a000000000000000"}},
		{{Registered: true, AccountID: domain.ClusterSingletonID}},
	} {
		_, err := childDestinationAccounts(unconfirmed, serving)
		require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	}
}
