// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestProjectionCheckpointUsesRelevantInputsAndCopies(t *testing.T) {
	rows := bundleRows()
	build := func(rows catalog.Halves) *Bundle {
		b, err := NewBundle(context.Background(), authzmodel.DSL, rows, ProjectorVersion)
		require.NoError(t, err)
		return b
	}
	b := build(rows)
	role := domain.Role{ID: "role", Rules: domain.Rules{{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}}}}
	original, err := b.Projection(role)
	require.NoError(t, err)
	require.NotEmpty(t, original.Checkpoint.AuthoredID)
	require.NotEmpty(t, original.Selectors)
	require.NotEmpty(t, original.Verbs)
	// Read-only callback и metadata не участвуют в authored semantics.
	metadata := role
	metadata.ID, metadata.Name, metadata.Description = "other", "other", "other"
	metadata.TypeVerbs = func(string, string) ([]string, bool) {
		t.Fatal("checkpoint вызвал read-only TypeVerbs")
		return nil, false
	}
	withCallback, err := b.Projection(metadata)
	require.NoError(t, err)
	require.Equal(t, original.Checkpoint, withCallback.Checkpoint)
	withCallback.Selectors[0].ObjectTypes[0] = "changed"
	require.Equal(t, "account", role.Rules[0].Resources[0])
	rows.Live.Modules = append(rows.Live.Modules, "unrelated")
	other := build(rows)
	foreign, err := other.Projection(role)
	require.NoError(t, err)
	require.NotEqual(t, b.Identity().CatalogID, other.Identity().CatalogID)
	require.Equal(t, original.Checkpoint, foreign.Checkpoint, "чужой модуль не меняет checkpoint роли")
	rows.Live.Verbs[0].PerObject = false
	changed, err := build(rows).Projection(role)
	require.NoError(t, err)
	require.NotEqual(t, original.Checkpoint.RelevantCatalogID, changed.Checkpoint.RelevantCatalogID)
	role.Rules[0].ResourceNames = []string{"one"}
	authored, err := b.Projection(role)
	require.NoError(t, err)
	require.NotEqual(t, original.Checkpoint.AuthoredID, authored.Checkpoint.AuthoredID)
	require.NotEqual(t, original.Checkpoint.ProjectionID, authored.Checkpoint.ProjectionID)
	original.Selectors[0].Grants["iam.account"] = []string{"invented"}
	original.Catalog.Live.Resources[0].ObjectType = "changed"
	original.Modules[0] = "changed"
	again, err := b.Projection(domain.Role{ID: "role", Rules: domain.Rules{{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}}}})
	require.NoError(t, err)
	require.Equal(t, foreign.Checkpoint, again.Checkpoint)
	_, err = (*Bundle)(nil).Projection(role)
	require.Error(t, err)
	_, err = b.Projection(domain.Role{Rules: domain.Rules{{Module: "missing", Resources: []string{"account"}, Verbs: []string{"get"}}}})
	require.Error(t, err)
}

func TestProjectionCheckpointDuplicateAuthoredRulesShareStoredProjection(t *testing.T) {
	b := bundleCanon(t)
	rule := domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}}
	single, err := b.Projection(domain.Role{Rules: domain.Rules{rule}})
	require.NoError(t, err)
	require.Len(t, single.Selectors, 1)
	require.NotEmpty(t, single.Selectors[0].ObjectTypes)

	duplicate, err := b.Projection(domain.Role{Rules: domain.Rules{rule, rule}})
	require.NoError(t, err)
	require.Equal(t, []domain.RuleSelector{single.Selectors[0], single.Selectors[0]}, duplicate.Selectors)
	require.NotEqual(t, single.Checkpoint.AuthoredID, duplicate.Checkpoint.AuthoredID)

	stored := single.Selectors[0]
	stored.Verbs = nil
	physical, err := ProjectionJSON([]domain.RuleSelector{stored}, single.Verbs, single.Capabilities)
	require.NoError(t, err)
	require.Equal(t, digest(physical), single.Checkpoint.ProjectionID)
	require.Equal(t, digest(physical), duplicate.Checkpoint.ProjectionID)
}

func TestProjectionJSONDeduplicatesCanonicalSelectorRows(t *testing.T) {
	first := domain.RuleSelector{
		RuleFP: "a", Arm: domain.ArmNames,
		ObjectTypes: []string{"iam.project", "iam.serviceAccount"}, ResourceNames: []string{"a", "z"},
		Grants: map[string][]string{"iam.project": {"get"}, "iam.serviceAccount": {"get", "list"}},
		Container: &domain.ContainerSelector{
			Type: "iam.account", Arm: domain.ArmNames, ResourceNames: []string{"a", "z"},
		},
	}
	reordered := domain.RuleSelector{
		RuleFP: "a", Arm: domain.ArmNames,
		ObjectTypes: []string{"iam.serviceAccount", "iam.project"}, ResourceNames: []string{"z", "a"},
		MatchLabels: map[string]string{}, MatchAccessLabels: map[string]string{},
		Grants: map[string][]string{"iam.serviceAccount": {"list", "get"}, "iam.project": {"get"}},
		Container: &domain.ContainerSelector{
			Type: "iam.account", Arm: domain.ArmNames, ResourceNames: []string{"z", "a"},
			MatchLabels: map[string]string{}, MatchAccessLabels: map[string]string{}, OwnerFP: "authoring-only",
		},
	}
	last := first
	last.RuleFP = "z"
	want, err := ProjectionJSON([]domain.RuleSelector{first, last}, nil)
	require.NoError(t, err)
	var physical struct{ Selectors []json.RawMessage }
	require.NoError(t, json.Unmarshal(want, &physical))
	require.Len(t, physical.Selectors, 2)
	for _, input := range [][]domain.RuleSelector{{last, reordered, first}, {first, last, reordered}} {
		got, err := ProjectionJSON(input, nil)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
}

func TestProjectionJSONRejectsConflictingSelectorRows(t *testing.T) {
	first := domain.RuleSelector{
		RuleFP: "same", Arm: domain.ArmAccessLabels, ObjectTypes: []string{"iam.project"},
		MatchAccessLabels: map[string]string{"team": "blue"},
		Grants:            map[string][]string{"iam.project": {"get"}},
		Container:         &domain.ContainerSelector{Type: "iam.account", Arm: domain.ArmAnchor},
	}
	for _, tc := range []struct {
		name   string
		change func(*domain.RuleSelector)
	}{
		{"grants", func(s *domain.RuleSelector) { s.Grants = map[string][]string{"iam.project": {"get", "list"}} }},
		{"access labels", func(s *domain.RuleSelector) { s.MatchAccessLabels = map[string]string{"team": "red"} }},
		{"container", func(s *domain.RuleSelector) { s.Container = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := first
			tc.change(&other)
			for _, input := range [][]domain.RuleSelector{{first, other}, {other, first}} {
				encoded, err := ProjectionJSON(input, nil)
				require.ErrorContains(t, err, `conflicting selector projection rows for fingerprint "same"`)
				require.Nil(t, encoded)
			}
		})
	}
}

func TestProjectionJSONRejectsUnstorableGrantsInDuplicateRows(t *testing.T) {
	computed := domain.RuleSelector{
		RuleFP: "same", Arm: domain.ArmAnchor, ObjectTypes: []string{"iam.project"}, Grants: map[string][]string{},
	}
	single, err := ProjectionJSON([]domain.RuleSelector{computed}, nil)
	require.NoError(t, err)
	duplicate, err := ProjectionJSON([]domain.RuleSelector{computed, computed}, nil)
	require.NoError(t, err)
	require.Equal(t, single, duplicate)

	uncomputed := computed
	uncomputed.Grants = nil
	encodedUncomputed, err := ProjectionJSON([]domain.RuleSelector{uncomputed}, nil)
	require.NoError(t, err)
	require.Equal(t, single, encodedUncomputed)

	for _, tc := range []struct {
		name   string
		grants map[string][]string
	}{
		{"uncomputed", nil},
		{"nil verb list", map[string][]string{"iam.project": nil}},
		{"empty verb list", map[string][]string{"iam.project": {}}},
		{"type outside selector", map[string][]string{"iam.account": {"get"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			malformed := computed
			malformed.Grants = tc.grants
			for _, input := range [][]domain.RuleSelector{{computed, malformed}, {malformed, computed}, {malformed, malformed}} {
				encoded, err := ProjectionJSON(input, nil)
				require.ErrorContains(t, err, `invalid grants in duplicate selector projection rows for fingerprint "same"`)
				require.Nil(t, encoded)
			}
		})
	}
}

func TestProjectionJSONValidatesRepeatedSelectorBeforeDeduplication(t *testing.T) {
	first := domain.RuleSelector{RuleFP: "same", Arm: domain.ArmAnchor, ObjectTypes: []string{"iam.project"}}
	malformed := first
	malformed.MatchAccessLabels = map[string]string{"team": "blue"}
	for _, types := range [][]string{first.ObjectTypes, nil} {
		malformed.ObjectTypes = types
		encoded, err := ProjectionJSON([]domain.RuleSelector{first, malformed}, nil)
		require.ErrorContains(t, err, "access labels on a different selector arm")
		require.Nil(t, encoded)
	}
}

func TestProjectionCanonicalFormKeepsCreatorAndStoredContainer(t *testing.T) {
	s := domain.RuleSelector{RuleFP: "one", Arm: domain.ArmAnchor, ObjectTypes: []string{"iam.serviceAccount"}, CreatedBySubject: true, Grants: map[string][]string{"iam.serviceAccount": {"get", "list"}}, Container: &domain.ContainerSelector{Type: "iam.account", OwnerFP: "authored-only", Arm: domain.ArmNames, ResourceNames: []string{"b", "a"}}}
	first, err := ProjectionJSON([]domain.RuleSelector{s}, []domain.RoleVerb{{ObjectType: "iam.serviceAccount", Verb: "list"}, {ObjectType: "iam.serviceAccount", Verb: "get"}})
	require.NoError(t, err)
	require.True(t, json.Valid(first))
	s.Container.OwnerFP = ""
	s.Container.ResourceNames = []string{"a", "b"}
	s.Grants["iam.serviceAccount"] = []string{"list", "get"}
	second, err := ProjectionJSON([]domain.RuleSelector{s}, []domain.RoleVerb{{ObjectType: "iam.serviceAccount", Verb: "get"}, {ObjectType: "iam.serviceAccount", Verb: "list"}})
	require.NoError(t, err)
	require.Equal(t, string(first), string(second))
	s.CreatedBySubject = false
	third, err := ProjectionJSON([]domain.RuleSelector{s}, nil)
	require.NoError(t, err)
	require.NotEqual(t, string(first), string(third))
}

func TestProjectionCheckpointRequiresAuthoredRules(t *testing.T) {
	b, err := NewBundle(context.Background(), authzmodel.DSL, bundleRows(), ProjectorVersion)
	require.NoError(t, err)
	for _, rules := range []domain.Rules{nil, {}} {
		projection, err := b.Projection(domain.Role{Rules: rules, Permissions: domain.Permissions{"iam.account.*.get"}})
		require.ErrorContains(t, err, "rules (must be non-empty)")
		require.Zero(t, projection)
	}
}

func TestProjectionCheckpointIncludesAllMetaRowsAndCopies(t *testing.T) {
	rows := bundleRows()
	rows.Live.Resources = append(rows.Live.Resources, catalog.ResourceRow{Module: "iam", Resource: "role", ObjectType: "iam_role"}, catalog.ResourceRow{Module: "iam", Resource: "accessBinding", ObjectType: "iam_access_binding"})
	rows.Live.Verbs = append(rows.Live.Verbs, catalog.VerbRow{Module: "iam", Resource: "role", Verb: "bind"}, catalog.VerbRow{Module: "iam", Resource: "accessBinding", Verb: "create"})
	b, e := NewBundle(context.Background(), authzmodel.DSL, rows, ProjectorVersion)
	require.NoError(t, e)
	r := domain.Role{Rules: domain.Rules{{Module: "iam", Resources: []string{"role"}, Verbs: []string{"bind"}, ResourceNames: []string{"rol_target_one", "rol_target_two"}}, {Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"create"}}}}
	p, e := b.Projection(r)
	require.NoError(t, e)
	require.Len(t, p.Capabilities, 3)
	require.Empty(t, p.Selectors)
	require.Empty(t, p.Verbs)
	canonical, e := ProjectionJSON(p.Selectors, p.Verbs, p.Capabilities)
	require.NoError(t, e)
	partial, e := ProjectionJSON(p.Selectors, p.Verbs, p.Capabilities[:2])
	require.NoError(t, e)
	require.NotEqual(t, string(canonical), string(partial))
	p.Capabilities[0].RuleFP = "mutated"
	again, e := b.Projection(r)
	require.NoError(t, e)
	require.NotEqual(t, "mutated", again.Capabilities[0].RuleFP)
	r.TypeVerbs = func(string, string) ([]string, bool) {
		t.Fatal("callback не является authored input")
		return nil, false
	}
	again, e = b.Projection(r)
	require.NoError(t, e)
	require.Equal(t, p.Checkpoint, again.Checkpoint)
}
