// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestAccessLabelOrdinaryRuleLayoutKeepsTypedApplySeparate(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: нужен PostgreSQL")
	}
	db := openP2(t).db
	own, previous := versionsOf(t, "20261130045000_access_label_ordinary_rule_layout.sql")
	require.NoError(t, goose.UpTo(db, ".", previous))

	const layout = "kaname._authority_resource_rule_layout_v2(jsonb,jsonb)"
	definition := func() string {
		t.Helper()
		var body string
		require.NoError(t, db.QueryRow(`SELECT pg_get_functiondef($1::regprocedure)`, layout).Scan(&body))
		return body
	}
	assertReady := func() {
		t.Helper()
		var ready bool
		require.NoError(t, db.QueryRow(`SELECT kaname._authority_full_contract_storage_v3()`).Scan(&ready))
		require.True(t, ready)
	}
	prior := definition()
	assertReady()
	require.NoError(t, goose.UpTo(db, ".", own))
	next := definition()
	require.NotEqual(t, prior, next)
	assertReady()

	const first = "238f7cef-cb73-453c-b6e2-b2fed391b51e"
	const second = "a23de8ab-c16f-4c07-8c56-289bf7f9e0ef"
	apply := domain.Rule{Module: "iam", Resources: []string{"accessLabel"}, Verbs: []string{"apply"}, ResourceNames: []string{first, second}}
	ordinary := domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}}
	mixedRule := domain.Rule{Module: "iam", Resources: []string{"accessLabel", "account"}, Verbs: []string{"\u00a0Apply\t", "get"}, ResourceNames: []string{first}}
	nestedApply := domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}, Children: []domain.Rule{
		{Resources: []string{"accessLabel"}, Verbs: []string{"apply"}, ResourceNames: []string{first}},
	}}
	halves := catalog.Halves{Live: seed.LiteralRows()}
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	canonical, err := catalog.CanonicalJSON(halves)
	require.NoError(t, err)
	for _, tc := range []struct {
		name  string
		rules domain.Rules
		fps   []string
	}{
		{"typed_apply_only", domain.Rules{apply}, []string{}},
		{"typed_apply_and_ordinary_rules", domain.Rules{apply, ordinary}, []string{ordinary.Fingerprint()}},
		{"invalid_combined_apply_clause", domain.Rules{mixedRule, ordinary}, []string{}},
		{"invalid_nested_apply", domain.Rules{nestedApply, ordinary}, []string{}},
		{"existing_ordinary_fingerprint", domain.Rules{apply}, []string{apply.Fingerprint()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := domain.EncodeRules(tc.rules)
			require.NoError(t, err)
			fps, err := json.Marshal(tc.fps)
			require.NoError(t, err)
			wantLayout := domain.RulesForStoredSelectorLayout(tc.rules, tc.fps)
			wantJSON, err := domain.EncodeRules(wantLayout)
			require.NoError(t, err)
			var gotLayout []byte
			require.NoError(t, db.QueryRow(`SELECT kaname._authority_resource_rule_layout_v2(
 jsonb_build_object('live',true,'rules',$1::jsonb),$2::jsonb)`, encoded, fps).Scan(&gotLayout))
			require.JSONEq(t, string(wantJSON), string(gotLayout))

			var raw []byte
			require.NoError(t, db.QueryRow(`SELECT kaname._authority_binding_census_projection_v3(
 jsonb_build_object('live',true,'rules',$1::jsonb),$2::jsonb,$3,$4::jsonb)`,
				encoded, fps, int(domain.ScopeAccount), canonical).Scan(&raw))
			var got struct {
				Types        []string
				HasSelectors bool `json:"has_selectors"`
				HasNonanchor bool `json:"has_nonanchor"`
			}
			require.NoError(t, json.Unmarshal(raw, &got))
			selectors := facts.MaterializingSelectorsInScope(wantLayout, domain.ScopeAccount)
			var types []string
			var nonanchor bool
			for _, selector := range selectors {
				types = append(types, selector.ObjectTypes...)
				nonanchor = nonanchor || selector.Arm != domain.ArmAnchor || selector.Container != nil
			}
			slices.Sort(types)
			require.True(t, slices.Equal(slices.Compact(types), got.Types))
			require.Equal(t, len(selectors) > 0, got.HasSelectors)
			require.Equal(t, nonanchor, got.HasNonanchor)

			_, capabilities, splitErr := domain.SplitGrantCapabilityRules(tc.rules)
			err = db.QueryRow(`SELECT coalesce(jsonb_agg(jsonb_build_array(rule_fp,definition_id::text)
 ORDER BY definition_id),'[]'::jsonb) FROM kaname.authority_access_label_role_compile_v1($1::jsonb)`, encoded).Scan(&raw)
			if splitErr != nil {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			wantApply := make([][2]string, 0, len(capabilities))
			for _, capability := range capabilities {
				require.Equal(t, domain.GrantCapabilityApplyAccessLabel, capability.Kind)
				wantApply = append(wantApply, [2]string{capability.RuleFP, string(capability.DefinitionID)})
			}
			var gotApply [][2]string
			require.NoError(t, json.Unmarshal(raw, &gotApply))
			require.Equal(t, wantApply, gotApply)
		})
	}

	require.NoError(t, goose.DownTo(db, ".", previous))
	require.Equal(t, prior, definition())
	assertReady()
	require.NoError(t, goose.UpTo(db, ".", own))
	require.Equal(t, next, definition())
	assertReady()
}
