// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInitialRegistrationScopeReceiptMatchesCapturedRows(t *testing.T) {
	reg := initialRegistrationCaptureFixture(t)
	census := &initialRegistrationBindingCensus{registration: reg, counts: []int{3, 1, 0, 0}, scopeIDs: []string{"acb-2", "acb-3", "acb-1---------------"}}
	fields := map[string]any{
		"object_type": reg.row.ObjectType, "object_id": reg.row.ObjectID, "project_id": reg.row.ParentProjectID, "account_id": reg.row.ParentAccountID,
		"scope_counts": census.counts, "scope_binding_ids": census.scopeIDs, "logical_rows": 6, "logical_reads": 21, "absence_reads": 16,
	}
	matches := func(fields map[string]any) bool {
		t.Helper()
		encoded, err := json.Marshal(fields)
		require.NoError(t, err)
		var proof initialRegistrationScopeReceipt
		require.NoError(t, json.Unmarshal(encoded, &proof))
		return proof.matches(census, false)
	}
	require.True(t, matches(fields))
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		t.Run("missing_"+name, func(t *testing.T) {
			copy := maps.Clone(fields)
			delete(copy, name)
			require.False(t, matches(copy))
		})
	}
	for _, tc := range []struct {
		name, key string
		value     any
	}{
		{"wrong_axis", "scope_counts", []int{1, 3, 0, 0}},
		{"null_count", "scope_counts", []any{3, 1, nil, 0}},
		{"wrong_order", "scope_binding_ids", []string{"acb-1---------------", "acb-2", "acb-3"}},
		{"wrong_id", "scope_binding_ids", []string{"acb-2", "acb-3", "acb-4"}},
		{"missing_project_row_cost", "logical_rows", 5},
		{"extra_row_cost", "logical_rows", 7},
		{"wrong_read_cost", "logical_reads", 20},
		{"other_object", "object_id", "other"},
		{"other_project", "project_id", "prj-other-----------"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := maps.Clone(fields)
			copy[tc.key] = tc.value
			require.False(t, matches(copy))
		})
	}
	short := maps.Clone(fields)
	short["logical_reads"], short["absence_reads"] = 20, 15
	require.False(t, matches(short), "a self-consistent short read count omits a required source")

	census.counts, census.scopeIDs = []int{0, 0, 0, 0}, nil
	fields["scope_counts"], fields["scope_binding_ids"], fields["logical_rows"] = census.counts, []string{}, 2
	require.True(t, matches(fields))
	delete(fields, "scope_binding_ids")
	require.False(t, matches(fields))
	fields["scope_binding_ids"] = nil
	require.False(t, matches(fields))
}

func TestInitialRegistrationNamedReceiptRequiresExactCoordinateAndCost(t *testing.T) {
	reg := initialRegistrationCaptureFixture(t)
	census, err := reg.captureInitialRegistrationBindings(t.Context())
	require.NoError(t, err)
	fields := map[string]any{
		"object_type": reg.row.ObjectType, "object_id": reg.row.ObjectID, "project_id": reg.row.ParentProjectID, "account_id": reg.row.ParentAccountID,
		"scope_counts": census.counts, "scope_binding_ids": []string{}, "logical_rows": 2, "logical_reads": 25, "absence_reads": 16, "named_count": 0,
	}
	coords := map[string]any{"kind": int(resourceSourceBindingsNamingObject), "type": reg.row.ObjectType, "id": reg.row.ObjectID, "projection": ""}
	fields["named_predicate"] = coords
	matches := func(in map[string]any) bool {
		t.Helper()
		data, err := json.Marshal(in)
		require.NoError(t, err)
		var receipt initialRegistrationScopeReceipt
		require.NoError(t, json.Unmarshal(data, &receipt))
		return receipt.matches(census, true)
	}
	require.True(t, matches(fields))
	for _, tc := range []struct {
		field string
		value any
	}{{"named_count", nil}, {"named_count", 1}, {"named_predicate", nil}, {"logical_reads", 21}, {"logical_rows", 3}} {
		changed := maps.Clone(fields)
		changed[tc.field] = tc.value
		require.False(t, matches(changed), tc.field)
	}
	for _, key := range []string{"kind", "type", "id", "projection"} {
		changed := maps.Clone(coords)
		delete(changed, key)
		fields["named_predicate"] = changed
		require.False(t, matches(fields), key)
	}
	for _, tc := range []struct {
		key   string
		value any
	}{{"id", "another"}, {"projection", nil}, {"states", []string{}}, {"kind", int(resourceSourceRegistrationScopeBindings)}} {
		changed := maps.Clone(coords)
		changed[tc.key] = tc.value
		fields["named_predicate"] = changed
		require.False(t, matches(fields), tc.key)
	}
	fields["named_predicate"] = coords
	census.named.ID = "another-object"
	require.False(t, matches(fields))
	t.Run("state_values_must_match_the_sealed_capture", func(t *testing.T) {
		key := resourceSourceKey{kind: resourceSourceBindingsNamingObject, typ: reg.row.ObjectType, id: reg.row.ObjectID}
		captured := []resourceSourceRow{{state: "first"}, {state: "second"}}
		census.source.entries[key] = captured
		witness := resourceSourceProposal(key, captured)
		census.named = &witness
		populated := maps.Clone(fields)
		populated["logical_rows"], populated["named_count"] = 4, 2
		require.True(t, matches(populated))
		census.named.States[1] = "third"
		require.False(t, matches(populated))
	})
}

func TestInitialRegistrationLabelHoldAccountsForBothReads(t *testing.T) {
	const keys = 2
	candidates, proofReads, compiled := 1, 2, 1
	exact := initialRegistrationLabelHold{
		Definitions: keys, Sources: &candidates, SourceRows: 9, SourceReads: 4,
		ProofRows: 6, ProofReads: &proofReads, CompiledOrigins: &compiled, Rows: 31, Reads: 16,
	}
	require.True(t, exact.matches(keys))
	for _, tc := range []struct {
		name string
		edit func(*initialRegistrationLabelHold)
	}{
		{"missing candidates", func(h *initialRegistrationLabelHold) { h.Sources = nil }},
		{"missing definition", func(h *initialRegistrationLabelHold) { h.Definitions-- }},
		{"missing membership row", func(h *initialRegistrationLabelHold) { h.SourceRows--; h.Rows-- }},
		{"missing source query", func(h *initialRegistrationLabelHold) { h.SourceReads--; h.Reads-- }},
		{"missing authored cost", func(h *initialRegistrationLabelHold) { h.CompiledOrigins = nil }},
		{"missing proof reads", func(h *initialRegistrationLabelHold) { h.ProofReads = nil }},
		{"missing proof row", func(h *initialRegistrationLabelHold) { h.ProofRows--; h.Rows-- }},
		{"missing origin", func(h *initialRegistrationLabelHold) {
			zero := 0
			h.CompiledOrigins = &zero
			h.ProofRows--
			h.Rows--
		}},
		{"missing store", func(h *initialRegistrationLabelHold) { h.Rows-- }},
		{"missing registry lock", func(h *initialRegistrationLabelHold) { h.Reads-- }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := exact
			tc.edit(&h)
			require.False(t, h.matches(keys))
		})
	}
}
