// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

func seededCutoverRoleIDs(t *testing.T) map[string]string {
	t.Helper()
	seed, err := migrations.FS.ReadFile("0001_initial.sql")
	require.NoError(t, err)
	declaredNames := make(map[string]string, len(systemRoleTransitions))
	for _, transition := range systemRoleTransitions {
		declaredNames[transition.previous] = transition.declared
	}
	idsByName := make(map[string]string, len(declaredNames))
	for line := range strings.SplitSeq(string(seed), "\n") {
		match := reRoleInsert.FindStringSubmatch(strings.TrimSuffix(strings.TrimSpace(line), ";"))
		if match == nil {
			continue
		}
		cols, vals := strings.Split(match[1], ","), splitSQLValues(match[2])
		require.Len(t, vals, len(cols))
		byColumn := make(map[string]string, len(cols))
		for idx, col := range cols {
			byColumn[strings.TrimSpace(col)] = vals[idx]
		}
		previous, ok := sqlStringLiteral(byColumn["name"])
		require.True(t, ok, "seed role name must be a SQL literal")
		name, expected := declaredNames[previous]
		if !expected {
			continue
		}
		id, ok := sqlStringLiteral(byColumn["id"])
		require.True(t, ok, "seed role ID for %s must be a SQL literal", name)
		require.NotEmpty(t, id, name)
		require.NotContains(t, idsByName, name, "duplicate authored seed for %s", name)
		idsByName[name] = id
	}
	require.Len(t, idsByName, len(declaredNames))
	return idsByName
}

const (
	censusRoles   = "kaname.roles"
	censusEpoch   = "kaname.authority_policy_epoch"
	censusJournal = "kaname.resource_journal"
)

type cutoverIDs struct{ old, canonical string }
type cutoverHit struct {
	Relation, ID, Path string
	Row, Count         int
	Key, Exact         bool
}

type cutoverField struct {
	Relation, ID, Path, Member string
}

type cutoverRow struct {
	ID, Key, Generation string
	Revision            int64
	Sequence            int64  `json:"sequence_no"`
	Kind                string `json:"resource_kind"`
	Resource            string `json:"resource_id"`
	Event               string `json:"event_type"`
	Payload             json.RawMessage
}

type cutoverCensus struct {
	rows       map[string]int
	counts     map[string]map[string]int
	fields     map[cutoverField]int
	roles      map[string]map[string]json.RawMessage
	epochs     map[string]cutoverRow
	history    []string
	events     []cutoverRow
	unexpected []cutoverHit
}

func inspectRoleCutoverRows(t *testing.T, data []string, roles []cutoverIDs, historyHead int64, after bool) cutoverCensus {
	t.Helper()
	census := cutoverCensus{
		rows: map[string]int{}, counts: map[string]map[string]int{}, fields: map[cutoverField]int{},
		roles: map[string]map[string]json.RawMessage{}, epochs: map[string]cutoverRow{},
	}
	phase := "pre"
	if after {
		phase = "post"
	}
	for _, record := range data {
		var entry []string
		require.NoError(t, json.Unmarshal([]byte(record), &entry))
		require.NotEmpty(t, entry)
		relation := entry[0]
		if census.counts[relation] == nil {
			census.counts[relation] = map[string]int{}
			census.rows[relation] = 0
		}
		if len(entry) == 1 {
			continue
		}
		require.Len(t, entry, 2)
		census.rows[relation]++
		row := cutoverRow{}
		if relation == censusRoles || relation == censusEpoch || relation == censusJournal {
			require.NoError(t, json.Unmarshal([]byte(entry[1]), &row), relation)
		}
		if relation == censusJournal {
			if row.Sequence <= historyHead {
				census.history = append(census.history, entry[1])
			} else {
				census.events = append(census.events, row)
			}
		}
		for _, role := range roles {
			if relation == censusRoles && (row.ID == role.old || row.ID == role.canonical) {
				var fields map[string]json.RawMessage
				require.NoError(t, json.Unmarshal([]byte(entry[1]), &fields))
				delete(fields, "id")
				census.roles[row.ID] = fields
			}
			if relation == censusEpoch && (cutoverEpochKey(row.Key, role.old) || cutoverEpochKey(row.Key, role.canonical)) {
				census.epochs[row.Key] = row
			}
		}
		decoder := json.NewDecoder(strings.NewReader(entry[1]))
		decoder.UseNumber()
		err := walkCutoverJSON(decoder, "", func(path, value string, key bool) {
			for _, role := range roles {
				for _, id := range []string{role.old, role.canonical} {
					count := strings.Count(value, id)
					if count == 0 {
						continue
					}
					hit := cutoverHit{Relation: relation, ID: id, Path: path, Row: census.rows[relation], Count: count, Key: key, Exact: value == id}
					member := "value"
					if key {
						member = "key"
					}
					census.counts[relation][id] += count
					census.fields[cutoverField{Relation: relation, ID: id, Path: path, Member: member}] += count
					t.Logf("%s %+v", phase, hit)
					if !allowedCutoverHit(hit, row, id == role.canonical, after, historyHead) {
						census.unexpected = append(census.unexpected, hit)
					}
				}
			}
		})
		require.NoError(t, err, "%s row %d", relation, census.rows[relation])
	}
	return census
}

func cutoverEpochKey(key, id string) bool {
	return key == "role:"+id || key == "carriers:role:"+id || key == "carrier_latch:role:"+id
}

func allowedCutoverHit(hit cutoverHit, row cutoverRow, canonical, after bool, historyHead int64) bool {
	if canonical && !after {
		return false
	}
	if hit.Relation == censusJournal && row.Sequence <= historyHead {
		return !canonical
	}
	if hit.Key || hit.Count != 1 {
		return false
	}
	switch hit.Relation {
	case censusRoles:
		return canonical == after && hit.Path == "/id" && hit.Exact && row.ID == hit.ID
	case censusEpoch:
		return hit.Path == "/key" && !hit.Exact && cutoverEpochKey(row.Key, hit.ID)
	case censusJournal:
		if !after || row.Kind != "iam_role" || row.Resource != hit.ID || !hit.Exact || (hit.Path != "/resource_id" && hit.Path != "/payload/id") {
			return false
		}
		if canonical {
			return row.Event == "CREATED" || row.Event == "UPDATED"
		}
		return row.Event == "DELETED"
	}
	return false
}

// Token iteration retains duplicate JSON members. A map would silently discard them.
func walkCutoverJSON(decoder *json.Decoder, path string, visit func(path, value string, key bool)) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		for decoder.More() {
			member, err := decoder.Token()
			if err != nil {
				return err
			}
			name := member.(string) // JSON object keys are strings by grammar.
			child := path + "/" + strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
			visit(child, name, true)
			if err := walkCutoverJSON(decoder, child, visit); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for i := 0; decoder.More(); i++ {
			if err := walkCutoverJSON(decoder, path+"/"+strconv.Itoa(i), visit); err != nil {
				return err
			}
		}
	default:
		if value, ok := token.(string); ok {
			visit(path, value, false)
		}
		return nil
	}
	_, err = decoder.Token()
	return err
}

func assertRoleCutoverCensus(t *testing.T, preRows, postRows []string, roleIDs []cutoverIDs, historyHead int64, expectedEvents []string) {
	t.Helper()
	pre := inspectRoleCutoverRows(t, preRows, roleIDs, historyHead, false)
	post := inspectRoleCutoverRows(t, postRows, roleIDs, historyHead, true)
	require.NotEmpty(t, pre.rows)
	require.NotEmpty(t, post.rows)
	require.NotEmpty(t, pre.history)
	relations := maps.Clone(pre.rows)
	maps.Copy(relations, post.rows)
	for _, relation := range slices.Sorted(maps.Keys(relations)) {
		for _, role := range roleIDs {
			for _, id := range []string{role.old, role.canonical} {
				before, after := pre.counts[relation][id], post.counts[relation][id]
				t.Logf("%s rows %d -> %d, %s findings %d -> %d (delta %+d)", relation,
					pre.rows[relation], post.rows[relation], id, before, after, after-before)
			}
		}
	}
	fields := maps.Clone(pre.fields)
	maps.Copy(fields, post.fields)
	for _, field := range slices.SortedFunc(maps.Keys(fields), func(a, b cutoverField) int {
		return cmp.Or(cmp.Compare(a.Relation, b.Relation), cmp.Compare(a.ID, b.ID), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Member, b.Member))
	}) {
		before, after := pre.fields[field], post.fields[field]
		t.Logf("%s %s %s %s findings %d -> %d (delta %+d)", field.Relation, field.ID, field.Path, field.Member, before, after, after-before)
	}
	require.ElementsMatch(t, slices.Collect(maps.Keys(pre.rows)), slices.Collect(maps.Keys(post.rows)))
	require.Empty(t, pre.unexpected)
	require.Empty(t, post.unexpected)
	require.Empty(t, pre.events)
	require.Equal(t, pre.history, post.history)
	var actualEvents []string
	for _, row := range post.events {
		actualEvents = append(actualEvents, row.Kind+":"+row.Resource+":"+row.Event)
		var payload struct{ ID string }
		require.NoError(t, json.Unmarshal(row.Payload, &payload), "new journal row %d", row.Sequence)
		require.Equal(t, row.Resource, payload.ID, "new journal row %d", row.Sequence)
	}
	require.ElementsMatch(t, expectedEvents, actualEvents)
	for _, role := range roleIDs {
		require.Contains(t, pre.roles, role.old)
		require.Contains(t, post.roles, role.canonical)
		require.Equal(t, pre.roles[role.old], post.roles[role.canonical])
		require.Equal(t, 1, pre.counts[censusRoles][role.old])
		require.Equal(t, 1, post.counts[censusRoles][role.canonical])
		require.Equal(t, 3, pre.counts[censusEpoch][role.old])
		require.Equal(t, 3, post.counts[censusEpoch][role.old])
		require.Equal(t, 3, post.counts[censusEpoch][role.canonical])
		require.Equal(t, 2, post.counts[censusJournal][role.old]-pre.counts[censusJournal][role.old])
		require.Equal(t, 4, post.counts[censusJournal][role.canonical])
		for _, prefix := range []string{"role:", "carriers:role:", "carrier_latch:role:"} {
			oldKey, canonicalKey := prefix+role.old, prefix+role.canonical
			require.Contains(t, pre.epochs, oldKey)
			require.Contains(t, post.epochs, oldKey)
			require.Contains(t, post.epochs, canonicalKey)
			oldBefore, oldAfter, canonical := pre.epochs[oldKey], post.epochs[oldKey], post.epochs[canonicalKey]
			require.Equal(t, oldBefore.Generation, oldAfter.Generation, oldKey)
			require.GreaterOrEqual(t, oldAfter.Revision, oldBefore.Revision, oldKey)
			require.NotEmpty(t, canonical.Generation, canonicalKey)
			t.Logf("%s: generation=%s revision=%d", canonicalKey, canonical.Generation, canonical.Revision)
		}
	}
}

func TestSystemRoleIDs_SRCI06_Detector(t *testing.T) {
	role := cutoverIDs{old: "archived-fixture-role", canonical: domain.SystemAdminRoleID}
	row := func(relation, body string) string {
		t.Helper()
		entry, err := json.Marshal([]string{relation, body})
		require.NoError(t, err)
		return string(entry)
	}
	ordinary := []string{
		row(censusRoles, `{"id":"`+role.canonical+`"}`),
		row(censusEpoch, `{"key":"role:`+role.canonical+`"}`),
		row(censusJournal, `{"sequence_no":1,"resource_kind":"iam_role","resource_id":"`+role.canonical+`","event_type":"CREATED","payload":{"id":"`+role.canonical+`"}}`),
	}
	neutral := inspectRoleCutoverRows(t, append(slices.Clone(ordinary), row("kaname.example", `{"metadata":{"items":[{"description":"plain text"}]}}`)), []cutoverIDs{role}, 0, true)
	require.Empty(t, neutral.unexpected)
	changed := inspectRoleCutoverRows(t, append(slices.Clone(ordinary), row("kaname.example", `{"metadata":{"items":[{"description":"contains `+role.canonical+`"}]}}`)), []cutoverIDs{role}, 0, true)
	require.Equal(t, []cutoverHit{{Relation: "kaname.example", ID: role.canonical, Path: "/metadata/items/0/description", Row: 1, Count: 1}}, changed.unexpected)
}
