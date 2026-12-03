// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Политика физических последствий задаёт координаты из запроса и независимо
// выведенных кортежей. Множество допустимых ключей не берётся из дельты БД.
func (p rid03DeltaPolicy) epochKeys() (policy, binding map[string]bool, newPolicyKey string) {
	policy = map[string]bool{"scope:" + p.Account: true}
	binding = map[string]bool{p.Account: true}
	if p.Path == "/iam/v1/grantDelegations" {
		policy["service_account:"+p.GDDelegate] = true
		policy["service_account:"+p.Creator] = true
		return policy, binding, ""
	}
	policy["carriers:role:"+p.Role] = true
	policy[p.SubjectType+":"+p.SubjectID] = true
	if p.SubjectType == "system_class" {
		policy["*"] = true
	}
	// FULL ReconcileObject publishes the old holder's access to G through
	// the signed object program. Its epochs address G and the owning account.
	// PostgreSQL renders the two coordinates using jsonb_build_array(...)::text.
	for member := range p.Members {
		if member.Type == "iam.accessBinding" && member.ID == p.NewID {
			newPolicyKey = fmt.Sprintf(`object:["iam.accessBinding", %q]`, p.NewID)
			policy[newPolicyKey] = true
			policy["scope:account:"+p.Account] = true
			break
		}
	}
	for tuple := range p.DirectTuples {
		if newPolicyKey != "" && tuple.Type == "iam_access_binding" && tuple.ID == p.NewID {
			continue
		}
		kind, id, ok := strings.Cut(tuple.Subject, ":")
		switch {
		case ok && id != "" && !strings.ContainsAny(id, "#*") && (kind == "user" || kind == "service_account"):
			policy[tuple.Subject] = true
		case ok && (kind == "group" || kind == "iam_group") && strings.HasSuffix(id, "#member"):
			group := strings.TrimSuffix(id, "#member")
			if group != "" && !strings.ContainsAny(group, "#*") {
				policy["group:"+group] = true
			} else {
				policy["*"] = true
			}
		case ok && id != "" && !strings.ContainsAny(id, "#*") && (kind == "account" || kind == "project" || kind == "cluster"):
			// Отношение иерархии меняет область объекта, уже учтённую выше.
		default:
			policy["*"] = true
		}
	}
	if p.GlobalBindingEpoch {
		binding[""] = true
	}
	return policy, binding, newPolicyKey
}

// rid03EpochTransitionValid допускает только рост revision у доказанных
// координат. Один запрос может вызвать несколько invalidation statements,
// поэтому число приращений не фиксировано. Смена generation, добавление
// или исчезновение ключа, дубликат и любой побочный ключ дают отказ.
func rid03EpochTransitionValid(before, after []rid09PrimaryRow, keyName string, expected map[string]bool) bool {
	return rid03EpochTransitionWithNewKeysValid(before, after, keyName, expected)
}

func rid03EpochTransitionWithNewKeyValid(before, after []rid09PrimaryRow, keyName string, expected map[string]bool, newPolicyKey string) bool {
	if newPolicyKey == "" {
		return rid03EpochTransitionWithNewKeysValid(before, after, keyName, expected)
	}
	return rid03EpochTransitionWithNewKeysValid(before, after, keyName, expected, newPolicyKey)
}

// One signed output may initialize the epochs derived from its BEFORE
// coordinates. They are created in the same transaction.
func rid03EpochTransitionWithNewKeysValid(before, after []rid09PrimaryRow, keyName string, expected map[string]bool, newPolicyKeys ...string) bool {
	if len(after) != len(before)+len(newPolicyKeys) {
		return false
	}
	newKeys := make(map[string]bool, len(newPolicyKeys))
	for _, key := range newPolicyKeys {
		if keyName != "key" || key == "" || !expected[key] || newKeys[key] {
			return false
		}
		newKeys[key] = true
	}
	oldByKey := make(map[string]rid09PrimaryRow, len(before))
	for _, row := range before {
		key, ok := rid03Cell[string](row, keyName)
		if !ok || !rid03SameCell(row, keyName, key) || oldByKey[key] != nil || !rid03Columns(row, keyName+" generation revision") {
			return false
		}
		if newKeys[key] {
			return false
		}
		oldByKey[key] = row
	}
	changes := 0
	newGeneration := ""
	for _, row := range after {
		key, ok := rid03Cell[string](row, keyName)
		old, exists := oldByKey[key]
		if !ok || !rid03SameCell(row, keyName, key) || !rid03Columns(row, keyName+" generation revision") {
			return false
		}
		if !exists {
			if !newKeys[key] {
				return false
			}
			revision, revisionOK := rid03Cell[int64](row, "revision")
			generation, generationOK := rid03Cell[string](row, "generation")
			xid, err := strconv.ParseUint(generation, 10, 64)
			if !revisionOK || revision <= 0 || !generationOK || err != nil || xid == 0 || generation != strconv.FormatUint(xid, 10) {
				return false
			}
			if newGeneration != "" && generation != newGeneration {
				return false
			}
			newGeneration = generation
			delete(newKeys, key)
			changes++
			continue
		}
		delete(oldByKey, key)
		if !expected[key] {
			if !reflect.DeepEqual(old, row) {
				return false
			}
			continue
		}
		a, aOK := rid03Cell[int64](old, "revision")
		b, bOK := rid03Cell[int64](row, "revision")
		generation, gOK := rid03Cell[string](old, "generation")
		if !aOK || !bOK || a < 0 || b <= a || !gOK || generation == "" || !rid03SameCell(row, "generation", generation) {
			return false
		}
		changes++
	}
	return changes == len(expected) && len(newKeys) == 0
}

func TestRID03EpochTransitionIsClosed(t *testing.T) {
	row := func(key, generation string, revision int64) rid09PrimaryRow {
		t.Helper()
		fields := map[string]any{"key": key, "generation": generation, "revision": revision}
		value := rid09PrimaryRow{}
		for name, item := range fields {
			encoded, err := json.Marshal(item)
			require.NoError(t, err)
			value[name] = encoded
		}
		return value
	}
	before := []rid09PrimaryRow{row("scope:tenant", "42", 5), row("*", "18", 3)}
	expected := map[string]bool{"scope:tenant": true}
	require.True(t, rid03EpochTransitionValid(before, []rid09PrimaryRow{before[1], row("scope:tenant", "42", 9)}, "key", expected))
	for _, rejected := range [][]rid09PrimaryRow{
		before,
		{before[1], row("scope:tenant", "42", 4)},
		{before[1], row("scope:tenant", "43", 9)},
		{row("*", "18", 4), row("scope:tenant", "42", 9)},
		{before[1], row("scope:other", "42", 9)},
		{before[1], before[1]},
	} {
		require.False(t, rid03EpochTransitionValid(before, rejected, "key", expected))
	}
	const objectKey = `object:["iam.accessBinding", "new-binding"]`
	created := []rid09PrimaryRow{before[1], row("scope:tenant", "42", 9), row(objectKey, "59", 4)}
	expected[objectKey] = true
	require.True(t, rid03EpochTransitionWithNewKeyValid(before, created, "key", expected, objectKey))
	require.False(t, rid03EpochTransitionValid(before, created, "key", expected))
	for _, rejected := range [][]rid09PrimaryRow{
		created[:2],
		{created[0], created[1], row(objectKey, "59", 0)},
		{created[0], created[1], row(objectKey, "unexpected", 4)},
		{created[0], created[1], row(objectKey, "059", 4)},
		{created[0], created[1], row(`object:["iam.accessBinding", "other"]`, "59", 4)},
		{created[0], created[1], created[2], created[2]},
		{row("*", "18", 4), created[1], created[2]},
		{created[0], row("scope:tenant", "43", 9), created[2]},
	} {
		require.False(t, rid03EpochTransitionWithNewKeyValid(before, rejected, "key", expected, objectKey))
	}
}

func TestRID03EpochKeysFromClosedGrantPolicy(t *testing.T) {
	const objectKey = `object:["iam.accessBinding", "new-binding"]`
	p := rid03DeltaPolicy{
		NewID: "new-binding", Path: "/iam/v1/accessBindings", Account: "tenant", Role: "pull",
		SubjectType: "service_account", SubjectID: "grantee", GlobalBindingEpoch: true,
		Members: map[rid03Member]bool{
			{Binding: "owner-binding", Type: "iam.accessBinding", ID: "new-binding"}: true,
		},
		DirectTuples: map[rid03Tuple]bool{
			{Subject: "user:owner", Type: "iam_access_binding", ID: "new-binding"}:     true,
			{Subject: "user:reader", Type: "registry_registry", ID: "target"}:          true,
			{Subject: "account:tenant", Type: "iam_access_binding", ID: "new-binding"}: true,
		},
	}
	policy, binding, added := p.epochKeys()
	require.Equal(t, map[string]bool{
		"scope:tenant": true, "scope:account:tenant": true, "carriers:role:pull": true,
		"service_account:grantee": true, "user:reader": true, objectKey: true,
	}, policy)
	require.Equal(t, map[string]bool{"tenant": true, "": true}, binding)
	require.Equal(t, objectKey, added)

	p.Path, p.GDDelegate, p.Creator = "/iam/v1/grantDelegations", "delegate", "creator"
	policy, binding, added = p.epochKeys()
	require.Equal(t, map[string]bool{"scope:tenant": true, "service_account:delegate": true, "service_account:creator": true}, policy)
	require.Equal(t, map[string]bool{"tenant": true}, binding)
	require.Empty(t, added)

	p.Path, p.SubjectType, p.SubjectID = "/iam/v1/accessBindings", "system_class", "anonymous"
	policy, binding, added = p.epochKeys()
	require.Equal(t, map[string]bool{
		"scope:tenant": true, "scope:account:tenant": true, "carriers:role:pull": true, "*": true,
		"system_class:anonymous": true, "user:reader": true, objectKey: true,
	}, policy)
	require.Equal(t, map[string]bool{"tenant": true, "": true}, binding)
	require.Equal(t, objectKey, added)
}
