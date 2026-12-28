// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestOperationBootstrapOriginMatchesInstalledCheck(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "migrations",
		"20261228044326_operation_execution.sql"))
	if err != nil {
		t.Fatal(err)
	}
	const (
		name   = "_operation_bootstrap_origin_v1()"
		before = "CREATE FUNCTION pg_temp." + name
		after  = "CREATE FUNCTION kaname_reconcile." + name
		end    = "$bootstrap_origin$;"
	)
	_, early, foundEarly := strings.Cut(checkProvisionedOrigin, before)
	_, rest, foundInstalled := strings.Cut(string(source), after)
	body, _, ended := strings.Cut(rest, end)
	if !foundEarly || !foundInstalled || !ended || strings.Count(string(source), after) != 1 ||
		strings.TrimSpace(early) != strings.TrimSpace(body+end) {
		t.Fatal("the pre-migration check and the installed database origin check disagree")
	}
}

func TestReadOperationManifestFile(t *testing.T) {
	const release = "1\n20261228044118\n20261228044326\n20261229080000\n"
	for _, tc := range []struct {
		name    string
		content string
		want    []int64
	}{
		{name: "release", content: release, want: []int64{1, 20261228044118, operationMigrationVersion, 20261229080000}},
		{name: "empty"},
		{name: "no final newline", content: "1\n20261228044326"},
		{name: "empty line", content: release + "\n"},
		{name: "leading zero", content: "0001\n" + release},
		{name: "signed number", content: "+1\n20261228044326\n"},
		{name: "version zero", content: "0\n" + release},
		{name: "duplicate", content: release + "20261229080000\n"},
		{name: "out of order", content: release + "20261228050000\n"},
		{name: "missing operation migration", content: "1\n20261229080000\n"},
		{name: "overflow", content: release + "9223372036854775808\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), operationManifestName)
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := readOperationManifestFile(path)
			if (err != nil) != (tc.want == nil) || !slices.Equal(got, tc.want) {
				t.Fatalf("versions = %v, error = %v, want %v", got, err, tc.want)
			}
		})
	}
}

func TestReadOperationManifestFileAbsentOrUnreadable(t *testing.T) {
	dir := t.TempDir()
	if versions, err := readOperationManifestFile(filepath.Join(dir, operationManifestName)); versions != nil || err != nil {
		t.Fatalf("missing marker gave %v, %v", versions, err)
	}
	if versions, err := readOperationManifestFile(dir); versions != nil || err == nil {
		t.Fatalf("unreadable marker gave %v, %v", versions, err)
	}
}

func TestMatchingOperationHistory(t *testing.T) {
	release := []int64{1, 20261228044118, operationMigrationVersion, 20261229080000}
	for _, tc := range []struct {
		name    string
		history []int64
		want    bool
	}{
		{name: "empty prefix", want: true},
		{name: "prefix", history: release[:3], want: true},
		{name: "complete release", history: release, want: true},
		{name: "missing migration", history: []int64{1, operationMigrationVersion}},
		{name: "foreign migration", history: []int64{1, 20261228044119}},
		{name: "wrong order", history: []int64{1, operationMigrationVersion, 20261228044118}},
		{name: "extra migration", history: []int64{1, 20261228044118, operationMigrationVersion, 20261229080000, 20261229090000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchingOperationHistory(tc.history, release); got != tc.want {
				t.Fatalf("matchingOperationHistory(%v, %v) = %t, want %t", tc.history, release, got, tc.want)
			}
		})
	}
}
