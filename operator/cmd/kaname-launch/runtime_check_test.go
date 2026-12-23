// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestRuntimeCheckWritesPlainRoleAndTerminationEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, expected string
		evidence       databaseEvidence
	}{
		{"CNPG", "kaname_runtime", databaseEvidence{User: "kaname_runtime"}},
		{"external", "", databaseEvidence{User: "runtime account", HasSchema: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directory := t.TempDir()
			roleFile := filepath.Join(directory, "runtime-role")
			logFile := filepath.Join(directory, "termination-log")
			if err := os.WriteFile(roleFile, []byte("previous-role"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := writeRuntimeCheckEvidence(tc.expected, tc.evidence, roleFile, logFile); err != nil {
				t.Fatal(err)
			}
			role, err := readRuntimeRole(roleFile)
			if err != nil || role != tc.evidence.User {
				t.Fatalf("expected the checked role name, got %q, %v", role, err)
			}
			info, err := os.Stat(roleFile)
			if err != nil {
				t.Fatal(err)
			}
			if mode := info.Mode().Perm(); mode != 0600 {
				t.Fatalf("role file mode = %o, want 0600", mode)
			}
			data, err := os.ReadFile(logFile)
			if err != nil {
				t.Fatal(err)
			}
			var observed struct {
				User      string `json:"user"`
				HasSchema *bool  `json:"hasSchema"`
			}
			if err := json.Unmarshal(data, &observed); err != nil {
				t.Fatal(err)
			}
			if observed.User != tc.evidence.User || observed.HasSchema == nil || *observed.HasSchema != tc.evidence.HasSchema {
				t.Fatalf("expected complete termination evidence, got %s", data)
			}
		})
	}
}

func TestRuntimeCheckRejectsEmptyAndUnexpectedRoles(t *testing.T) {
	for _, tc := range []struct {
		name, expected, actual string
	}{
		{"empty external", "", ""},
		{"blank CNPG", "kaname_runtime", "  "},
		{"different CNPG", "kaname_runtime", "KANAME_RUNTIME"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directory := t.TempDir()
			roleFile := filepath.Join(directory, "runtime-role")
			logFile := filepath.Join(directory, "termination-log")
			err := writeRuntimeCheckEvidence(tc.expected, databaseEvidence{User: tc.actual}, roleFile, logFile)
			if err == nil {
				t.Fatal("unverified PostgreSQL role accepted")
			}
			for _, file := range []string{roleFile, logFile} {
				if _, err := os.Stat(file); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("a failed PostgreSQL role check published %s: %v", file, err)
				}
			}
		})
	}
}
