// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestDatabaseURLRejectsBlankUsername(t *testing.T) {
	directory := t.TempDir()
	for name, value := range map[string]string{"username": " \n", "password": "password"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("KANAME_PG_HOST", "database.example")
	t.Setenv("KANAME_PG_PORT", "5432")
	t.Setenv("KANAME_PG_DATABASE", "Kaname-CI.v2")
	t.Setenv("KANAME_PG_ROOT_CA", "/etc/database/ca.crt")
	if _, err := databaseURL(directory); err == nil {
		t.Fatal("blank mounted PostgreSQL username was replaced with a default login")
	}
}

func TestDatabaseURLPreservesCustomNamesAndRequiresVerifiedTLS(t *testing.T) {
	directory := t.TempDir()
	const (
		username = "Kaname Runtime@CI"
		password = " a:/?#% password\n"
		database = "Kaname-CI.v2"
		caFile   = "/etc/database/ca cert.crt"
	)
	for name, value := range map[string]string{"username": username, "password": password} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("KANAME_PG_HOST", "database.example")
	t.Setenv("KANAME_PG_PORT", "5432")
	t.Setenv("KANAME_PG_DATABASE", database)
	t.Setenv("KANAME_PG_ROOT_CA", caFile)
	dsn, err := databaseURL(directory)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("invalid PostgreSQL connection URL")
	}
	decodedPassword, _ := connection.User.Password()
	if connection.User.Username() != username || decodedPassword != password || connection.Path != "/"+database {
		t.Fatal("PostgreSQL connection URL changed the supplied identity, password, or database")
	}
	if parameters := connection.Query(); parameters.Get("sslmode") != "verify-full" || parameters.Get("sslrootcert") != caFile {
		t.Fatal("PostgreSQL connection URL must request full verification with the supplied CA")
	}
}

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
