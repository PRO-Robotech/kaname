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
	"strings"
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
		{"external", "", databaseEvidence{User: " runtime account ", HasSchema: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directory := t.TempDir()
			roleFile := filepath.Join(directory, "runtime-role")
			privateFile := roleFile + runtimeCheckFileSuffix
			logFile := filepath.Join(directory, "termination-log")
			if err := os.WriteFile(roleFile, []byte("previous-role"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(privateFile, []byte("previous evidence"), 0644); err != nil {
				t.Fatal(err)
			}
			tc.evidence.Target = testRuntimeDatabaseTarget()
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
			check, err := readRuntimeCheck(roleFile)
			if err != nil || check != tc.evidence {
				t.Fatalf("private runtime evidence changed in transit: %v", err)
			}
			privateInfo, err := os.Stat(privateFile)
			if err != nil {
				t.Fatal(err)
			}
			if mode := privateInfo.Mode().Perm(); mode != 0600 {
				t.Fatalf("private runtime evidence file mode = %o, want 0600", mode)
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
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			if len(fields) != 2 {
				t.Fatal("public termination evidence must only contain user and hasSchema")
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
			for _, file := range []string{roleFile, roleFile + runtimeCheckFileSuffix, logFile} {
				if _, err := os.Stat(file); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("a failed PostgreSQL role check published %s: %v", file, err)
				}
			}
		})
	}
}

func TestRuntimeCheckRequiresPrimaryAndLoginEvidence(t *testing.T) {
	roleFile := filepath.Join(t.TempDir(), "runtime-role")
	logFile := filepath.Join(filepath.Dir(roleFile), "termination-log")
	evidence := databaseEvidence{User: "runtime account"}
	if err := writeRuntimeCheckEvidence("", evidence, roleFile, logFile); err == nil {
		t.Fatal("published a runtime check without a target")
	}
	for _, file := range []string{roleFile, roleFile + runtimeCheckFileSuffix, logFile} {
		if _, err := os.Stat(file); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("incomplete runtime check published %s: %v", file, err)
		}
	}
	if err := os.WriteFile(roleFile, []byte(evidence.User), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRuntimeCheck(roleFile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected missing private evidence error, got %v", err)
	}
	target := testRuntimeDatabaseTarget()
	target.RoleOID = 0
	record, err := json.Marshal(runtimeCheckRecord{User: evidence.User, Target: target})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(roleFile+runtimeCheckFileSuffix, record, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRuntimeCheck(roleFile); err == nil {
		t.Fatal("accepted an unproved runtime login")
	}
}

func TestRuntimeCheckRejectsSubstitutedRoleName(t *testing.T) {
	roleFile := filepath.Join(t.TempDir(), "runtime-role")
	logFile := filepath.Join(filepath.Dir(roleFile), "termination-log")
	evidence := databaseEvidence{User: " runtime account ", Target: testRuntimeDatabaseTarget()}
	if err := writeRuntimeCheckEvidence("", evidence, roleFile, logFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(roleFile, []byte(strings.TrimSpace(evidence.User)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRuntimeCheck(roleFile); err == nil {
		t.Fatal("accepted a modified runtime login name")
	}
}

func TestDatabaseTargetRequiresSamePrimary(t *testing.T) {
	target := testRuntimeDatabaseTarget()
	otherRole := target
	otherRole.RoleOID++
	if !target.samePrimary(otherRole) {
		t.Fatal("different logins on the same primary do not match")
	}
	for _, test := range []struct {
		name   string
		change func(*databaseTarget)
	}{
		{"other database", func(t *databaseTarget) { t.DatabaseOID++ }},
		{"other postmaster", func(t *databaseTarget) { t.PostmasterMicros++ }},
		{"other host", func(t *databaseTarget) { t.Host = "192.0.2.22" }},
		{"other port", func(t *databaseTarget) { t.Port++ }},
		{"missing database", func(t *databaseTarget) { t.DatabaseOID = 0 }},
		{"missing postmaster", func(t *databaseTarget) { t.PostmasterMicros = 0 }},
		{"missing host", func(t *databaseTarget) { t.Host = "" }},
		{"missing port", func(t *databaseTarget) { t.Port = 0 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			other := target
			test.change(&other)
			if target.samePrimary(other) || other.samePrimary(target) {
				t.Fatal("accepted different or incomplete primary evidence")
			}
			if !other.hasPrimaryIdentity() && other.samePrimary(other) {
				t.Fatal("accepted two copies of incomplete primary evidence")
			}
		})
	}
}

func testRuntimeDatabaseTarget() databaseTarget {
	return databaseTarget{
		DatabaseOID: 16384, RoleOID: 16385, PostmasterMicros: 1800000000000000,
		Host: "192.0.2.11", Port: 5432,
	}
}
