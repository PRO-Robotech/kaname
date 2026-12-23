// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestAuthorityNeedsActivation(t *testing.T) {
	for _, test := range []struct {
		phase string
		want  bool
		valid bool
	}{
		{"prepared", true, true},
		{"active", false, true},
		{"uninitialized", false, false},
		{"transition", false, false},
		{"", false, false},
	} {
		t.Run(test.phase, func(t *testing.T) {
			got, err := authorityNeedsActivation(test.phase)
			if got != test.want || (err == nil) != test.valid {
				t.Fatalf("activation = %v, error = %v", got, err)
			}
		})
	}
}

func TestAuthorityCommandPassesCredentialsOnlyInEnvironment(t *testing.T) {
	t.Setenv("MIGRATOR_DSN", "stale-owner")
	t.Setenv(authorityExecutorDSNEnv, "stale-executor")
	const ownerDSN = "postgres://migration:owner-password@db/kaname"
	const executorDSN = "postgres://executor:executor-password@db/kaname"

	command := migratorCommand(t.Context(), ownerDSN, executorDSN, "authority-bundle", "enroll-module-seed",
		"--executor-dsn-from-env", authorityExecutorDSNEnv)
	want := []string{migratorPath, "authority-bundle", "enroll-module-seed", "--executor-dsn-from-env", authorityExecutorDSNEnv}
	if !slices.Equal(command.Args, want) {
		t.Fatal("authority command arguments included unexpected data")
	}
	for key, value := range map[string]string{"MIGRATOR_DSN": ownerDSN, authorityExecutorDSNEnv: executorDSN} {
		values := command.Environ()
		if !slices.Contains(values, key+"="+value) || slices.ContainsFunc(values, func(entry string) bool {
			return strings.HasPrefix(entry, key+"=stale-")
		}) {
			t.Fatalf("authority command did not bind %s to the requested value", key)
		}
	}
}

func TestInvalidAuthorityVerifierFailsBeforeConnecting(t *testing.T) {
	t.Setenv(bootstrapVerifierSHAEnv, strings.Repeat("E", 64))
	err := prepareAuthority(t.Context(), "owner", "executor", "user", "writer")
	if err == nil || !strings.Contains(err.Error(), "bootstrap verifier digest") {
		t.Fatalf("expected invalid verifier error, got %v", err)
	}
}
