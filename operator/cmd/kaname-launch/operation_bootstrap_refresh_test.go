// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
)

const (
	testCreationID      = "3263e485-555f-4ffb-94b1-d9892275dfe2"
	otherTestCreationID = "f5bc6811-39f3-47d5-8368-926c52b32d4c"
)

func TestOperationBootstrapTiesRuntimeRefreshToTheSameDatabaseAndRelease(t *testing.T) {
	t.Setenv("KANAME_INSTALLATION_UID", "installation")
	t.Setenv("KANAME_INITIALIZER_REVISION", "release")
	t.Setenv("KANAME_INITIALIZER_CNPG", "true")
	t.Setenv(initialization.CreationIDEnv, testCreationID)
	versions := []int64{1, operationMigrationVersion}
	target := databaseTarget{DatabaseOID: 10000, PostmasterMicros: 20000, Host: "192.0.2.1", Port: 5432}
	owner := databaseEvidence{User: "owner", Target: target}
	runtime := databaseEvidence{User: "runtime", Target: target}
	writer := databaseEvidence{User: "writer", Target: target}
	owner.Target.RoleOID, runtime.Target.RoleOID, writer.Target.RoleOID = 10, 11, 12

	fresh, err := newOperationBootstrap(owner, runtime, writer, versions)
	if err != nil || fresh.provisioningID != testCreationID || fresh.revision == "" || fresh.runtimeCheckStale {
		t.Fatalf("current runtime evidence did not prove the release: %v", err)
	}
	for _, tc := range []struct {
		name            string
		updateRuntime   func(*databaseTarget)
		matchesRevision bool
		wantsRefresh    bool
	}{
		{"promoted standby", func(target *databaseTarget) { target.Host = "192.0.2.2" }, true, true},
		{"restarted postmaster", func(target *databaseTarget) { target.PostmasterMicros-- }, true, true},
		{"new runtime role", func(target *databaseTarget) { target.RoleOID++ }, false, false},
		{"new database", func(target *databaseTarget) { target.DatabaseOID++; target.PostmasterMicros-- }, false, false},
		{"different server port", func(target *databaseTarget) { target.Port++ }, false, false},
		{"incomplete record", func(target *databaseTarget) { target.Host = "" }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			evidence := runtime
			tc.updateRuntime(&evidence.Target)
			bootstrap, err := newOperationBootstrap(owner, evidence, writer, versions)
			if err != nil || (bootstrap.revision == fresh.revision) != tc.matchesRevision ||
				bootstrap.runtimeCheckStale != tc.wantsRefresh {
				t.Fatalf("unexpected runtime evidence decision: %v", err)
			}
		})
	}
	t.Run("the two live checks disagree", func(t *testing.T) {
		oldWriter := writer
		oldWriter.Target.Host = "192.0.2.2"
		if _, err := newOperationBootstrap(owner, runtime, oldWriter, versions); err == nil {
			t.Fatal("the migration and role-writer checks must agree before touching the proof")
		}
	})
	t.Run("external provider", func(t *testing.T) {
		t.Setenv("KANAME_INITIALIZER_CNPG", "")
		current, err := newOperationBootstrap(owner, runtime, writer, versions)
		if err != nil || current.provisioningID != "" {
			t.Fatalf("external database accepted a CNPG creation ID: %v", err)
		}
		stale := runtime
		stale.Target.Host = "192.0.2.2"
		bootstrap, err := newOperationBootstrap(owner, stale, writer, versions)
		if err != nil || bootstrap.revision != "" || bootstrap.runtimeCheckStale {
			t.Fatalf("external database requested a CNPG evidence refresh: %v", err)
		}
	})
	for _, tc := range []struct {
		name, input, want string
	}{
		{name: "missing creation ID"},
		{name: "invalid creation ID", input: "invalid"},
		{name: "non-v4 creation ID", input: "3263e485-555f-1ffb-94b1-d9892275dfe2"},
		{name: "other creation ID", input: otherTestCreationID, want: otherTestCreationID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(initialization.CreationIDEnv, tc.input)
			bootstrap, err := newOperationBootstrap(owner, runtime, writer, versions)
			if err != nil || bootstrap.provisioningID != tc.want || bootstrap.revision == fresh.revision {
				t.Fatalf("unexpected creation proof or unchanged continuation revision: %v", err)
			}
		})
	}
}

func TestRuntimeCheckRefreshIdentityDistinguishesSuccessivePrimaryChanges(t *testing.T) {
	a := databaseTarget{DatabaseOID: 10000, RoleOID: 10, PostmasterMicros: 20000, Host: "192.0.2.1", Port: 5432}
	b, c, restartedB := a, a, a
	b.Host, c.Host, restartedB.Host = "192.0.2.2", "192.0.2.3", "192.0.2.2"
	restartedB.PostmasterMicros++
	id := func(from, to databaseTarget) string {
		b := operationBootstrap{
			runtime: databaseEvidence{Target: from}, owner: databaseEvidence{Target: to},
			origin: "fresh-database", revision: "same-release",
		}
		failure := &initialization.RuntimeCheckStale{ID: b.runtimeCheckRefreshID()}
		got := initialization.RuntimeCheckRefreshID(failure.TerminationMessage())
		if got == "" || got != failure.ID {
			t.Fatal("the launcher and operator disagree on the primary transition identity")
		}
		return got
	}
	first := id(a, b)
	if first != id(a, b) {
		t.Fatal("a retry reported a different identity for the same primary change")
	}
	for _, next := range []string{id(b, c), id(b, restartedB), id(b, a), id(a, restartedB)} {
		if next == first {
			t.Fatal("a new primary change or restart reused a handled identity")
		}
	}
}

func TestUnprovisionedRuntimeRefreshRequiresSameClusterRestart(t *testing.T) {
	t.Setenv("KANAME_INSTALLATION_UID", "installation")
	t.Setenv("KANAME_INITIALIZER_REVISION", "release")
	t.Setenv("KANAME_INITIALIZER_CNPG", "true")
	t.Setenv(initialization.CreationIDEnv, "")
	current := databaseTarget{DatabaseOID: 10000, PostmasterMicros: 20000, Host: "192.0.2.1", Port: 5432}
	continuity := databaseContinuity{SystemID: 123456, Timeline: "00000001"}
	versions := []int64{1, operationMigrationVersion}
	for _, tc := range []struct {
		name   string
		change func(runtime, owner, writer *databaseEvidence)
		want   bool
	}{
		{"postmaster restarted", func(_, _, _ *databaseEvidence) {}, true},
		{"old runtime check could not identify the cluster", func(runtime, _, _ *databaseEvidence) {
			runtime.Continuity.SystemID = 0
		}, false},
		{"new physical cluster", func(runtime, _, _ *databaseEvidence) {
			runtime.Continuity.SystemID++
		}, false},
		{"new timeline", func(runtime, _, _ *databaseEvidence) {
			runtime.Continuity.Timeline = "00000002"
		}, false},
		{"other instance on the same timeline", func(runtime, _, _ *databaseEvidence) {
			runtime.Target.Host = "192.0.2.2"
		}, false},
		{"postmaster time moved backward", func(runtime, _, _ *databaseEvidence) {
			runtime.Target.PostmasterMicros = current.PostmasterMicros + 1
		}, false},
		{"bootstrap schema disappeared", func(runtime, _, _ *databaseEvidence) {
			runtime.Continuity.HasBootstrap = true
		}, false},
		{"no previous application schema", func(runtime, _, _ *databaseEvidence) {
			runtime.HasSchema = false
		}, false},
		{"writer observed a different cluster", func(_, _, writer *databaseEvidence) {
			writer.Continuity.SystemID++
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime := databaseEvidence{User: "runtime", HasSchema: true, Target: current, Continuity: continuity}
			owner := databaseEvidence{User: "owner", HasSchema: true, Target: current, Continuity: continuity}
			writer := databaseEvidence{User: "writer", HasSchema: true, Target: current, Continuity: continuity}
			runtime.Target.PostmasterMicros--
			owner.Target.RoleOID, runtime.Target.RoleOID, writer.Target.RoleOID = 10, 11, 12
			tc.change(&runtime, &owner, &writer)
			b, err := newOperationBootstrap(owner, runtime, writer, versions)
			if err != nil || (b.runtimeCheckStale && b.canRefreshUnprovisionedRestart()) != tc.want {
				t.Fatalf("unexpected runtime check refresh decision: %v", err)
			}
		})
	}
}
