// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/PRO-Robotech/kaname/internal/testsupport/publicreadfixture"
	"github.com/stretchr/testify/require"
)

func TestMigratorDeliveryContract(t *testing.T) {
	clearAddressEnv(t)
	// This DSN names a host but fails pgx parsing before any connection. The
	// rejected deliveries must surface their own error before this boundary.
	const dsn = "host=127.0.0.1 port=not-a-port"
	t.Setenv("DELIVERY_TEST_EXECUTOR_DSN", dsn)
	t.Setenv("KANAME_MANIFESTS__DIR", filepath.Join(t.TempDir(), "unused-config-dir"))

	readNumbered := func(name string) []byte {
		t.Helper()
		raw, err := publicreadfixture.Read(name)
		require.NoError(t, err)
		numbered, err := publicreadfixture.WithRevision(raw, 1)
		require.NoError(t, err)
		return numbered
	}
	current := readNumbered(publicreadfixture.NewEditionFile)
	prior := readNumbered(publicreadfixture.PriorEditionFile)
	unnumbered, err := publicreadfixture.WithoutRevision(current)
	require.NoError(t, err)

	for _, tc := range []struct {
		name, config, env, want string
		document                []byte
	}{
		{name: "current", config: "manifests:\n  contract: current\n", document: current},
		{name: "legacy without revision", config: "{}\n", document: unnumbered},
		{name: "legacy registry", config: "{}\n", document: prior},
		{name: "missing revision in last file", config: "manifests:\n  contract: current\n", document: unnumbered,
			want: "manifest: revision is required"},
		{name: "env overrides file", config: "manifests:\n  contract: unknown\n", env: "current", document: unnumbered,
			want: "manifest: revision is required"},
		{name: "prior registry block", config: "{}\n", env: "current", document: prior,
			want: "registry_registry"},
		{name: "unknown contract in file", config: "manifests:\n  contract: unknown\n", document: current,
			want: "manifests.contract"},
		{name: "unknown contract in env", config: "manifests:\n  contract: current\n", env: "unknown", document: current,
			want: "manifests.contract"},
		{name: "unreadable configuration", config: "manifests: [\n", document: current, want: "read config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configFile := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(configFile, []byte(tc.config), 0o600))
			t.Setenv("KANAME_CONFIG_PATH", configFile)
			t.Setenv("KANAME_MANIFESTS__CONTRACT", tc.env)
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "01-vpc.yaml"), []byte("apiVersion: iam/v1\nmodule: vpc\nrevision: 1\n"), 0o600))
			const last = "99-registry.yaml"
			require.NoError(t, os.WriteFile(filepath.Join(dir, last), tc.document, 0o600))

			for _, cmd := range []struct {
				name, databaseError string
				options             []string
			}{
				{"issue-initial-access-label-apply", "invalid port", []string{
					"--account", "godjee", "--definition", "00000000-0000-4000-8000-000000000001", "--expected-revision", "1",
				}},
				{"bootstrap", "invalid port", []string{"--runtime-role", "runtime"}},
				{"bootstrap-publication", "invalid port", nil},
				{"enroll-credential-writers", "не удалось разобрать DSN владельца миграций", []string{
					"--gen1", "--runtime-role", "runtime", "--executor-role", "executor", "--executor-dsn-from-env", "DELIVERY_TEST_EXECUTOR_DSN",
				}},
				{stageModuleSeedAction, "не удалось разобрать DSN владельца миграций", []string{"--gen1"}},
				{applyModuleRolesAction, "не удалось разобрать DSN владельца миграций", []string{"--gen1"}},
			} {
				t.Run(cmd.name, func(t *testing.T) {
					args := append([]string{"authority-bundle", cmd.name, "--dsn", dsn, "--manifest-dir", dir}, cmd.options...)
					out, _, err := runCommandFS(t, fstest.MapFS{}, args, nil)
					require.Empty(t, out)
					if tc.want == "" {
						require.ErrorContains(t, err, cmd.databaseError)
						return
					}
					require.ErrorContains(t, err, tc.want)
					if tc.want == "manifest: revision is required" || tc.want == "registry_registry" {
						require.ErrorContains(t, err, last)
					}
				})
			}
		})
	}
}
