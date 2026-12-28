// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build operator_managed_up_pg

package main

import (
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/PRO-Robotech/corelib/migratorcli"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

func TestManagedUpRealLauncherPostgreSQL(t *testing.T) {
	dsn := startManagedUpPostgreSQL(t)
	root, binary, marker := buildManagedUpLauncherTestFixture(t)
	runManagedUpLauncherTest(t, root, binary, marker, dsn, "TestManagedUpWithRealMigrator")
	runManagedUpLauncherTest(t, root, binary, marker, dsn, "TestManagedUpProvisionedOperationBootstrap")
}

func TestManagedUpRealLauncherAfterPostmasterRestart(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	container, err := postgres.Run(t.Context(), "postgres:16",
		postgres.WithDatabase("managed_up_admin"),
		postgres.WithUsername("managed_up_tester"),
		postgres.WithPassword("managed_up_fixture"),
		postgres.BasicWaitStrategies(),
		testcontainers.WithCmd("postgres", "-c", "fsync=on"),
	)
	testcontainers.CleanupContainer(t, container)
	require.NoError(t, err)
	root, binary, marker := buildManagedUpLauncherTestFixture(t)
	dsn, err := container.ConnectionString(t.Context(), "sslmode=disable")
	require.NoError(t, err)
	t.Setenv("KANAME_MANAGED_UP_TEST_RESTART_DIR", t.TempDir())
	t.Setenv("KANAME_MANAGED_UP_TEST_RESTART_PHASE", "before")
	runManagedUpLauncherTest(t, root, binary, marker, dsn, "TestManagedUpAfterPostmasterRestart")

	timeout := 10 * time.Second
	require.NoError(t, container.Stop(t.Context(), &timeout))
	require.NoError(t, container.Start(t.Context()))
	dsn, err = container.ConnectionString(t.Context(), "sslmode=disable")
	require.NoError(t, err)
	t.Setenv("KANAME_MANAGED_UP_TEST_RESTART_PHASE", "after")
	runManagedUpLauncherTest(t, root, binary, marker, dsn, "TestManagedUpAfterPostmasterRestart")
}

func buildManagedUpLauncherTestFixture(t *testing.T) (string, string, string) {
	t.Helper()
	clearAddressEnv(t)
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	binary := filepath.Join(t.TempDir(), "kaname-migrator")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "./cmd/migrator")
	build.Dir = root
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the fixture migrator: %v\n%s", err, output)
	}
	require.NoError(t, migratorcli.SetupGoose(migrations.FS, migratorcli.SpecPostgres))
	versions, err := goose.CollectMigrations(defaultMigrationsDir, 0, math.MaxInt64)
	require.NoError(t, err)
	var manifest strings.Builder
	for _, migration := range versions {
		fmt.Fprintln(&manifest, migration.Version)
	}
	markerDir := t.TempDir()
	for name, contents := range map[string]string{
		"delivery-protocol-v1":   "1\n",
		"response-review-v1":     "1\n",
		"operation-execution-v1": manifest.String(),
	} {
		require.NoError(t, os.WriteFile(filepath.Join(markerDir, name), []byte(contents), 0600))
	}

	return root, binary, filepath.Join(markerDir, "delivery-protocol-v1")
}

func runManagedUpLauncherTest(t *testing.T, root, binary, marker, dsn, test string) {
	t.Helper()
	name := test
	if test == "TestManagedUpAfterPostmasterRestart" {
		name += "_" + os.Getenv("KANAME_MANAGED_UP_TEST_RESTART_PHASE")
	}
	if !t.Run(name, func(t *testing.T) {
		exerciseManagedUpLauncher(t, root, binary, marker, dsn, test)
	}) {
		t.FailNow()
	}
}

func exerciseManagedUpLauncher(t *testing.T, root, binary, marker, dsn, test string) {
	t.Helper()
	operator := exec.CommandContext(t.Context(), "go", "test", "-tags=operator_managed_up_pg", "./cmd/kaname-launch",
		"-run", "^"+test+"$", "-count=1", "-timeout=100s", "-v")
	operator.Dir = filepath.Join(root, "operator")
	operator.Env = append(os.Environ(), "KANAME_MANAGED_UP_TEST_DSN="+dsn, "KANAME_MANAGED_UP_TEST_EXECUTABLE="+binary,
		"KANAME_MANAGED_UP_TEST_MARKER="+marker)
	output, err := operator.CombinedOutput()
	// An empty -run selection or a skipped fixture also exits successfully.
	// Keep subprocess details (including the fixture environment) off CI logs.
	if err != nil {
		// A file and line number identify the failed assertion without
		// forwarding the subprocess error, data, or connection settings.
		positions := regexp.MustCompile(`(?m)^\s+([a-z][a-z0-9_]*_test\.go:[0-9]{1,6}):`).FindAllSubmatch(output, 8)
		for _, position := range positions {
			t.Logf("launcher test assertion at %s", position[1])
		}
		t.Fatalf("exercise %s with the real migrator: %v", test, err)
	}
	log := string(output)
	if strings.Contains(log, "--- SKIP:") || strings.Count(log, "\n--- PASS: "+test+" (") != 1 {
		t.Fatalf("%s did not complete exactly once without skips", test)
	}
}
