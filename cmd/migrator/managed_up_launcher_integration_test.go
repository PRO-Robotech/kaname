// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build operator_managed_up_pg

package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	tcnetwork "github.com/testcontainers/testcontainers-go/network"

	"github.com/PRO-Robotech/corelib/migratorcli"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

func TestManagedUpRealLauncherPostgreSQL(t *testing.T) {
	dsn := startManagedUpPostgreSQL(t)
	root, binary, marker := buildManagedUpLauncherTestFixture(t)
	runManagedUpLauncherTest(t, root, binary, marker, dsn, "TestManagedUpWithRealMigrator")
	runManagedUpLauncherTest(t, root, binary, marker, dsn, "TestManagedUpProvisionedOperationBootstrap")
	runManagedUpLauncherTest(t, root, binary, marker, dsn, "TestManagedUpProvisionedOperationBootstrapTail")
	runManagedUpLauncherTest(t, root, binary, marker, dsn, "TestManagedUpProvisionedOperationBootstrapTailFrom210")
	runManagedUpLauncherTest(t, root, binary, marker, dsn, "TestManagedUpProvisionedOperationBootstrapTailFrom211")
}

func TestManagedUpRealLauncherAfterPostmasterRestart(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	// A clean postmaster restart of an unprovisioned database must retain the
	// server address. Other fixtures on the shared bridge may claim the
	// released address while the container is stopped.
	restartNetwork, err := tcnetwork.New(t.Context())
	require.NoError(t, err)
	testcontainers.CleanupNetwork(t, restartNetwork)
	container, err := postgres.Run(t.Context(), "postgres:16",
		tcnetwork.WithNetwork(nil, restartNetwork),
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
	operatorDir := filepath.Join(root, "operator")
	env := append(os.Environ(), "KANAME_MANAGED_UP_TEST_DSN="+dsn, "KANAME_MANAGED_UP_TEST_EXECUTABLE="+binary,
		"KANAME_MANAGED_UP_TEST_MARKER="+marker)
	args := []string{"test"}
	switch test {
	case "TestManagedUpProvisionedOperationBootstrapTail", "TestManagedUpProvisionedOperationBootstrapTailFrom210",
		"TestManagedUpProvisionedOperationBootstrapTailFrom211", "TestManagedUpProvisionedFullAuthority":
		terminationLog := filepath.Join(t.TempDir(), "termination-log")
		overlay := managedUpLauncherPathOverlay(t, operatorDir, binary, marker, terminationLog)
		args = append(args, "-overlay", overlay)
		env = append(env, "KANAME_MANAGED_UP_TEST_TERMINATION_LOG="+terminationLog)
	}
	limit := "-timeout=100s"
	if test == "TestManagedUpProvisionedFullAuthority" {
		// Two separate installs of all migrations, plus concurrent
		// replacements, within the existing operation recovery step.
		limit = "-timeout=180s"
	}
	args = append(args, "-tags=operator_managed_up_pg", "./cmd/kaname-launch", "-run", "^"+test+"$", "-count=1", limit, "-v")
	operator := exec.CommandContext(t.Context(), "go", args...)
	operator.Dir, operator.Env = operatorDir, env
	output, err := operator.CombinedOutput()
	// An empty -run selection or a skipped fixture also exits successfully.
	// Keep subprocess details (including the fixture environment) off CI logs.
	if err != nil {
		// testing renders the 100-second limit as 1m40s. The alarm frame
		// identifies a timeout raised by the nested test process.
		if test == "TestManagedUpProvisionedOperationBootstrapTailFrom210" &&
			regexp.MustCompile(`(?ms)^panic: test timed out after 1m40s\n.*^testing\.\(\*M\)\.startAlarm\.func1\(\)\n`).Match(output) {
			t.Log("launcher test timed out after 100s")
		}
		// A file and line number identify the failed assertion without
		// forwarding the subprocess error, data, or connection settings.
		positions := regexp.MustCompile(`(?m)^\s+([a-z][a-z0-9_]*_test\.go:[0-9]{1,6}):`).FindAllSubmatch(output, 8)
		for _, position := range positions {
			t.Logf("launcher test assertion at %s", position[1])
		}
		counters := regexp.MustCompile(`(?m)^\s+operation_bootstrap_tail_postgresql_test\.go:[0-9]{1,6}: (migration interruption expected-head=[0-9]{14} observed-head=(?:-1|[0-9]{1,14}) expected-count=[0-9]+ observed-count=(?:-1|[0-9]+))$`)
		for _, counter := range counters.FindAllSubmatch(output, 8) {
			t.Logf("%s", counter[1])
		}
		t.Fatalf("exercise %s with the real migrator: %v", test, err)
	}
	log := string(output)
	if strings.Contains(log, "--- SKIP:") || strings.Count(log, "\n--- PASS: "+test+" (") != 1 {
		t.Fatalf("%s did not complete exactly once without skips", test)
	}
	var scenarios []string
	switch test {
	case "TestManagedUpProvisionedFullAuthority":
		scenarios = []string{
			"reject-foreign-origin-before-migration", "reject-gen1-before-catalog-preparation",
			"lost-ack-after-bootstrap", "lost-ack-after-stage-full", "lost-ack-after-activate-full",
			"lost-ack-after-credential-writers", "lost-ack-after-user-unblock",
			"lost-ack-after-group-and-account-creation", "lost-ack-after-user-metadata",
			"lost-ack-after-service-account-writers", "fresh-full-launcher",
			"lost-ack-after-module-seed-executor", "lost-ack-after-module-seed-approval",
			"three-initializers-consume-one-origin", "reject-installed-full-as-gen1",
			"disable-and-reenable-bootstrap-mint", "shared-authority-during-full-replay",
			"reject-conflicting-bootstrap-verifier",
		}
	case "TestManagedUpProvisionedOperationBootstrapTail":
		const (
			continued = "continues_from_both_committed_prefixes"
			refused   = "refuses_invalid_continuation_of_the_committed_prefix"
		)
		scenarios = []string{
			continued, continued + "/resumes_from_208", continued + "/consumes_after_209",
			continued + "/repeats_consumed_initialization", refused,
			refused + "/rewritten_journal", refused + "/gap_in_tail",
			refused + "/wrong_epoch", refused + "/version_reader",
			refused + "/prepared_actor", refused + "/wrong_epoch_in_launcher",
			refused + "/wrong_provisioning_id",
		}
	case "TestManagedUpProvisionedOperationBootstrapTailFrom210":
		scenarios = []string{"resumes_from_committed_210"}
	case "TestManagedUpProvisionedOperationBootstrapTailFrom211":
		scenarios = []string{"resumes_from_committed_211"}
	}
	for _, scenario := range scenarios {
		if strings.Count(log, "--- PASS: "+test+"/"+scenario+" (") != 1 {
			t.Errorf("missing or duplicate migration continuation check %s", scenario)
		}
	}
}

// Run the unmodified initialization flow with the real fixture executable,
// image markers and termination log inside temporary directories.
func managedUpLauncherPathOverlay(t *testing.T, operatorDir, binary, marker, terminationLog string) string {
	t.Helper()
	dir := t.TempDir()
	replace := make(map[string]string, 3)
	for _, path := range []struct {
		file, constant, installed, fixture string
	}{
		{"authority.go", "migratorPath", "/usr/local/bin/kaname-migrator", binary},
		{"delivery.go", "deliveryProtocolMarker", "/usr/local/share/kaname/delivery-protocol-v1", marker},
		{"main.go", "terminationLog", "/dev/termination-log", terminationLog},
	} {
		require.True(t, filepath.IsAbs(path.fixture), "absolute fixture path for %s", path.constant)
		require.NotEqual(t, path.installed, path.fixture, "relocated fixture path for %s", path.constant)
		original := filepath.Join(operatorDir, "cmd", "kaname-launch", path.file)
		source, err := os.ReadFile(original)
		require.NoError(t, err)
		literal := regexp.QuoteMeta(strconv.Quote(path.installed))
		assignment := regexp.MustCompile(`(?m)^\t` + path.constant + `[ \t]*=[ \t]*(` + literal + `)$`)
		matches := assignment.FindAllSubmatchIndex(source, 2)
		require.Len(t, matches, 1, "exactly one installed path declaration for %s", path.constant)
		start, end := matches[0][2], matches[0][3]
		relocated := string(source[:start]) + strconv.Quote(path.fixture) + string(source[end:])
		fixture := filepath.Join(dir, path.file)
		require.NoError(t, os.WriteFile(fixture, []byte(relocated), 0600))
		replace[original] = fixture
	}
	data, err := json.Marshal(struct{ Replace map[string]string }{replace})
	require.NoError(t, err)
	overlay := filepath.Join(dir, "overlay.json")
	require.NoError(t, os.WriteFile(overlay, data, 0600))
	return overlay
}
