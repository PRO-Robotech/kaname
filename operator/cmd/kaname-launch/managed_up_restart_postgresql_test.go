// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build operator_managed_up_pg

package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/operator/internal/dborigin"
	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
)

func TestManagedUpAfterPostmasterRestart(t *testing.T) {
	t.Run("with provisioning record", func(t *testing.T) {
		checkManagedUpAfterPostmasterRestart(t, true)
	})
	t.Run("previously installed without provisioning record", func(t *testing.T) {
		checkManagedUpAfterPostmasterRestart(t, false)
	})
}

func checkManagedUpAfterPostmasterRestart(t *testing.T, withBootstrap bool) {
	baseDSN, executable := os.Getenv("KANAME_MANAGED_UP_TEST_DSN"), os.Getenv("KANAME_MANAGED_UP_TEST_EXECUTABLE")
	marker, local := os.Getenv("KANAME_MANAGED_UP_TEST_MARKER"), os.Getenv("KANAME_MANAGED_UP_TEST_RESTART_DIR")
	phase := os.Getenv("KANAME_MANAGED_UP_TEST_RESTART_PHASE")
	if baseDSN == "" || executable == "" || marker == "" || local == "" || phase == "" {
		t.Skip("requires the disposable PostgreSQL restart fixture")
	}
	if phase != "before" && phase != "after" {
		t.Fatal("invalid fixture restart phase")
	}
	const (
		previousVersion int64 = 20261228044323
		template              = "managed_up_restart"
		runtime               = "managed_restart_runtime"
		writer                = "managed_restart_writer"
		password              = "managed_restart_fixture"
		installation          = "managed-restart-installation"
	)
	database := template
	if !withBootstrap {
		database += "_unprovisioned"
	}
	t.Setenv("KANAME_PG_DATABASE", database)
	t.Setenv("KANAME_INITIALIZER_CNPG", "true")
	t.Setenv("KANAME_INITIALIZER_REVISION", "managed-restart-release")
	t.Setenv("KANAME_INSTALLATION_UID", installation)
	t.Setenv(initialization.CreationIDEnv, "")
	t.Setenv(initialization.WriterBindingEnv, strings.Repeat("d", 64))
	binding := os.Getenv(initialization.WriterBindingEnv)

	connect := func(t *testing.T, dsn string) *pgx.Conn {
		t.Helper()
		conn, err := pgx.Connect(t.Context(), dsn)
		if err != nil {
			t.Fatal("could not connect to the isolated PostgreSQL restart fixture")
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		return conn
	}
	execSQL := func(t *testing.T, conn *pgx.Conn, query string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(t.Context(), query, args...); err != nil {
			t.Fatalf("prepare the PostgreSQL restart fixture: %v", err)
		}
	}
	ownerURL, err := url.Parse(baseDSN)
	if err != nil {
		t.Fatal("invalid fixture database address")
	}
	ownerURL.Path = "/" + database
	runtimeURL, writerURL := *ownerURL, *ownerURL
	runtimeURL.User, writerURL.User = url.UserPassword(runtime, password), url.UserPassword(writer, password)
	ctx := t.Context()
	versions, err := readOperationManifestFile(filepath.Join(filepath.Dir(marker), operationManifestName))
	previous := slices.Index(versions, previousVersion)
	if err != nil || previous < 0 || previous+1 >= len(versions) || versions[previous+1] != operationMigrationVersion {
		t.Fatal("fixture did not provide the released migration manifest with the operation predecessor")
	}
	requireHistory := func(t *testing.T, observer *pgx.Conn, expected []int64) {
		t.Helper()
		var applied []int64
		err := observer.QueryRow(t.Context(), `SELECT ARRAY(
			SELECT version_id FROM ONLY public.goose_db_version
			WHERE version_id>0 AND is_applied ORDER BY id)`).Scan(&applied)
		if err != nil || !slices.Equal(applied, expected) {
			t.Fatalf("fixture did not retain the exact applied journal through version %d: %v", expected[len(expected)-1], err)
		}
	}
	roleFile, logFile := filepath.Join(local, database+"-runtime-role"), filepath.Join(local, database+"-termination")
	if phase == "before" {
		admin := connect(t, baseDSN)
		if withBootstrap {
			execSQL(t, admin, "CREATE ROLE "+runtime+" LOGIN NOINHERIT PASSWORD '"+password+"'; CREATE ROLE "+writer+" LOGIN NOINHERIT PASSWORD '"+password+"'")
			execSQL(t, admin, "CREATE DATABASE "+database)
			owner := connect(t, ownerURL.String())
			execSQL(t, owner, dborigin.BootstrapSQL(installation))
			cmd := migratorCommand(ctx, ownerURL.String(), "", "up", fmt.Sprintf("--target=%d", previousVersion))
			cmd.Path, cmd.Args[0] = executable, executable
			if err := runMigratorCommand(ctx, cmd, "prepare the previous released schema"); err != nil {
				t.Fatal(err)
			}
			execSQL(t, owner, "UPDATE ONLY kaname_bootstrap.creation SET phase='retired'")
		} else {
			execSQL(t, admin, "CREATE DATABASE "+database+" TEMPLATE "+template)
			execSQL(t, connect(t, ownerURL.String()), "DROP SCHEMA kaname_bootstrap CASCADE")
		}
		requireHistory(t, connect(t, ownerURL.String()), versions[:previous+1])
		evidence, err := checkConnection(ctx, runtimeURL.String(), runtimeDatabaseRole)
		if err != nil || evidence.Continuity.HasBootstrap != withBootstrap ||
			evidence.Continuity.SystemID == 0 || evidence.Continuity.Timeline == "" {
			t.Fatalf("db-check did not capture the fixture's continuity evidence: %v", err)
		}
		if err := writeRuntimeCheckEvidence(runtime, evidence, roleFile, logFile); err != nil {
			t.Fatal(err)
		}
		return
	}

	executor, err := checkConnection(ctx, writerURL.String(), roleWriterDatabaseRole)
	if err != nil {
		t.Fatal(err)
	}
	oldRuntime, err := readRuntimeCheck(roleFile)
	if err != nil {
		t.Fatal(err)
	}
	observer := connect(t, ownerURL.String())
	requireHistory(t, observer, versions[:previous+1])
	access, err := scanDatabaseAccess(observer.QueryRow(ctx, databaseAccessQuery))
	if err != nil {
		t.Fatal(err)
	}
	owner := access.evidence
	owner.Continuity, err = readDatabaseContinuity(ctx, observer, owner.Target.RoleOID)
	if err != nil {
		t.Fatal(err)
	}
	if oldRuntime.Target.PostmasterMicros >= owner.Target.PostmasterMicros || oldRuntime.Target.DatabaseOID != owner.Target.DatabaseOID {
		t.Fatal("fixture did not restart the original PostgreSQL server")
	}
	if oldRuntime.Target.Host != owner.Target.Host || oldRuntime.Target.Port != owner.Target.Port {
		t.Fatal("the isolated restart fixture changed the PostgreSQL server address or port")
	}
	if oldRuntime.Continuity != owner.Continuity || oldRuntime.Continuity != executor.Continuity {
		t.Fatal("the restart fixture changed system identity, WAL timeline or database provenance")
	}

	protected := func(t *testing.T, evidence databaseEvidence, run func(context.Context, *managedUpHandoff) error) error {
		t.Helper()
		lock := connect(t, ownerURL.String())
		defer lock.Close(ctx)
		bootstrap, err := newOperationBootstrap(owner, evidence, executor, versions)
		if err != nil {
			t.Fatal(err)
		}
		if err := acquireInitializationLocks(ctx, lock, true); err != nil {
			t.Fatal(err)
		}
		return migrateUnderInitializationLock(ctx, lock, bootstrap, marker, run)
	}
	wantNoMigration := func(context.Context, *managedUpHandoff) error {
		panic("migration started using the stale db-check")
	}
	snapshot := func(t *testing.T) [2]string {
		t.Helper()
		var state [2]string
		marker := "(SELECT row_to_json(p)::text FROM ONLY kaname.delivery_protocol p)"
		if withBootstrap {
			marker = "(SELECT row_to_json(c)::text FROM ONLY kaname_bootstrap.creation c)"
		}
		if err := observer.QueryRow(ctx, "SELECT "+operationLedgerStamp+", "+marker).Scan(&state[0], &state[1]); err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := snapshot(t)
	var stale *initialization.RuntimeCheckStale
	if err := protected(t, oldRuntime, wantNoMigration); !errors.As(err, &stale) ||
		initialization.RuntimeCheckRefreshID(stale.TerminationMessage()) == "" {
		t.Fatalf("the retained old runtime evidence must request a new db-check: %v", err)
	}
	if after := snapshot(t); after != before {
		t.Fatal("requesting a fresh db-check changed the bootstrap phase or ledger")
	}

	type refusal struct {
		name   string
		change string
		undo   string
	}
	refusals := []refusal{
		{"role now requires owner intervention", "ALTER ROLE " + runtime + " INHERIT", "ALTER ROLE " + runtime + " NOINHERIT"},
		{"incompatible ledger history", "INSERT INTO goose_db_version(version_id,is_applied) VALUES (20261228044311,false)",
			"DELETE FROM ONLY goose_db_version WHERE version_id=20261228044311 AND NOT is_applied"},
		{"inherited ledger", "CREATE TABLE managed_restart_history () INHERITS (goose_db_version)", "DROP TABLE managed_restart_history"},
	}
	if withBootstrap {
		refusals = append(refusals,
			refusal{"unknown provenance", "ALTER SCHEMA kaname_bootstrap RENAME TO managed_bootstrap_hidden", "ALTER SCHEMA managed_bootstrap_hidden RENAME TO kaname_bootstrap"},
			refusal{"provisioned for a different installation", "UPDATE ONLY kaname_bootstrap.creation SET installation_uid='different'",
				"UPDATE ONLY kaname_bootstrap.creation SET installation_uid='" + installation + "'"})
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			execSQL(t, observer, tc.change)
			defer execSQL(t, observer, tc.undo)
			var wrongRefresh *initialization.RuntimeCheckStale
			if err := protected(t, oldRuntime, wantNoMigration); err == nil || errors.As(err, &wrongRefresh) {
				t.Fatalf("permanent refusal was reported as stale evidence: %v", err)
			}
		})
	}
	if !withBootstrap {
		t.Run("restricted runtime can check its login but cannot refresh from stale evidence", func(t *testing.T) {
			execSQL(t, observer, "REVOKE EXECUTE ON FUNCTION pg_catalog.pg_control_system() FROM PUBLIC")
			defer execSQL(t, observer, "GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO PUBLIC")
			evidence, err := checkConnection(t.Context(), runtimeURL.String(), runtimeDatabaseRole)
			if err != nil || evidence.Continuity.SystemID != 0 {
				t.Fatalf("pg_control_system is optional for the normal runtime check: %v", err)
			}
			var wrongRefresh *initialization.RuntimeCheckStale
			if err := protected(t, oldRuntime, wantNoMigration); err == nil || errors.As(err, &wrongRefresh) {
				t.Fatalf("restricted cluster evidence allowed a runtime refresh: %v", err)
			}
		})
	}
	t.Run("missing binding", func(t *testing.T) {
		t.Setenv(initialization.WriterBindingEnv, "")
		var wrongRefresh *initialization.RuntimeCheckStale
		if err := protected(t, oldRuntime, wantNoMigration); err == nil || errors.As(err, &wrongRefresh) {
			t.Fatalf("missing writer binding was reported as stale evidence: %v", err)
		}
	})

	fresh, err := checkConnection(ctx, runtimeURL.String(), runtimeDatabaseRole)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRuntimeCheckEvidence(runtime, fresh, roleFile, logFile); err != nil {
		t.Fatal(err)
	}
	fresh, err = readRuntimeCheck(roleFile)
	if err != nil || !fresh.Target.samePrimary(owner.Target) {
		t.Fatalf("replacement db-check did not capture the current primary: %v", err)
	}
	if err := protected(t, fresh, func(ctx context.Context, handoff *managedUpHandoff) error {
		if handoff == nil || handoff.Reserved || handoff.Ledger != before[0] || handoff.Binding != binding {
			return fmt.Errorf("fresh runtime check did not retain the checked migration handoff")
		}
		cmd := migratorCommand(ctx, ownerURL.String(), "", "up")
		cmd.Path, cmd.Args[0] = executable, executable
		return runManagedMigrator(ctx, cmd, *handoff)
	}); err != nil {
		t.Fatal(err)
	}
	requireHistory(t, observer, versions)
	var pending bool
	if err := observer.QueryRow(ctx, `SELECT response_review_pending AND operation_approved_epoch IS NULL
		FROM ONLY kaname.delivery_protocol WHERE singleton`).Scan(&pending); err != nil || !pending {
		t.Fatalf("the previously installed database must wait for owner operation review: %v", err)
	}
}
