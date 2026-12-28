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
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
)

func TestManagedUpWithRealMigrator(t *testing.T) {
	baseDSN := os.Getenv("KANAME_MANAGED_UP_TEST_DSN")
	executable := os.Getenv("KANAME_MANAGED_UP_TEST_EXECUTABLE")
	marker := os.Getenv("KANAME_MANAGED_UP_TEST_MARKER")
	if baseDSN == "" || executable == "" || marker == "" {
		t.Skip("requires the isolated PostgreSQL fixture from TestManagedUpRealLauncherPostgreSQL")
	}
	t.Setenv(managedUpEnv, "inherited-invalid-handoff")
	t.Setenv(initialization.WriterBindingEnv, strings.Repeat("c", 64))
	versions, err := readOperationManifestFile(filepath.Join(filepath.Dir(marker), operationManifestName))
	if err != nil || len(versions) == 0 {
		t.Fatal("the fixture needs the real migration manifest")
	}
	connect := func(t *testing.T, dsn string) *pgx.Conn {
		t.Helper()
		conn, err := pgx.Connect(t.Context(), dsn)
		if err != nil {
			t.Fatal("could not connect to the isolated PostgreSQL fixture")
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		return conn
	}
	execSQL := func(t *testing.T, conn *pgx.Conn, query string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(t.Context(), query, args...); err != nil {
			t.Fatalf("prepare the PostgreSQL fixture: %v", err)
		}
	}
	admin := connect(t, baseDSN)
	const runtimeRole, writerRole = "managed_runtime_test", "managed_writer_test"
	execSQL(t, admin, "CREATE ROLE "+runtimeRole+" LOGIN NOINHERIT; CREATE ROLE "+writerRole+" LOGIN NOINHERIT")
	newDB := func(t *testing.T, name string) string {
		t.Helper()
		execSQL(t, admin, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize())
		dsn, err := url.Parse(baseDSN)
		if err != nil {
			t.Fatal("invalid fixture database address")
		}
		dsn.Path = "/" + name
		return dsn.String()
	}
	newBootstrap := func(t *testing.T, conn *pgx.Conn) *operationBootstrap {
		t.Helper()
		var target databaseTarget
		var runtimeOID, writerOID uint32
		var owner string
		err := conn.QueryRow(t.Context(), `SELECT session_user, d.oid,
			(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=session_user),
			(extract(epoch FROM pg_catalog.pg_postmaster_start_time())*1000000)::bigint,
			pg_catalog.host(pg_catalog.inet_server_addr()),pg_catalog.inet_server_port(),
			(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1),
			(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$2)
			FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()`, runtimeRole, writerRole).Scan(
			&owner, &target.DatabaseOID, &target.RoleOID, &target.PostmasterMicros, &target.Host, &target.Port,
			&runtimeOID, &writerOID)
		if err != nil {
			t.Fatalf("read fixture identities: %v", err)
		}
		b := &operationBootstrap{
			owner:    databaseEvidence{User: owner, Target: target},
			runtime:  databaseEvidence{User: runtimeRole, Target: target},
			executor: databaseEvidence{User: writerRole, Target: target},
			versions: versions,
		}
		b.runtime.Target.RoleOID, b.executor.Target.RoleOID = runtimeOID, writerOID
		return b
	}
	run := func(ctx context.Context, dsn string, handoff *managedUpHandoff) error {
		if handoff == nil {
			return fmt.Errorf("expected the managed migration handoff")
		}
		cmd := migratorCommand(ctx, dsn, "", "up")
		cmd.Path, cmd.Args[0] = executable, executable
		return runManagedMigrator(ctx, cmd, *handoff)
	}

	t.Run("competing launcher waits at turnstile and then reuses completed history", func(t *testing.T) {
		dsn := newDB(t, "managed_launcher_concurrent")
		first, other, observer := connect(t, dsn), connect(t, dsn), connect(t, dsn)
		firstBootstrap, otherBootstrap := newBootstrap(t, first), newBootstrap(t, other)
		if err := acquireInitializationLocks(t.Context(), first, true); err != nil {
			t.Fatal(err)
		}
		otherPID := other.PgConn().PID()
		ctx, cancel := context.WithCancel(t.Context())
		waiting := make(chan error, 1)
		go func() { waiting <- acquireInitializationLocks(ctx, other, true) }()
		finished := false
		defer func() {
			cancel()
			if !finished {
				<-waiting
			}
		}()
		waitManagedUpSQL(t, observer, `SELECT EXISTS (SELECT FROM pg_catalog.pg_locks
			WHERE locktype='advisory' AND NOT granted AND pid=$1::integer AND objsubid=2 AND objid=$2::oid)`,
			int32(otherPID), uint32(migrationTurnstile))

		if err := migrateUnderInitializationLock(t.Context(), first, firstBootstrap, marker, func(ctx context.Context, h *managedUpHandoff) error {
			if h == nil || h.Ledger != "" {
				return fmt.Errorf("expected an absent migration ledger at startup")
			}
			return run(ctx, dsn, h)
		}); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-waiting:
			finished = true
			t.Fatalf("competing initializer passed the turnstile too soon: %v", err)
		default:
		}
		if err := first.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-waiting:
			finished = true
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("competing launcher did not acquire the turnstile")
		}
		if err := migrateUnderInitializationLock(t.Context(), other, otherBootstrap, marker, func(ctx context.Context, h *managedUpHandoff) error {
			if h == nil || len(h.Ledger) != 64 {
				return fmt.Errorf("expected a confirmed migration ledger for the retry")
			}
			return run(ctx, dsn, h)
		}); err != nil {
			t.Fatal(err)
		}
		if err := other.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Setenv("KANAME_INITIALIZER_CNPG", "true")
		t.Setenv("KANAME_INITIALIZER_REVISION", "managed-up-release")
		t.Setenv("KANAME_INSTALLATION_UID", "managed-up-installation")
		retry := connect(t, dsn)
		current := newBootstrap(t, retry)
		oldRuntime := current.runtime
		oldRuntime.Target.PostmasterMicros--
		stale, err := newOperationBootstrap(current.owner, oldRuntime, current.executor, versions)
		if err != nil || !stale.runtimeCheckStale {
			t.Fatalf("fixture did not capture an older primary runtime check: %v", err)
		}
		if err := acquireInitializationLocks(t.Context(), retry, true); err != nil {
			t.Fatal(err)
		}
		var refresh *initialization.RuntimeCheckStale
		err = migrateUnderInitializationLock(t.Context(), retry, stale, marker, func(context.Context, *managedUpHandoff) error {
			return fmt.Errorf("migrator was started using stale runtime evidence")
		})
		if !errors.As(err, &refresh) || !initialization.ValidRuntimeCheckRefreshID(refresh.ID) {
			t.Fatalf("an installed and bound database must request a fresh runtime check: %v", err)
		}

	})

	t.Run("parent exits after child DDL begins", func(t *testing.T) {
		dsn := newDB(t, "managed_launcher_loss")
		owner, observer := connect(t, dsn), connect(t, dsn)
		b := newBootstrap(t, owner)
		const key int64 = 1157442765409230849
		execSQL(t, observer, fmt.Sprintf(`CREATE FUNCTION public.managed_up_test_pause() RETURNS event_trigger
			LANGUAGE plpgsql AS $$BEGIN PERFORM pg_catalog.pg_advisory_xact_lock(%d::bigint); END$$;
			CREATE EVENT TRIGGER managed_up_test_pause ON ddl_command_end WHEN TAG IN ('CREATE SCHEMA')
			EXECUTE FUNCTION public.managed_up_test_pause();`, key))
		execSQL(t, observer, `SELECT pg_catalog.pg_advisory_lock($1::bigint)`, key)
		if err := acquireInitializationLocks(t.Context(), owner, true); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		finished := make(chan error, 1)
		go func() {
			finished <- migrateUnderInitializationLock(ctx, owner, b, marker, func(ctx context.Context, h *managedUpHandoff) error {
				return run(ctx, dsn, h)
			})
		}()
		done := false
		defer func() {
			cancel()
			if !done {
				<-finished
			}
		}()
		waitManagedUpSQL(t, observer, `SELECT EXISTS (SELECT FROM pg_catalog.pg_locks
			WHERE locktype='advisory' AND objsubid=1 AND classid=$1::oid AND objid=$2::oid AND NOT granted)`,
			uint32(key>>32), uint32(uint64(key)&0xffffffff))
		var terminated bool
		if err := observer.QueryRow(t.Context(), `SELECT pg_catalog.pg_terminate_backend($1,5000)`,
			int32(owner.PgConn().PID())).Scan(&terminated); err != nil || !terminated {
			t.Fatalf("terminate the parent backend: %v", err)
		}
		execSQL(t, observer, `SELECT pg_catalog.pg_advisory_unlock($1::bigint)`, key)
		select {
		case err := <-finished:
			done = true
			if err == nil {
				t.Fatal("a child whose parent exited finished the migration")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the child did not finish after losing its parent")
		}
		var rollback bool
		err := observer.QueryRow(t.Context(), `SELECT pg_catalog.to_regnamespace('kaname') IS NULL
			AND NOT EXISTS (SELECT FROM goose_db_version WHERE version_id<>0)`).Scan(&rollback)
		if err != nil || !rollback {
			t.Fatalf("the lost parent's DDL transaction committed: %v", err)
		}
	})
}

func waitManagedUpSQL(t *testing.T, observer *pgx.Conn, query string, args ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		var ready bool
		if err := observer.QueryRow(ctx, query, args...).Scan(&ready); err != nil {
			t.Fatalf("inspect the PostgreSQL fixture barrier: %v", err)
		}
		if ready {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("timed out looking for the PostgreSQL fixture barrier")
		case <-tick.C:
		}
	}
}
