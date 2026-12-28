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

	"github.com/PRO-Robotech/kaname/operator/internal/dborigin"
	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
	"github.com/jackc/pgx/v5"
)

func TestManagedUpProvisionedOperationBootstrap(t *testing.T) {
	baseDSN := os.Getenv("KANAME_MANAGED_UP_TEST_DSN")
	migrator := os.Getenv("KANAME_MANAGED_UP_TEST_EXECUTABLE")
	marker := os.Getenv("KANAME_MANAGED_UP_TEST_MARKER")
	if baseDSN == "" || migrator == "" || marker == "" {
		t.Skip("requires the isolated PostgreSQL fixture from TestManagedUpRealLauncherPostgreSQL")
	}
	versions, err := readOperationManifestFile(filepath.Join(filepath.Dir(marker), operationManifestName))
	if err != nil || len(versions) == 0 {
		t.Fatalf("read the real migration manifest: %v", err)
	}
	address, err := url.Parse(baseDSN)
	if err != nil {
		t.Fatal("invalid fixture database address")
	}
	ctx := t.Context()
	connect := func(dsn string) *pgx.Conn {
		t.Helper()
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatal("could not connect to the isolated PostgreSQL fixture")
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		return conn
	}
	execSQL := func(conn *pgx.Conn, statement string) {
		t.Helper()
		if _, err := conn.Exec(ctx, statement); err != nil {
			t.Fatalf("prepare the PostgreSQL fixture: %v", err)
		}
	}
	const database, installation = "managed_up_provisioned", "managed-up-provisioned-test"
	const creationID = "12c57806-afd8-4857-9ac9-fea7f6c148ad"
	const ownerName, runtimeName, writerName = "managed_up_origin_owner", "managed_up_origin_runtime", "managed_up_origin_writer"
	const password = "managed_up_origin_fixture"
	binding := strings.Repeat("d", 64)
	t.Setenv("KANAME_PG_DATABASE", database)
	t.Setenv("KANAME_INITIALIZER_CNPG", "true")
	t.Setenv("KANAME_INSTALLATION_UID", installation)
	t.Setenv("KANAME_INITIALIZER_REVISION", "managed-up-provisioned-release")
	t.Setenv(initialization.CreationIDEnv, creationID)
	t.Setenv(initialization.WriterBindingEnv, binding)

	admin := connect(baseDSN)
	var pgVersion int
	if err := admin.QueryRow(ctx, "SELECT pg_catalog.current_setting('server_version_num')::int / 10000").
		Scan(&pgVersion); err != nil || pgVersion != 16 {
		t.Fatalf("the provisioned database fixture must run on PostgreSQL 16: %v", err)
	}
	for _, name := range []string{ownerName, runtimeName, writerName} {
		execSQL(admin, "CREATE ROLE "+pgx.Identifier{name}.Sanitize()+" LOGIN NOINHERIT PASSWORD '"+password+"'")
	}
	execSQL(admin, "CREATE DATABASE "+database+" OWNER "+ownerName+" TEMPLATE template0")
	address.Path = "/" + database
	params := address.Query()
	params.Set("search_path", "kaname,public")
	address.RawQuery = params.Encode()
	observer := connect(address.String())
	dsn := func(role string) string {
		target := *address
		target.User = url.UserPassword(role, password)
		return target.String()
	}
	provision, err := dborigin.ProvisionedSQL(installation, creationID)
	if err != nil {
		t.Fatal(err)
	}
	execSQL(observer, provision)
	requireUnmigrated := func(ctx context.Context, phase string) error {
		var actual string
		var empty bool
		if err := observer.QueryRow(ctx, `SELECT phase, migration_ledger IS NULL
			AND pg_catalog.to_regclass('goose_db_version') IS NULL
			FROM ONLY kaname_bootstrap.creation WHERE singleton`).Scan(&actual, &empty); err != nil || actual != phase || !empty {
			return fmt.Errorf("want phase %s and empty journal, got %s / %t: %v", phase, actual, empty, err)
		}
		return nil
	}
	if err := requireUnmigrated(ctx, "created"); err != nil {
		t.Fatal(err)
	}

	ownerDSN := dsn(ownerName)
	lock, owner, err := openCheckedConnection(ctx, ownerDSN, migratorDatabaseRole)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close(ctx)
	runtime, err := checkConnection(ctx, dsn(runtimeName), runtimeDatabaseRole)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := checkConnection(ctx, dsn(writerName), roleWriterDatabaseRole)
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := newOperationBootstrap(owner, runtime, writer, versions)
	if err != nil {
		t.Fatal(err)
	}
	if err := acquireInitializationLocks(ctx, lock, true); err != nil {
		t.Fatal(err)
	}
	if err := migrateUnderInitializationLock(ctx, lock, bootstrap, marker, func(ctx context.Context, handoff *managedUpHandoff) error {
		if handoff == nil || !handoff.Reserved || handoff.Ledger != "" || handoff.Binding != binding ||
			handoff.DatabaseOID != owner.Target.DatabaseOID || handoff.RoleOID != owner.Target.RoleOID ||
			handoff.ParentPID != int32(lock.PgConn().PID()) {
			return errors.New("expected a fresh migration reserved by the checked database owner")
		}
		if err := requireUnmigrated(ctx, "started"); err != nil {
			return err
		}
		cmd := migratorCommand(ctx, ownerDSN, "", "up")
		cmd.Path, cmd.Args[0] = migrator, migrator
		return runManagedMigrator(ctx, cmd, *handoff)
	}); err != nil {
		t.Fatal(err)
	}

	var phase string
	var stamped, attached, fenced bool
	if err := observer.QueryRow(ctx, `SELECT c.phase,
		c.migration_ledger IS NOT NULL AND c.migration_ledger=`+operationLedgerStamp+`,
		c.database_oid=$1::oid AND c.owner_oid=$2::oid AND c.provisioning_id=$3::uuid
			AND c.installation_uid=$4 AND c.initializer=$5
			AND (c.operation_instance,c.operation_epoch)=(p.operation_instance,p.operation_epoch)
			AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
			AND p.operation_attachment=$6,
		p.response_review_pending AND p.operation_approved_epoch IS NULL AND p.operation_seal IS NULL
		FROM ONLY kaname_bootstrap.creation c CROSS JOIN ONLY kaname.delivery_protocol p
		WHERE c.singleton AND p.singleton`,
		owner.Target.DatabaseOID, owner.Target.RoleOID, creationID, installation, bootstrap.revision, binding).
		Scan(&phase, &stamped, &attached, &fenced); err != nil || phase != "migrated" || !stamped || !attached || !fenced {
		t.Fatalf("want migrated proof with exact ledger, instance, and admission fence: %s / %t / %t / %t: %v",
			phase, stamped, attached, fenced, err)
	}
	if err := pgx.BeginFunc(ctx, observer, func(tx pgx.Tx) error {
		history, err := operationHistory(ctx, tx)
		if err != nil {
			return err
		}
		if !slices.Equal(history, versions) {
			return errors.New("committed migration history differs from the release manifest")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
