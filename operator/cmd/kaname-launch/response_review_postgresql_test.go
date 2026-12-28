// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build operator_response_review_pg

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// This test requires a local PostgreSQL 16 server with a postgres login that
// may create a test database and test logins. Each run owns its own fixtures.
func TestManagedResponseReviewPostgreSQL(t *testing.T) {
	t.Setenv("KANAME_OPERATION_WRITER_BINDING", fmt.Sprintf("%064x", 1))
	ctx := t.Context()
	socket := os.Getenv("KANAME_OPERATOR_RESPONSE_REVIEW_TEST_SOCKET")
	if !filepath.IsAbs(socket) {
		t.Fatal("set KANAME_OPERATOR_RESPONSE_REVIEW_TEST_SOCKET to the absolute path of the test server's Unix socket directory")
	}
	connect := func(database, user, app string) *pgx.Conn {
		t.Helper()
		config, err := pgx.ParseConfig("")
		if err != nil {
			t.Fatal(err)
		}
		config.Host, config.Port, config.Database, config.User = socket, 5432, database, user
		config.TLSConfig, config.Fallbacks = nil, nil
		if app != "" {
			config.RuntimeParams["application_name"] = app
		}
		connection, err := pgx.ConnectConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = connection.Close(context.Background()) })
		return connection
	}
	exec := func(connection *pgx.Conn, query string) {
		t.Helper()
		if _, err := connection.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	admin := connect("postgres", "postgres", "")
	var version int
	if err := admin.QueryRow(ctx, `SELECT current_setting('server_version_num')::integer`).Scan(&version); err != nil || version/10000 != 16 {
		t.Fatalf("want PostgreSQL 16, found %d: %v", version, err)
	}
	var unique [6]byte
	_, _ = rand.Read(unique[:])
	suffix := fmt.Sprintf("%x", unique)
	database := "test_response_review_" + suffix
	ownerRole, runtimeRole, observerRole := "review_owner_"+suffix, "review_runtime_"+suffix, "review_observer_"+suffix
	identifier := func(name string) string { return pgx.Identifier{name}.Sanitize() }
	cleanup := func(query string) {
		t.Cleanup(func() {
			clean, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := admin.Exec(clean, query); err != nil {
				t.Errorf("clean up response review PostgreSQL fixture: %v", err)
			}
		})
	}
	for _, role := range []string{ownerRole, runtimeRole, observerRole} {
		exec(admin, "CREATE ROLE "+identifier(role)+" LOGIN")
		cleanup("DROP ROLE " + identifier(role))
	}
	exec(admin, "CREATE DATABASE "+identifier(database)+" OWNER "+identifier(ownerRole)+" TEMPLATE template0")
	cleanup("DROP DATABASE " + identifier(database))
	owner := connect(database, ownerRole, "")
	t.Run("operation enrollment for an existing Gen1 pair", func(t *testing.T) {
		checkReusedOperationEnrollment(t, owner, connect(database, "postgres", ""), connect)
	})
	t.Run("provisioned operation bootstrap", func(t *testing.T) {
		checkProvisionedOperationBootstrap(t, connect(database, "postgres", ""), runtimeRole, observerRole, func() *pgx.Conn {
			return connect(database, ownerRole, "")
		})
	})
	exec(owner, "CREATE SCHEMA kaname")
	var elevated bool
	if err := owner.QueryRow(ctx, `SELECT rolsuper OR pg_has_role('pg_read_all_stats','USAGE') FROM pg_roles WHERE rolname=current_user`).Scan(&elevated); err != nil || elevated {
		t.Fatalf("unexpected role privileges: %v %v", elevated, err)
	}
	marker := filepath.Join(t.TempDir(), "delivery-protocol-v1")
	for _, path := range []string{marker, filepath.Join(filepath.Dir(marker), responseReviewMarker)} {
		if err := os.WriteFile(path, []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(approval deliveryApproval, callback deliveryActivationVerifier) (deliveryProtocolEvidence, error) {
		return deliveryProtocolResult(ctx, owner, marker, runtimeRole, approval, callback)
	}
	current := func() deliveryProtocolEvidence {
		t.Helper()
		e, err := read(deliveryApproval{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	bind := func(e deliveryProtocolEvidence) deliveryApproval {
		return deliveryApproval{generation: e.Generation, database: e.Database}
	}
	if current().State != "legacy" {
		t.Fatal("fresh database did not report legacy")
	}
	exec(owner, `
		CREATE TABLE kaname.delivery_protocol (singleton bool PRIMARY KEY CHECK (singleton),
			generation uuid NOT NULL, leased bool NOT NULL, pending bool NOT NULL, CHECK (NOT (leased AND pending)));
		INSERT INTO kaname.delivery_protocol VALUES (true,'251901bc-e3a6-4ae6-b9db-92987205e61f',false,true);
	`)
	legacy := current()
	if legacy.State != "pending" || legacy.ResponseReviewPending != nil {
		t.Fatalf("wrong previous-schema evidence: %+v", legacy)
	}
	exec(owner, `ALTER TABLE kaname.delivery_protocol ADD response_review_pending bool NOT NULL DEFAULT true`)
	upgraded := current()
	if upgraded.Database == legacy.Database || upgraded.ResponseReviewPending == nil || !*upgraded.ResponseReviewPending {
		t.Fatalf("Up reused old approval or missed the new flag: %+v", upgraded)
	}
	checks := 0
	proof := func(context.Context, deliveryApproval) ([]string, error) {
		checks++
		return []string{"current-source", "initializer"}, nil
	}
	if got, err := read(bind(legacy), proof); err != nil || got.State != "pending" || checks != 0 {
		t.Fatalf("approval predating Up survived: %+v %v checks=%d", got, err, checks)
	}
	good := connect(database, runtimeRole, responseReviewApplicationPrefix+"current-source")
	exec(good, "BEGIN")
	observer := connect(database, observerRole, "monitor")
	exec(observer, "BEGIN")
	old := connect(database, runtimeRole, "legacy-sweeper")
	exec(old, "BEGIN")
	if got, err := read(bind(upgraded), proof); !errors.Is(err, errResponseReviewSessions) || checks != 1 {
		t.Fatalf("old runtime session did not block cleanup: %+v %v checks=%d", got, err, checks)
	}
	if err := old.Close(ctx); err != nil {
		t.Fatal(err)
	}
	first, err := read(bind(upgraded), proof)
	if err != nil || first.State != "leased" || first.ResponseReviewPending == nil || *first.ResponseReviewPending || first.Generation != legacy.Generation {
		t.Fatalf("joint transition failed: %+v %v", first, err)
	}
	exec(owner, `UPDATE kaname.delivery_protocol SET response_review_pending=true`)
	active := current()
	old = connect(database, runtimeRole, "legacy-sweeper")
	exec(old, "BEGIN")
	if _, err := read(bind(active), proof); !errors.Is(err, errResponseReviewSessions) || current().State != "leased" {
		t.Fatalf("an old session interfered with delivery: %v", err)
	}
	if err := old.Close(ctx); err != nil {
		t.Fatal(err)
	}
	final, err := read(bind(active), proof)
	if err != nil || final.State != "leased" || final.ResponseReviewPending == nil || *final.ResponseReviewPending || final.Generation != legacy.Generation {
		t.Fatalf("response cleanup disturbed existing generation: %+v %v", final, err)
	}
	got, err := read(bind(active), proof)
	if err != nil || got.Database != final.Database || checks != 4 {
		t.Fatalf("repeat changed completed evidence: %+v %v checks=%d", got, err, checks)
	}
	t.Run("restore invalidates the previous operation approval", func(t *testing.T) {
		exec(owner, `CREATE TABLE goose_db_version (id serial PRIMARY KEY, version_id bigint, is_applied boolean);
			INSERT INTO goose_db_version(version_id,is_applied) VALUES(1,true),(20261227070000,true);
			CREATE MATERIALIZED VIEW kaname.operation_execution_instance AS SELECT gen_random_uuid() AS instance_id,
				left(pg_walfile_name(pg_current_wal_insert_lsn()),8) AS primary_timeline;
			ALTER TABLE kaname.delivery_protocol ADD operation_instance uuid, ADD operation_epoch uuid,
				ADD operation_attachment text, ADD operation_seal uuid, ADD operation_timeline text, ADD operation_approved_epoch uuid;
			UPDATE kaname.delivery_protocol SET operation_instance=(SELECT instance_id FROM kaname.operation_execution_instance),
				operation_epoch=gen_random_uuid(), response_review_pending=true, operation_attachment=lpad('1',64,'0'),
				operation_timeline=(SELECT primary_timeline FROM kaname.operation_execution_instance)`)
		if _, err := read(bind(final), proof); !errors.Is(err, errMissingOperationRelease) {
			t.Fatalf("old image accepted new schema: %v", err)
		}
		if err := os.WriteFile(filepath.Join(filepath.Dir(marker), operationManifestName),
			[]byte(fmt.Sprintf("1\n%d\n", operationMigrationVersion)), 0600); err != nil {
			t.Fatal(err)
		}
		pending := current()
		if !*pending.ResponseReviewPending || pending.Database == final.Database {
			t.Fatal("new operation protocol did not require new confirmation")
		}
		if _, err := read(bind(final), proof); err != nil || checks != 4 {
			t.Fatalf("earlier confirmation passed through to the new protocol: %v", err)
		}
		// The normal review cannot adopt a restored database. Even a
		// current approval cannot replace the separate restore decision.
		exec(owner, "REFRESH MATERIALIZED VIEW kaname.operation_execution_instance")
		copied := current()
		if !*copied.ResponseReviewPending || copied.Database == pending.Database {
			t.Fatal("logical restore reused the source identity")
		}
		for _, approval := range []deliveryApproval{bind(pending), bind(copied)} {
			got, err := read(approval, proof)
			if err != nil || !*got.ResponseReviewPending || got.Database != copied.Database || checks != 4 {
				t.Fatalf("ordinary approval adopted an unresolved restore: %v", err)
			}
		}
	})
}
