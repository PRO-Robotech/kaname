// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build operator_response_review_pg

package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/operator/internal/dborigin"
	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
)

func checkProvisionedOperationBootstrap(t *testing.T, provisioner *pgx.Conn, runtimeRole, writerRole string, connect func() *pgx.Conn) {
	t.Helper()
	ctx := t.Context()
	const installation = "fresh-test"
	t.Setenv("KANAME_INSTALLATION_UID", installation)
	t.Setenv("KANAME_INITIALIZER_REVISION", "current-release")
	t.Setenv("KANAME_INITIALIZER_CNPG", "true")
	t.Setenv(initialization.CreationIDEnv, testCreationID)
	target := databaseTarget{Host: "192.0.2.1", Port: 5432, PostmasterMicros: 20000}
	var runtimeOID, writerOID uint32
	if err := provisioner.QueryRow(ctx, `SELECT d.oid, d.datdba, r.oid, w.oid
		FROM pg_catalog.pg_database d, pg_catalog.pg_roles r, pg_catalog.pg_roles w
		WHERE d.datname=current_database() AND r.rolname=$1 AND w.rolname=$2`, runtimeRole, writerRole).
		Scan(&target.DatabaseOID, &target.RoleOID, &runtimeOID, &writerOID); err != nil {
		t.Fatal(err)
	}
	owner := databaseEvidence{Target: target}
	runtime := databaseEvidence{User: runtimeRole, Target: target}
	writer := databaseEvidence{User: writerRole, Target: target}
	runtime.Target.RoleOID, writer.Target.RoleOID = runtimeOID, writerOID
	versions := []int64{1, 2, authorityBaselineVersion, operationMigrationVersion}
	provisionedSQL, err := dborigin.ProvisionedSQL(installation, testCreationID)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(c *pgx.Conn, sql string, args ...any) {
		t.Helper()
		if _, err := c.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	runtimeIdentifier := pgx.Identifier{runtimeRole}.Sanitize()
	exec(provisioner, "ALTER ROLE "+runtimeIdentifier+" NOINHERIT")
	defer exec(provisioner, "ALTER ROLE "+runtimeIdentifier+" INHERIT")
	clear := func() {
		t.Helper()
		exec(provisioner, `DROP SCHEMA IF EXISTS kaname_bootstrap CASCADE;
			DROP SCHEMA IF EXISTS kaname_reconcile CASCADE;
			DROP SCHEMA IF EXISTS kaname CASCADE;
			DROP TABLE IF EXISTS public.goose_db_version`)
	}
	reset := func() {
		t.Helper()
		clear()
		exec(provisioner, provisionedSQL)
	}
	defer clear()
	expectPhase := func(phase string) {
		t.Helper()
		var actual string
		if err := provisioner.QueryRow(ctx, "SELECT phase FROM kaname_bootstrap.creation WHERE singleton").Scan(&actual); err != nil || actual != phase {
			t.Fatalf("wanted phase %s, got %s: %v", phase, actual, err)
		}
	}
	start := func(t *testing.T, release string, want bool) {
		t.Helper()
		t.Setenv("KANAME_INITIALIZER_REVISION", release)
		conn := connect()
		defer conn.Close(ctx)
		b, err := newOperationBootstrap(owner, runtime, writer, versions)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.start(ctx, conn, false); err != nil || b.reserved != want {
			t.Fatalf("unexpected first-start decision, reserved=%v: %v", b.reserved, err)
		}
		if want {
			var other bool
			if err := provisioner.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1,$2)",
				initializationLockNamespace, authorityHandoffKey).Scan(&other); err != nil || other {
				t.Fatalf("a concurrent importer could open during a fresh initialization: %v", err)
			}
			if err := b.finish(ctx, conn); !errors.Is(err, errOperationBootstrapChanged) {
				t.Fatalf("missing role enrollment did not block activation: %v", err)
			}
			// Close sends Terminate, but PostgreSQL may still hold session
			// AUTH when the next connection starts. Wait for server-side
			// release. This probe is one autocommit statement, so it owns
			// no lock when the next first-start decision runs.
			wait, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := conn.Close(wait); err != nil {
				t.Fatalf("close the interrupted initializer: %v", err)
			}
			if _, err := provisioner.Exec(wait, "SELECT pg_catalog.pg_advisory_xact_lock($1,$2)",
				initializationLockNamespace, authorityHandoffKey); err != nil {
				t.Fatalf("wait for the interrupted initializer to release AUTH: %v", err)
			}
		}
	}
	ledger := func(versions ...int64) {
		t.Helper()
		owner := connect()
		defer owner.Close(ctx)
		exec(owner, `CREATE TABLE public.goose_db_version (id serial PRIMARY KEY, version_id bigint NOT NULL, is_applied boolean NOT NULL);
			INSERT INTO public.goose_db_version(version_id,is_applied) VALUES (0,true)`)
		exec(owner, `INSERT INTO public.goose_db_version(version_id,is_applied) SELECT v,true FROM unnest($1::bigint[]) v`, versions)
	}
	recordProgress := func() {
		t.Helper()
		exec(provisioner, "UPDATE ONLY kaname_bootstrap.creation SET migration_ledger="+operationLedgerStamp+" WHERE singleton")
	}
	createActorTable := func() {
		t.Helper()
		owner := connect()
		defer owner.Close(ctx)
		exec(owner, `CREATE SCHEMA kaname;
			CREATE TABLE kaname.authority_role_actor_login (
				singleton boolean PRIMARY KEY CHECK (singleton), runtime_oid oid NOT NULL, runtime_name name NOT NULL,
				role_oid oid NOT NULL, role_name name NOT NULL
			)`)
	}
	prepareActor := func() {
		t.Helper()
		exec(provisioner, `INSERT INTO kaname.authority_role_actor_login VALUES (true,$1,$2,$3,$4)`,
			runtimeOID, runtimeRole, writerOID, writerRole)
	}
	t.Run("crash under INIT resumes only the same release", func(t *testing.T) {
		reset()
		expectPhase("created")
		start(t, "revision-a", true)
		expectPhase("started")
		start(t, "revision-a", true)
		expectPhase("started")
		start(t, "revision-b", false)
		expectPhase("retired")
		start(t, "revision-a", false)
	})
	t.Run("managed migration prefix survives interruption", func(t *testing.T) {
		reset()
		start(t, "revision-a", true)
		ledger()
		recordProgress()
		start(t, "revision-a", true)
		exec(provisioner, "INSERT INTO public.goose_db_version(version_id,is_applied) VALUES (1,true)")
		owner := connect()
		defer owner.Close(ctx)
		exec(owner, "CREATE SCHEMA kaname")
		recordProgress()
		start(t, "revision-a", true)
		exec(owner, "DROP SCHEMA kaname")
		exec(provisioner, "INSERT INTO public.goose_db_version(version_id,is_applied) VALUES (2,true),($1,true)", authorityBaselineVersion)
		createActorTable()
		recordProgress()
		start(t, "revision-a", true)
		expectPhase("started")
	})
	t.Run("old launcher leaves no trusted migration commit", func(t *testing.T) {
		reset()
		start(t, "revision-a", true)
		ledger(1, 2, authorityBaselineVersion)
		createActorTable()
		prepareActor()
		exec(provisioner, "GRANT SELECT (version_id, is_applied) ON public.goose_db_version TO "+runtimeIdentifier)
		start(t, "revision-a", false)
		expectPhase("retired")
	})
	for _, tc := range []struct {
		name   string
		change func()
	}{
		{"earlier launcher granted the version reader", func() {
			exec(provisioner, "GRANT SELECT (version_id, is_applied) ON public.goose_db_version TO "+runtimeIdentifier)
		}},
		{"public can read one journal column", func() {
			exec(provisioner, "GRANT SELECT (is_applied) ON public.goose_db_version TO PUBLIC")
		}},
		{"authority actor already prepared", prepareActor},
		{"actor table is missing after the baseline", func() {
			exec(provisioner, "DROP TABLE kaname.authority_role_actor_login")
		}},
		{"actor table is readable by another role", func() {
			exec(provisioner, "GRANT SELECT (runtime_oid) ON kaname.authority_role_actor_login TO "+runtimeIdentifier)
		}},
		{"journal rewritten without changing visible versions", func() {
			exec(provisioner, `DELETE FROM ONLY public.goose_db_version WHERE version_id=1;
				INSERT INTO public.goose_db_version(version_id,is_applied) VALUES (1,true)`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reset()
			start(t, "revision-a", true)
			ledger(1, 2, authorityBaselineVersion)
			createActorTable()
			recordProgress()
			tc.change()
			start(t, "revision-a", false)
			expectPhase("retired")
		})
	}
	t.Run("partial out-of-order journal", func(t *testing.T) {
		reset()
		start(t, "revision-a", true)
		ledger(1, authorityBaselineVersion)
		recordProgress()
		start(t, "revision-a", false)
		expectPhase("retired")
	})
	t.Run("existing history and no operations", func(t *testing.T) {
		reset()
		ledger(1)
		start(t, "revision-a", false)
		expectPhase("retired")
	})
	t.Run("existing version-zero journal and no operations", func(t *testing.T) {
		reset()
		ledger()
		start(t, "revision-a", false)
		expectPhase("retired")
	})
	t.Run("existing database object and no Kaname schema", func(t *testing.T) {
		reset()
		exec(provisioner, "CREATE TABLE public.previous_installation(id bigint)")
		t.Cleanup(func() { exec(provisioner, "DROP TABLE public.previous_installation") })
		start(t, "revision-a", false)
		expectPhase("retired")
	})
	t.Run("owner reserved a legacy import", func(t *testing.T) {
		reset()
		exec(provisioner, "SELECT pg_advisory_lock($1,$2)", initializationLockNamespace, authorityHandoffKey)
		defer exec(provisioner, "SELECT pg_advisory_unlock($1,$2)", initializationLockNamespace, authorityHandoffKey)
		start(t, "revision-a", false)
		expectPhase("retired")
	})
	t.Run("old image cannot pass freshness to a future release", func(t *testing.T) {
		reset()
		start(t, "", false)
		start(t, "revision-a", false)
		expectPhase("retired")
	})
	t.Run("logical restore of an unused proof", func(t *testing.T) {
		reset()
		exec(provisioner, "REFRESH MATERIALIZED VIEW kaname_bootstrap.database_origin")
		start(t, "revision-a", false)
		expectPhase("created")
	})
	t.Run("owner-created record cannot authorize managed activation", func(t *testing.T) {
		clear()
		exec(provisioner, dborigin.BootstrapSQL(installation))
		start(t, "current-release", false)
		expectPhase("retired")
	})
	t.Run("external database cannot use a managed creation ID", func(t *testing.T) {
		reset()
		t.Setenv("KANAME_INITIALIZER_CNPG", "false")
		start(t, "current-release", false)
		expectPhase("retired")
	})
	installPendingSchema := func(t *testing.T, conn *pgx.Conn) {
		t.Helper()
		exec(conn, `CREATE SCHEMA kaname;
			CREATE SCHEMA kaname_reconcile;
			CREATE TABLE kaname.operation_execution_instance (instance_id uuid, primary_timeline text);
			INSERT INTO kaname.operation_execution_instance VALUES (gen_random_uuid(),'00000001');
			CREATE TABLE kaname.delivery_protocol(
				singleton boolean PRIMARY KEY CHECK (singleton), generation uuid, leased boolean, pending boolean,
				response_review_pending boolean, operation_instance uuid, operation_epoch uuid,
				operation_timeline text, operation_attachment text, operation_seal uuid, operation_approved_epoch uuid);
			INSERT INTO kaname.delivery_protocol
			SELECT true,gen_random_uuid(),true,false,true,instance_id,gen_random_uuid(),primary_timeline,NULL,NULL,NULL
			FROM kaname.operation_execution_instance;
			CREATE TABLE public.goose_db_version(id serial PRIMARY KEY, version_id bigint NOT NULL, is_applied boolean NOT NULL);
			INSERT INTO public.goose_db_version(version_id,is_applied) VALUES (0,true),(1,true),(2,true),(20261130153500,true)`)
		t.Cleanup(func() { exec(provisioner, "DROP SCHEMA kaname_reconcile CASCADE; DROP SCHEMA kaname CASCADE") })
		exec(conn, strings.Replace(checkProvisionedOrigin, "CREATE FUNCTION pg_temp.", "CREATE FUNCTION kaname_reconcile.", 1))
		if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "INSERT INTO public.goose_db_version(version_id,is_applied) VALUES ($1,true)", operationMigrationVersion); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE ONLY kaname_bootstrap.creation c
				SET phase='migrated', operation_instance=p.operation_instance, operation_epoch=p.operation_epoch,
					migration_ledger=`+operationLedgerStamp+`
				FROM ONLY kaname.delivery_protocol p WHERE c.singleton AND p.singleton`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	protocolPending := func(t *testing.T) bool {
		t.Helper()
		var pending bool
		if err := provisioner.QueryRow(ctx, `SELECT response_review_pending FROM ONLY kaname.delivery_protocol
			WHERE singleton AND ((response_review_pending AND operation_approved_epoch IS NULL)
				OR (NOT response_review_pending AND operation_approved_epoch=operation_epoch))`).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		return pending
	}
	proofIdentity := func(t *testing.T) [3]string {
		t.Helper()
		var identity [3]string
		if err := provisioner.QueryRow(ctx, `SELECT installation_uid, origin::text, initializer
			FROM ONLY kaname_bootstrap.creation WHERE singleton`).Scan(&identity[0], &identity[1], &identity[2]); err != nil {
			t.Fatal(err)
		}
		return identity
	}
	t.Run("migrated continuation tolerates authority preparation but requires its original journal", func(t *testing.T) {
		reset()
		start(t, "revision-a", true)
		conn := connect()
		defer conn.Close(ctx)
		installPendingSchema(t, conn)
		exec(conn, "CREATE TABLE kaname.authority_role_actor_login(prepared boolean); INSERT INTO kaname.authority_role_actor_login VALUES (true)")
		exec(conn, "GRANT SELECT (version_id, is_applied) ON public.goose_db_version TO "+runtimeIdentifier)
		start(t, "revision-a", true)
		expectPhase("migrated")
		exec(conn, "INSERT INTO public.goose_db_version(version_id,is_applied) VALUES ($1,true)", operationMigrationVersion)
		start(t, "revision-a", false)
		expectPhase("retired")
		if !protocolPending(t) {
			t.Fatal("rewritten version journal opened operation admission")
		}
	})
	t.Run("cloned continuation requires matching provisioning evidence", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			migrated bool
			change   func(*testing.T)
			phase    string
		}{
			{"started with a different recorded ID", false, func(t *testing.T) {
				exec(provisioner, "UPDATE ONLY kaname_bootstrap.creation SET provisioning_id=$1::uuid", otherTestCreationID)
			}, "retired"},
			{"started without an external ID", false, func(t *testing.T) {
				t.Setenv(initialization.CreationIDEnv, "")
			}, "retired"},
			{"migrated with a different recorded ID", true, func(t *testing.T) {
				exec(provisioner, "UPDATE ONLY kaname_bootstrap.creation SET provisioning_id=$1::uuid", otherTestCreationID)
			}, "retired"},
			{"migrated without an external ID", true, func(t *testing.T) {
				t.Setenv(initialization.CreationIDEnv, "")
			}, "retired"},
			{"migrated with a different provisioning event", true, func(t *testing.T) {
				exec(provisioner, "UPDATE ONLY kaname_bootstrap.creation SET provisioning_id=$1::uuid", otherTestCreationID)
				t.Setenv(initialization.CreationIDEnv, otherTestCreationID)
			}, "retired"},
			{"migrated without a recorded ID", true, func(t *testing.T) {
				exec(provisioner, "ALTER TABLE ONLY kaname_bootstrap.creation DROP COLUMN provisioning_id")
			}, "migrated"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				reset()
				start(t, "current-release", true)
				if tc.migrated {
					conn := connect()
					defer conn.Close(ctx)
					installPendingSchema(t, conn)
				}
				before := proofIdentity(t)
				tc.change(t)
				start(t, "current-release", false)
				if after := proofIdentity(t); after != before {
					t.Fatal("the clone did not retain the installation UID, origin, and initializer revision")
				}
				expectPhase(tc.phase)
				if tc.migrated && !protocolPending(t) {
					t.Fatal("a cloned database opened operation admission")
				}
			})
		}
	})
	t.Run("provisioning ID change after reservation prevents consumption", func(t *testing.T) {
		reset()
		conn := connect()
		defer conn.Close(ctx)
		b, err := newOperationBootstrap(owner, runtime, writer, versions)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.start(ctx, conn, false); err != nil || !b.reserved {
			t.Fatalf("expected the managed initializer to reserve automatic activation: %v", err)
		}
		installPendingSchema(t, conn)
		before := proofIdentity(t)
		exec(provisioner, "UPDATE ONLY kaname_bootstrap.creation SET provisioning_id=$1::uuid", otherTestCreationID)
		b.verified = &authorityCompletion{}
		if err := b.finish(ctx, conn); !errors.Is(err, errOperationBootstrapChanged) {
			t.Fatalf("finish accepted a changed provisioning ID: %v", err)
		}
		if after := proofIdentity(t); after != before {
			t.Fatal("the test changed more than the provisioning ID")
		}
		expectPhase("migrated")
		if !protocolPending(t) {
			t.Fatal("finish opened operation admission after the provisioning ID changed")
		}
		var generation, instance, epoch string
		if err := conn.QueryRow(ctx, `SELECT generation::text, operation_instance::text, operation_epoch::text
			FROM ONLY kaname.delivery_protocol WHERE singleton`).Scan(&generation, &instance, &epoch); err != nil {
			t.Fatal(err)
		}
		consume := func() error {
			return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error { return b.consume(ctx, tx, generation, instance, epoch) })
		}
		exec(conn, "UPDATE ONLY kaname.delivery_protocol SET operation_attachment=$1", os.Getenv(initialization.WriterBindingEnv))
		exec(conn, `CREATE FUNCTION kaname.operation_revocation_intent_v1(text,bytea,jsonb) RETURNS boolean LANGUAGE sql AS 'SELECT true';
			CREATE FUNCTION kaname.record_operation_effect_v1(text,uuid,uuid,uuid) RETURNS boolean LANGUAGE sql AS 'SELECT true';
			CREATE FUNCTION kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid) RETURNS boolean LANGUAGE sql AS 'SELECT true';
			REVOKE ALL ON FUNCTION kaname.record_operation_effect_v1(text,uuid,uuid,uuid),
				kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid) FROM PUBLIC;
			GRANT EXECUTE ON FUNCTION kaname.record_operation_effect_v1(text,uuid,uuid,uuid),
				kaname.record_operation_issuance_v1(text,uuid,text,bytea,bytea,uuid,uuid) TO `+pgx.Identifier{writerRole}.Sanitize()+`;
			GRANT SELECT ON kaname.operation_execution_instance TO `+runtimeIdentifier)
		if err := consume(); !errors.Is(err, errOperationBootstrapChanged) {
			t.Fatalf("the final UPDATE accepted a changed provisioning ID: %v", err)
		}
		expectPhase("migrated")
		if !protocolPending(t) {
			t.Fatal("the final UPDATE opened operation admission after the provisioning ID changed")
		}
		exec(provisioner, "UPDATE ONLY kaname_bootstrap.creation SET provisioning_id=$1::uuid", testCreationID)
		exec(provisioner, "INSERT INTO public.goose_db_version(id,version_id,is_applied) VALUES (100,$1,true)", operationMigrationVersion)
		if err := consume(); !errors.Is(err, errOperationBootstrapChanged) {
			t.Fatalf("the final UPDATE accepted a rewritten version journal: %v", err)
		}
		expectPhase("migrated")
		if !protocolPending(t) {
			t.Fatal("the final UPDATE opened operation admission after the journal changed")
		}
		exec(provisioner, "DELETE FROM ONLY public.goose_db_version WHERE id=100")
		installOperationGuardFixture(t, conn)
		exec(conn, "ALTER TABLE kaname.operations DISABLE TRIGGER operation_execution_admission")
		if err := consume(); !errors.Is(err, errOperationBootstrapChanged) {
			t.Fatalf("consumption with a disabled admission guard returned %v", err)
		}
		expectPhase("migrated")
		if !protocolPending(t) {
			t.Fatal("disabled guard opened operation admission")
		}
		exec(conn, "ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER operation_execution_admission")
		if err := consume(); err != nil {
			t.Fatalf("the original provisioning ID could not consume the proof: %v", err)
		}
		expectPhase("consumed")
		if protocolPending(t) {
			t.Fatal("consumption retained the response review fence")
		}
		t.Setenv(initialization.CreationIDEnv, "")
		stale := runtime
		stale.Target.PostmasterMicros--
		refreshBootstrap, err := newOperationBootstrap(owner, stale, writer, versions)
		if err != nil {
			t.Fatal(err)
		}
		retry := connect()
		defer retry.Close(ctx)
		var refresh *initialization.RuntimeCheckStale
		if err := refreshBootstrap.start(ctx, retry, true); !errors.As(err, &refresh) || refreshBootstrap.reserved {
			t.Fatalf("the consumed proof blocked a runtime check refresh or was reserved again: %v", err)
		}
		expectPhase("consumed")
	})
	tryBootstrap := func(t *testing.T, runtime databaseEvidence, wantReserved, wantRefresh bool) string {
		t.Helper()
		conn := connect()
		defer conn.Close(ctx)
		b, err := newOperationBootstrap(owner, runtime, writer, versions)
		if err != nil {
			t.Fatal(err)
		}
		err = b.start(ctx, conn, false)
		var stale *initialization.RuntimeCheckStale
		refresh := errors.As(err, &stale)
		if (err != nil && !refresh) || refresh != wantRefresh || b.reserved != wantReserved {
			t.Fatalf("reserved=%t, error=%v, want reserved=%t, refresh=%t", b.reserved, err, wantReserved, wantRefresh)
		}
		if refresh {
			id := initialization.RuntimeCheckRefreshID(stale.TerminationMessage())
			if id == "" {
				t.Fatal("the launcher did not report a valid primary transition")
			}
			return id
		}
		return ""
	}
	staleRuntime := runtime
	staleRuntime.Target.PostmasterMicros--
	for _, phase := range []string{"created", "started", "migrated"} {
		t.Run("obsolete runtime check in phase "+phase, func(t *testing.T) {
			reset()
			if phase != "created" {
				tryBootstrap(t, runtime, true, false)
			}
			if phase == "migrated" {
				conn := connect()
				defer conn.Close(ctx)
				installPendingSchema(t, conn)
			}
			snapshot := func() string {
				t.Helper()
				var row string
				if err := provisioner.QueryRow(ctx, "SELECT row_to_json(c)::text FROM ONLY kaname_bootstrap.creation c WHERE singleton").Scan(&row); err != nil {
					t.Fatal(err)
				}
				return row
			}
			before := snapshot()
			first := tryBootstrap(t, staleRuntime, false, true)
			if again := tryBootstrap(t, staleRuntime, false, true); first != again {
				t.Fatal("the same stale check produced different primary transition identifiers")
			}
			expectPhase(phase)
			if after := snapshot(); after != before {
				t.Fatal("the stale db-check changed the fresh database proof")
			}
			tryBootstrap(t, runtime, true, false)
			if phase == "created" {
				expectPhase("started")
			} else {
				expectPhase(phase)
			}
		})
	}
	t.Run("old runtime OID on the previous primary", func(t *testing.T) {
		reset()
		recreated := staleRuntime
		recreated.Target.RoleOID = writerOID
		conn := connect()
		defer conn.Close(ctx)
		b, err := newOperationBootstrap(owner, recreated, writer, versions)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.start(ctx, conn, false); !errors.Is(err, errManagedUpPrimary) {
			t.Fatalf("replacement runtime role requested a refresh: %v", err)
		}
		expectPhase("created")
	})
	t.Run("new database OID on the previous primary", func(t *testing.T) {
		reset()
		recreated := staleRuntime
		recreated.Target.DatabaseOID++
		tryBootstrap(t, recreated, false, false)
		expectPhase("retired")
	})
}
