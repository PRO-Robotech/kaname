// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build operator_response_review_pg

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func operationMigrationFixture(t *testing.T) string {
	t.Helper()
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "migrations", "20261227070000_operation_execution.sql"))
	if err != nil {
		t.Fatal(err)
	}
	up, _, ok := strings.Cut(string(source), "-- +goose Down")
	if !ok {
		t.Fatal("operation migration has no Down marker")
	}
	// This reduced launcher fixture has no signed User routines. Their
	// exact predecessor and replacement run on the full schema in the
	// migration round trip and the real managed-Up launcher tests.
	const repin = "SELECT kaname_reconcile._repin_operation_terminal_manifest_v1(true);"
	if strings.Count(up, repin) != 1 {
		t.Fatal("missing signed User transition")
	}
	return strings.Replace(up, repin, "", 1)
}

func installOperationGuardFixture(t *testing.T, owner *pgx.Conn) {
	t.Helper()
	up := operationMigrationFixture(t)
	statement := func(first, last string) string {
		t.Helper()
		_, rest, ok := strings.Cut(up, first)
		body, _, end := strings.Cut(rest, last)
		if !ok || !end {
			t.Fatalf("missing operation guard SQL starting at %q", first)
		}
		return first + body + last
	}
	_, err := owner.Exec(t.Context(), `CREATE TABLE kaname.operations(id text PRIMARY KEY,done boolean NOT NULL);`+
		statement("CREATE FUNCTION kaname.initialize_operation_execution()", "REVOKE ALL ON FUNCTION kaname.initialize_operation_execution() FROM PUBLIC;")+
		statement("CREATE FUNCTION kaname.guard_operation_terminal()", "REVOKE ALL ON FUNCTION kaname.guard_operation_terminal() FROM PUBLIC;")+
		statement("CREATE TRIGGER operation_execution_admission", "ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER operation_execution_terminal;"))
	if err != nil {
		t.Fatal(err)
	}
}

func checkReusedOperationEnrollment(t *testing.T, owner, admin *pgx.Conn, connect func(database, user, app string) *pgx.Conn) {
	t.Helper()
	ctx := t.Context()
	database := owner.Config().Database
	runtime, executor := "Operation Runtime "+database, "Operation Writer "+database
	identifier := func(name string) string { return pgx.Identifier{name}.Sanitize() }
	exec := func(c *pgx.Conn, query string, args ...any) {
		t.Helper()
		if _, err := c.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	var pair authorityCompletion
	for _, role := range []struct {
		name string
		oid  *uint32
	}{{runtime, &pair.runtimeOID}, {executor, &pair.executorOID}} {
		exec(admin, "CREATE ROLE "+identifier(role.name)+" LOGIN NOINHERIT")
		defer exec(admin, "DROP ROLE "+identifier(role.name))
		if err := owner.QueryRow(ctx, "SELECT oid FROM pg_catalog.pg_roles WHERE rolname::text=$1", role.name).Scan(role.oid); err != nil {
			t.Fatal(err)
		}
	}
	defer exec(owner, "DROP SCHEMA kaname_reconcile CASCADE; DROP SCHEMA kaname CASCADE; DROP TABLE public.goose_db_version")
	exec(owner, `
		CREATE SCHEMA kaname;
		CREATE SCHEMA kaname_reconcile;
		CREATE TABLE public.goose_db_version (id serial PRIMARY KEY, version_id bigint NOT NULL, is_applied boolean NOT NULL);
		CREATE TABLE kaname.delivery_protocol (singleton boolean PRIMARY KEY, response_review_pending boolean NOT NULL,
			generation uuid DEFAULT gen_random_uuid(), leased boolean DEFAULT true, pending boolean DEFAULT false);
		INSERT INTO kaname.delivery_protocol(singleton,response_review_pending) VALUES (true,false);
		CREATE TABLE kaname.operations (id text PRIMARY KEY, account_id text, done boolean, created_at timestamptz,
			metadata_type text, metadata_data bytea, error_code text, response_type text, principal_type text, principal_id text);
		CREATE TABLE kaname.operation_admissions (mirror boolean, target_type text);
		CREATE TABLE kaname.operation_live_instances (object_type text, object_id text);
		CREATE TABLE kaname.resource_mirror (object_type text, object_id text);
		CREATE TABLE kaname.authority_writer_protocol (singleton boolean PRIMARY KEY);
		CREATE TABLE kaname.authority_role_actor_login (singleton boolean PRIMARY KEY, runtime_oid oid,
			runtime_name name, role_oid oid, role_name name);
		CREATE FUNCTION kaname.authority_protocol_require_owner() RETURNS void LANGUAGE plpgsql AS $$
		BEGIN
			IF current_user<>session_user OR current_user::regrole::oid IS DISTINCT FROM
				(SELECT relowner FROM pg_class WHERE oid='kaname.authority_writer_protocol'::regclass) THEN
				RAISE insufficient_privilege;
			END IF;
		END $$;
		CREATE FUNCTION kaname.authority_protocol_drain() RETURNS void LANGUAGE plpgsql AS $$
		BEGIN
			IF pg_current_xact_id_if_assigned() IS NOT NULL OR NOT pg_try_advisory_xact_lock(184033,1282) THEN
				RAISE lock_not_available;
			END IF;
		END $$;
		CREATE FUNCTION kaname._authority_role_actor_ordinary_login_v1(actor oid) RETURNS boolean LANGUAGE sql AS $$
			SELECT EXISTS (SELECT FROM pg_roles WHERE oid=actor AND rolcanlogin AND NOT (rolsuper OR rolinherit))
		$$;
		CREATE FUNCTION kaname._authority_role_actor_login_current_v1() RETURNS jsonb LANGUAGE sql AS $$
			SELECT to_jsonb(role_name) FROM kaname.authority_role_actor_login
			WHERE singleton AND role_name=session_user AND current_setting('role')='none'
		$$;
		GRANT USAGE ON SCHEMA kaname TO `+identifier(runtime)+", "+identifier(executor)+`;
		GRANT SELECT ON kaname.delivery_protocol TO `+identifier(runtime))
	exec(owner, "INSERT INTO kaname.authority_role_actor_login VALUES (true,$1,$2,$3,$4)",
		pair.runtimeOID, runtime, pair.executorOID, executor)
	exec(owner, "INSERT INTO kaname.operations (id,done) VALUES ('prior-operation',true)")
	if err := ensureOperationEnrollment(ctx, owner, &pair); err != nil {
		t.Fatalf("previous schema must reuse the existing pair: %v", err)
	}
	exec(owner, "INSERT INTO goose_db_version (version_id,is_applied) VALUES ($1,true)", operationMigrationVersion)
	if err := ensureOperationEnrollment(ctx, owner, &pair); !errors.Is(err, errOperationEnrollmentSchema) {
		t.Fatalf("applied migration with missing objects should stop: %v", err)
	}
	exec(owner, "INSERT INTO goose_db_version (version_id,is_applied) VALUES ($1,false)", operationMigrationVersion)
	if err := ensureOperationEnrollment(ctx, owner, &pair); err != nil {
		t.Fatalf("rolled back migration should permit the previous schema: %v", err)
	}

	up := operationMigrationFixture(t)
	if err := pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('kaname.operation_attachment',$1,true)", os.Getenv("KANAME_OPERATION_WRITER_BINDING")); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, up); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO goose_db_version (version_id,is_applied) VALUES ($1,true)", operationMigrationVersion)
		return err
	}); err != nil {
		t.Fatalf("apply operation migration: %v", err)
	}
	check := func(want error) {
		t.Helper()
		if err := requireOperationEnrollment(ctx, owner, pair.runtimeOID, pair.executorOID); !errors.Is(err, want) {
			t.Fatalf("operation grant verification returned %v, want %v", err, want)
		}
	}
	check(errOperationEnrollmentPrivileges)

	// Unrelated write authority makes the whole installer transaction fail.
	// Its grants must not leak through the unsuccessful eligibility check.
	exec(owner, "GRANT UPDATE (done) ON kaname.operations TO "+identifier(executor))
	if err := ensureOperationEnrollment(ctx, owner, &pair); !errors.Is(err, errOperationEnrollmentPrivileges) {
		t.Fatalf("executor with direct write privileges should be rejected: %v", err)
	}
	exec(owner, "REVOKE UPDATE (done) ON kaname.operations FROM "+identifier(executor))
	check(errOperationEnrollmentPrivileges)
	if err := ensureOperationEnrollment(ctx, owner, &pair); err != nil {
		t.Fatalf("enroll the reused Gen1 pair: %v", err)
	}
	check(nil)
	t.Run("owner handoff binds role grants and migration history", func(t *testing.T) {
		checkOperationTransition(t, owner, runtime, executor, connect)
	})

	asRuntime := connect(database, runtime, "")
	defer asRuntime.Close(ctx)
	asExecutor := connect(database, executor, "")
	defer asExecutor.Close(ctx)
	var (
		instance string
		recorded bool
		intent   []byte
	)
	if err := asRuntime.QueryRow(ctx, "SELECT instance_id::text FROM kaname.operation_execution_instance").Scan(&instance); err != nil || instance == "" {
		t.Fatalf("runtime cannot read the operation instance: %v", err)
	}
	if err := asRuntime.QueryRow(ctx, "SELECT kaname.operation_revocation_intent_v1('absent',NULL,NULL)").Scan(&intent); err != nil || intent != nil {
		t.Fatalf("runtime cannot reach the operation intent function: %v", err)
	}
	const effect = "SELECT kaname.record_operation_effect_v1('absent',gen_random_uuid(),gen_random_uuid(),gen_random_uuid())"
	if err := asExecutor.QueryRow(ctx, effect).Scan(&recorded); err != nil || recorded {
		t.Fatalf("executor cannot reach the effect function: %v", err)
	}
	deny := func(conn *pgx.Conn, query string) {
		t.Helper()
		_, err := conn.Exec(ctx, query)
		var postgres *pgconn.PgError
		if !errors.As(err, &postgres) || postgres.SQLState() != "42501" {
			t.Fatalf("unexpected permission result: %v", err)
		}
	}
	deny(asRuntime, effect)
	deny(asRuntime, "SET ROLE "+identifier(executor))
	deny(asExecutor, "SELECT kaname.operation_revocation_intent_v1('absent',NULL,NULL)")
	deny(asExecutor, "SELECT kaname.install_operation_executor_v1(NULL,NULL)")

	// The healthy fast path does not take the installer drain on restart.
	exec(admin, "SELECT pg_advisory_lock(184033,1282)")
	if err := ensureOperationEnrollment(ctx, owner, &pair); err != nil {
		t.Errorf("repeat enrollment tried to drain the ready installation: %v", err)
	}
	exec(admin, "SELECT pg_advisory_unlock(184033,1282)")
	exec(owner, "GRANT EXECUTE ON FUNCTION kaname.record_operation_effect_v1(text,uuid,uuid,uuid) TO PUBLIC")
	check(errOperationEnrollmentPrivileges)
	if err := ensureOperationEnrollment(ctx, owner, &pair); err != nil {
		t.Fatalf("restore exclusive function grants: %v", err)
	}
	deny(asRuntime, effect)
	exec(owner, "DROP FUNCTION kaname.install_operation_executor_v1(regrole,regrole)")
	if err := ensureOperationEnrollment(ctx, owner, &pair); !errors.Is(err, errOperationEnrollmentSchema) {
		t.Fatalf("missing operation installer should stop preparation: %v", err)
	}
}

func checkOperationTransition(t *testing.T, owner *pgx.Conn, runtime, executor string, connect func(string, string, string) *pgx.Conn) {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	marker := filepath.Join(dir, "delivery-protocol-v1")
	for file, content := range map[string]string{
		marker: "1\n", filepath.Join(dir, responseReviewMarker): "1\n",
		filepath.Join(dir, operationManifestName): "20261227070000\n",
	} {
		if err := os.WriteFile(file, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	inspect := func() deliveryProtocolEvidence {
		t.Helper()
		e, err := deliveryProtocolResult(ctx, owner, marker, runtime, deliveryApproval{}, nil)
		if err != nil || e.ResponseReviewPending == nil {
			t.Fatalf("cannot inspect operation protocol: %v", err)
		}
		return e
	}
	review := func(e deliveryProtocolEvidence, during func()) (deliveryProtocolEvidence, error) {
		approval := deliveryApproval{generation: e.Generation, database: e.Database}
		return deliveryProtocolResult(ctx, owner, marker, runtime, approval, func(_ context.Context, a deliveryApproval) ([]string, error) {
			if !a.reviewPending {
				t.Fatal("approval should require prior writer isolation")
			}
			during()
			return []string{"current"}, nil
		})
	}
	unchanged := func() {}
	before := inspect()
	if !*before.ResponseReviewPending {
		t.Fatal("upgrade should require an owner handoff")
	}
	t.Run("pending approval cannot bind a different writer", func(t *testing.T) {
		t.Setenv("KANAME_OPERATION_WRITER_BINDING", strings.Repeat("2", 64))
		if err := checkOperationWriter(ctx, owner); !errors.Is(err, errOperationRestoreRequired) {
			t.Fatalf("pending writer preflight accepted the physical copy: %v", err)
		}
		if _, err := review(before, func() { t.Fatal("pending copy reached ordinary approval") }); !errors.Is(err, errOperationRestoreRequired) {
			t.Fatalf("a pending source was reassigned to another writer: %v", err)
		}
	})
	current, err := review(before, func() {
		exec(`INSERT INTO goose_db_version(version_id,is_applied) VALUES(20261227070000,false),(20261227070000,true)`)
	})
	if err != nil || !*current.ResponseReviewPending || current.Database == before.Database {
		t.Fatalf("approval survived a change of migration history: %v", err)
	}
	other := connect(owner.Config().Database, executor, "previous-writer")
	if _, err := review(current, unchanged); !errors.Is(err, errResponseReviewSessions) {
		t.Fatalf("previous writer session was not accounted for: %v", err)
	}
	if err := other.Close(ctx); err != nil {
		t.Fatal(err)
	}
	for _, guard := range []string{"operation_execution_admission", "operation_execution_terminal"} {
		if _, err := review(current, func() { exec("ALTER TABLE kaname.operations DISABLE TRIGGER " + guard) }); err == nil ||
			!*inspect().ResponseReviewPending {
			t.Fatalf("activation ignored disabled %s: %v", guard, err)
		}
		exec("ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER " + guard)
	}
	const terminal = "kaname.guard_operation_terminal()"
	var original string
	if err := owner.QueryRow(ctx, "SELECT pg_get_functiondef($1::regprocedure)", terminal).Scan(&original); err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct{ alter, restore string }{
		{"GRANT EXECUTE ON FUNCTION " + terminal + " TO PUBLIC", "REVOKE EXECUTE ON FUNCTION " + terminal + " FROM PUBLIC"},
		{"ALTER FUNCTION " + terminal + " SECURITY INVOKER", original},
		{strings.Replace(original, "RETURN NULL;", "RETURN NEW;", 1), original},
	} {
		if change.alter == original {
			t.Fatal("terminal function was not changed")
		}
		if _, err := review(current, func() { exec(change.alter) }); err == nil ||
			!*inspect().ResponseReviewPending {
			t.Fatalf("activation ignored a changed terminal function: %v", err)
		}
		exec(change.restore)
	}
	f := "kaname.record_operation_effect_v1(text,uuid,uuid,uuid)"
	role := pgx.Identifier{executor}.Sanitize()
	if _, err := review(current, func() { exec("REVOKE EXECUTE ON FUNCTION " + f + " FROM " + role) }); err == nil ||
		!*inspect().ResponseReviewPending {
		t.Fatalf("activation ignored a changed executor grant: %v", err)
	}
	exec("GRANT EXECUTE ON FUNCTION " + f + " TO " + role)
	active, err := review(current, unchanged)
	if err != nil || *active.ResponseReviewPending || active.Database != inspect().Database {
		t.Fatalf("valid enrollment was not activated: %v", err)
	}
	if err := checkOperationWriter(ctx, owner); err != nil {
		t.Fatalf("the active writer must survive a restart: %v", err)
	}
	exec("ALTER TABLE kaname.operations ENABLE TRIGGER operation_execution_terminal")
	if err := checkOperationWriter(ctx, owner); !errors.Is(err, errOperationRestoreRequired) {
		t.Fatalf("an active writer accepted a non-ALWAYS trigger: %v", err)
	}
	exec("ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER operation_execution_terminal")
	t.Run("a different installation cannot adopt a physical copy", func(t *testing.T) {
		t.Setenv("KANAME_OPERATION_WRITER_BINDING", strings.Repeat("2", 64))
		if err := checkOperationWriter(ctx, owner); !errors.Is(err, errOperationRestoreRequired) {
			t.Fatalf("writer binding preflight accepted the physical copy: %v", err)
		}
		if _, err := review(active, func() { t.Fatal("generic approval on a copy") }); !errors.Is(err, errOperationRestoreRequired) {
			t.Fatalf("a new attachment reused a previous approval: %v", err)
		}
	})
	exec("UPDATE kaname.delivery_protocol SET operation_timeline='FFFFFFFF'")
	if err := checkOperationWriter(ctx, owner); !errors.Is(err, errOperationRestoreRequired) {
		t.Fatalf("initializer adopted an unreviewed timeline: %v", err)
	}
	if _, err := review(active, func() { t.Fatal("ordinary review on an unconfirmed timeline") }); !errors.Is(err, errOperationRestoreRequired) {
		t.Fatalf("activation crossed an unreviewed timeline: %v", err)
	}
	exec("UPDATE kaname.delivery_protocol SET operation_timeline=(SELECT primary_timeline FROM kaname.operation_execution_instance)")
	exec("UPDATE kaname.delivery_protocol SET operation_seal=gen_random_uuid(),leased=false,pending=false,response_review_pending=true,operation_approved_epoch=NULL")
	if err := checkOperationWriter(ctx, owner); !errors.Is(err, errOperationRestoreRequired) {
		t.Fatalf("sealed source or physical copy started a writer: %v", err)
	}
	if _, err := review(active, func() { t.Fatal("generic approval on a sealed source") }); !errors.Is(err, errOperationRestoreRequired) {
		t.Fatalf("ordinary approval reopened a sealed writer: %v", err)
	}
	exec("UPDATE kaname.delivery_protocol SET operation_seal=NULL,leased=true")
	exec("UPDATE kaname.delivery_protocol SET response_review_pending=true")
	beforeCopy := inspect()
	copyState, err := review(beforeCopy, func() { exec("REFRESH MATERIALIZED VIEW kaname_reconcile.operation_execution_origin") })
	if err != nil || !*copyState.ResponseReviewPending || beforeCopy.Database == copyState.Database {
		t.Fatalf("approval survived a logical restore during handoff: %v", err)
	}
	if err := checkOperationWriter(ctx, owner); !errors.Is(err, errOperationRestoreRequired) {
		t.Fatalf("logical restore passed writer preflight: %v", err)
	}
	if got, err := review(copyState, func() { t.Fatal("generic review reached the restored database") }); err != nil ||
		!*got.ResponseReviewPending || got.Database != copyState.Database {
		t.Fatalf("ordinary review adopted copied operation attempts: %v", err)
	}
}
