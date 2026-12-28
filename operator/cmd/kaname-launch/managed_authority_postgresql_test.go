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

	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
	"github.com/jackc/pgx/v5"
)

func TestManagedAuthorityWithRealMigrator(t *testing.T) {
	dsn := os.Getenv("KANAME_MANAGED_UP_TEST_DSN")
	migrator := os.Getenv("KANAME_MANAGED_UP_TEST_EXECUTABLE")
	marker := os.Getenv("KANAME_MANAGED_UP_TEST_MARKER")
	if dsn == "" || migrator == "" || marker == "" {
		t.Skip("requires the isolated PostgreSQL fixture from TestManagedAuthorityRealLauncherPostgreSQL")
	}
	t.Setenv(initialization.WriterBindingEnv, strings.Repeat("b", 64))
	t.Setenv(managedUpEnv, "inherited-invalid-up")
	t.Setenv(managedAuthorityEnv, "inherited-invalid-authority")
	t.Setenv(bootstrapVerifierSHAEnv, "")
	versions, err := readOperationManifestFile(filepath.Join(filepath.Dir(marker), operationManifestName))
	if err != nil || len(versions) == 0 {
		t.Fatal("the fixture needs the real migration manifest")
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
	exec := func(conn *pgx.Conn, statement string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, statement, args...); err != nil {
			t.Fatalf("execute the PostgreSQL fixture statement: %v", err)
		}
	}
	admin := connect(dsn)
	var pgVersion int
	if err := admin.QueryRow(ctx, `SELECT pg_catalog.current_setting('server_version_num')::int / 10000`).
		Scan(&pgVersion); err != nil || pgVersion != 16 {
		t.Fatalf("the managed authority fixture must run on PostgreSQL 16: %v", err)
	}
	const runtimeRole, writerRole = "managed_authority_runtime", "managed_authority_writer"
	const writerPassword = "managed_authority_fixture"
	exec(admin, "CREATE ROLE "+runtimeRole+" LOGIN NOINHERIT")
	exec(admin, "CREATE ROLE "+writerRole+" LOGIN NOINHERIT PASSWORD '"+writerPassword+"'")

	newDatabase := func(name string) (string, string, *pgx.Conn, *operationBootstrap, managedUpHandoff) {
		t.Helper()
		exec(admin, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize())
		address, err := url.Parse(dsn)
		if err != nil {
			t.Fatal("invalid fixture database address")
		}
		address.Path = "/" + name
		query := address.Query()
		query.Set("search_path", "kaname,public")
		address.RawQuery = query.Encode()
		ownerDSN := address.String()
		address.User = url.UserPassword(writerRole, writerPassword)
		executorDSN := address.String()
		parent := connect(ownerDSN)
		access, err := scanDatabaseAccess(parent.QueryRow(ctx, databaseAccessQuery))
		if err != nil {
			t.Fatalf("identify the fixture parent: %v", err)
		}
		owner := access.evidence
		b := &operationBootstrap{
			owner: owner, versions: versions,
			runtime:  databaseEvidence{User: runtimeRole, Target: owner.Target},
			executor: databaseEvidence{User: writerRole, Target: owner.Target},
		}
		if err := parent.QueryRow(ctx, `SELECT $1::text::regrole::oid, $2::text::regrole::oid`, runtimeRole, writerRole).
			Scan(&b.runtime.Target.RoleOID, &b.executor.Target.RoleOID); err != nil {
			t.Fatalf("identify the fixture roles: %v", err)
		}
		if err := acquireInitializationLocks(ctx, parent, true); err != nil {
			t.Fatal(err)
		}
		var completed managedUpHandoff
		if err := migrateUnderInitializationLock(ctx, parent, b, marker, func(ctx context.Context, h *managedUpHandoff) error {
			if h == nil || h.Reserved {
				return errors.New("expected managed Up without a reserved import")
			}
			completed = *h
			command := migratorCommand(ctx, ownerDSN, "", "up")
			command.Path, command.Args[0] = migrator, migrator
			return runManagedMigrator(ctx, command, *h)
		}); err != nil {
			t.Fatal(err)
		}
		return ownerDSN, executorDSN, parent, b, completed
	}
	aOwner, aWriter, parent, bootstrap, completed := newDatabase("managed_authority_a")
	bOwner, bWriter, other, _, _ := newDatabase("managed_authority_b")
	if err := other.Close(ctx); err != nil {
		t.Fatal(err)
	}
	a, b := connect(aOwner), connect(bOwner)

	exec(a, `SELECT pg_catalog.pg_advisory_lock($1,$2)`, initializationLockNamespace, authorityHandoffKey)
	type handoffResult struct {
		ticket *managedAuthorityHandoff
		err    error
	}
	handoffReady := make(chan handoffResult, 1)
	go func() {
		ticket, err := prepareManagedAuthority(ctx, parent, bootstrap, completed)
		handoffReady <- handoffResult{ticket, err}
	}()
	waitManagedUpSQL(t, a, `SELECT EXISTS (SELECT FROM pg_catalog.pg_locks
		WHERE locktype='advisory' AND pid=$1::integer AND objsubid=2 AND classid=$2::oid AND objid=$3::oid
			AND mode='ExclusiveLock' AND NOT granted)`, completed.ParentPID, uint32(initializationLockNamespace), uint32(authorityHandoffKey))
	exec(a, `SELECT pg_catalog.pg_advisory_unlock($1,$2)`, initializationLockNamespace, authorityHandoffKey)
	handoff := <-handoffReady
	authority := handoff.ticket
	if handoff.err != nil || !authority.Up.Reserved || bootstrap.reserved {
		t.Fatalf("managed authority handoff after an unreserved Up: %v", handoff.err)
	}
	grant := managedAuthorityOwner{Conn: parent, handoff: authority, parent: true}
	if err := grantVersionReader(ctx, grant, runtimeRole); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		conn *pgx.Conn
		want bool
	}{{a, true}, {b, false}} {
		var granted bool
		if err := check.conn.QueryRow(ctx, `SELECT
			pg_catalog.has_column_privilege($1,'goose_db_version','version_id','SELECT')
			AND pg_catalog.has_column_privilege($1,'goose_db_version','is_applied','SELECT')`, runtimeRole).
			Scan(&granted); err != nil || granted != check.want {
			t.Fatalf("schema version grants escaped the admitted database: %v", err)
		}
	}
	snapshot := func(conn *pgx.Conn) string {
		t.Helper()
		var state string
		if err := conn.QueryRow(ctx, `SELECT pg_catalog.jsonb_build_array(
			(SELECT phase FROM ONLY kaname.authority_semantic_identity WHERE singleton),
			(SELECT count(*) FROM ONLY kaname.authority_bundle_handoff),
			(SELECT count(*) FROM ONLY kaname.catalog_verb),
			(SELECT count(*) FROM ONLY kaname.roles),
			(SELECT count(*) FROM ONLY kaname.authority_role_actor_login),
			(SELECT count(*) FROM ONLY kaname.authority_module_seed_approval),
			pg_catalog.has_schema_privilege($1,'kaname','USAGE'),
			pg_catalog.has_column_privilege($1,'goose_db_version','version_id','SELECT'),
			pg_catalog.has_column_privilege($1,'goose_db_version','is_applied','SELECT'),
			pg_catalog.has_function_privilege($1,'kaname.account_access_lock(text,text,text,boolean)','EXECUTE'))::text`, runtimeRole).
			Scan(&state); err != nil {
			t.Fatalf("read the authority fixture state: %v", err)
		}
		return state
	}
	runAuthority := func(ctx context.Context, ticket *managedAuthorityHandoff, ownerDSN, writerDSN, action string, args ...string) (string, error) {
		command, err := newAuthorityCommand(ctx, ticket, ownerDSN, writerDSN, action, args...)
		if err != nil {
			return "", err
		}
		command.Path, command.Args[0] = migrator, migrator
		output, err := command.CombinedOutput()
		return string(output), err
	}
	expectTargetRejection := func(output string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(output, "target or LOGIN differs from the initialization handoff") {
			t.Fatalf("the actual authority command failed to fence the switched target: %v\n%s", err, output)
		}
	}
	bootstrapArgs := []string{"--runtime-role", runtimeRole, "--image-only"}
	aBefore, bBefore := snapshot(a), snapshot(b)
	if err := parent.Ping(ctx); err != nil {
		t.Fatal("the original primary session must still be alive")
	}
	if err := prepareAuthorityAfterImport(ctx, bOwner, aWriter, runtimeRole, writerRole, authority,
		bootstrap.verifyAuthority); !errors.Is(err, errManagedAuthorityTarget) {
		t.Fatalf("launcher accepted a switched owner database: %v", err)
	}
	if err := prepareAuthorityAfterImport(ctx, aOwner, bWriter, runtimeRole, writerRole, authority,
		bootstrap.verifyAuthority); !errors.Is(err, errManagedAuthorityTarget) {
		t.Fatalf("launcher accepted a switched executor database: %v", err)
	}
	output, err := runAuthority(ctx, authority, bOwner, "", "bootstrap", bootstrapArgs...)
	expectTargetRejection(output, err)
	wrongPrimary := *authority
	wrongPrimary.Up.PostmasterMicros--
	output, err = runAuthority(ctx, &wrongPrimary, aOwner, "", "bootstrap", bootstrapArgs...)
	expectTargetRejection(output, err)
	wrongRuntime := *authority
	wrongRuntime.Runtime.OID = ^uint32(0)
	output, err = runAuthority(ctx, &wrongRuntime, aOwner, "", "bootstrap", bootstrapArgs...)
	expectTargetRejection(output, err)
	if snapshot(a) != aBefore || snapshot(b) != bBefore {
		t.Fatal("a rejected connection caused authority or runtime grants")
	}

	// Prove that B would accept the same initialization action from an
	// explicitly connected operator. All following managed actions target it
	// only after it has the valid prepared bundle and catalog.
	if output, err := runAuthority(ctx, nil, bOwner, "", "bootstrap", bootstrapArgs...); err != nil {
		t.Fatalf("set up the different database as a viable target: %v\n%s", err, output)
	}
	bBefore = snapshot(b)
	for _, action := range []string{"activate", "apply-module-roles", "stage-module-seed"} {
		args := []string{"--image-only"}
		if action != "activate" {
			args = append(args, "--gen1")
		}
		output, err := runAuthority(ctx, authority, bOwner, "", action, args...)
		expectTargetRejection(output, err)
	}
	if snapshot(b) != bBefore {
		t.Fatal("the viable switched database received an authority phase, role or seed change")
	}
	if output, err := runAuthority(ctx, authority, aOwner, "", "bootstrap", bootstrapArgs...); err != nil {
		t.Fatalf("bootstrap the admitted database: %v\n%s", err, output)
	}
	if output, err := runAuthority(ctx, authority, aOwner, "", "apply-module-roles", "--gen1", "--image-only"); err != nil {
		t.Fatalf("apply image roles on the admitted database: %v\n%s", err, output)
	}

	aBefore = snapshot(a)
	output, err = runAuthority(ctx, authority, aOwner, bWriter, "enroll-credential-writers",
		"--gen1", "--image-only", "--runtime-role", runtimeRole, "--executor-role", writerRole,
		"--executor-dsn-from-env", authorityExecutorDSNEnv)
	expectTargetRejection(output, err)
	if snapshot(a) != aBefore || snapshot(b) != bBefore {
		t.Fatal("a switched enrollment executor caused an owner or executor effect")
	}

	// Pause actual activation after a row mutation, then revoke only the
	// parent's challenge while the session remains live with INIT and AUTH.
	const pause int64 = 3132852245364011874
	exec(a, fmt.Sprintf(`CREATE FUNCTION public.pause_managed_authority_test() RETURNS trigger
		LANGUAGE plpgsql AS $$BEGIN PERFORM pg_catalog.pg_advisory_xact_lock(%d::bigint); RETURN NEW; END$$;
		CREATE TRIGGER pause_managed_authority_test AFTER UPDATE ON kaname.authority_semantic_identity
		FOR EACH ROW EXECUTE FUNCTION public.pause_managed_authority_test();
		CREATE TABLE public.managed_authority_probe (probe integer);`, pause))
	exec(a, `SELECT pg_catalog.pg_advisory_lock($1::bigint)`, pause)
	work, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	type result struct {
		output string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		output, err := runAuthority(work, authority, aOwner, "", "activate", "--image-only")
		done <- result{output, err}
	}()
	waitManagedUpSQL(t, a, `SELECT EXISTS (SELECT FROM pg_catalog.pg_locks
		WHERE locktype='advisory' AND objsubid=1 AND classid=$1::oid AND objid=$2::oid AND NOT granted)`,
		uint32(pause>>32), uint32(uint64(pause)&0xffffffff))
	localOwner := connect(aOwner)
	local, err := (managedAuthorityOwner{Conn: localOwner, handoff: authority}).Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Rollback(ctx)
	if _, err := local.Exec(ctx, `INSERT INTO public.managed_authority_probe VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	var released bool
	if err := parent.QueryRow(ctx, `SELECT pg_catalog.pg_advisory_unlock($1::bigint)`, authority.Up.Challenge).
		Scan(&released); err != nil || !released {
		t.Fatalf("revoke the initialization handoff: %v", err)
	}
	if err := parent.Ping(ctx); err != nil {
		t.Fatal("the parent session must survive challenge revocation")
	}
	if err := local.Commit(ctx); !errors.Is(err, errInitializationLockLost) {
		t.Fatalf("local owner transaction escaped its commit fence: %v", err)
	}
	var noProbe bool
	if err := a.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM public.managed_authority_probe)`).
		Scan(&noProbe); err != nil || !noProbe {
		t.Fatalf("a local owner effect survived challenge revocation: %v", err)
	}
	exec(a, `SELECT pg_catalog.pg_advisory_unlock($1::bigint)`, pause)
	select {
	case child := <-done:
		if child.err == nil || !strings.Contains(child.output, "parent no longer holds the initialization handoff") {
			t.Fatalf("activation was not rolled back by its commit fence: %v\n%s", child.err, child.output)
		}
	case <-work.Done():
		t.Fatal("activation did not finish after losing its handoff")
	}
	if snapshot(a) != aBefore || snapshot(b) != bBefore {
		t.Fatal("activation committed an effect after its parent handoff was revoked")
	}
}
