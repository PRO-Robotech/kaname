// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build operator_managed_up_pg

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/kaname/operator/internal/dborigin"
	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
)

func TestManagedUpProvisionedOperationBootstrapTail(t *testing.T) {
	testManagedUpProvisionedOperationBootstrapTail(t, 0)
}

func TestManagedUpProvisionedOperationBootstrapTailFrom210(t *testing.T) {
	testManagedUpProvisionedOperationBootstrapTail(t, 210)
}

func TestManagedUpProvisionedOperationBootstrapTailFrom211(t *testing.T) {
	testManagedUpProvisionedOperationBootstrapTail(t, 211)
}

func testManagedUpProvisionedOperationBootstrapTail(t *testing.T, from int) {
	t.Helper()
	baseDSN := os.Getenv("KANAME_MANAGED_UP_TEST_DSN")
	migrator := os.Getenv("KANAME_MANAGED_UP_TEST_EXECUTABLE")
	marker := os.Getenv("KANAME_MANAGED_UP_TEST_MARKER")
	if baseDSN == "" || migrator == "" || marker == "" {
		t.Skip("requires the isolated PostgreSQL fixture from TestManagedUpRealLauncherPostgreSQL")
	}
	logPath := os.Getenv("KANAME_MANAGED_UP_TEST_TERMINATION_LOG")
	if logPath == "" || logPath != terminationLog || migrator != migratorPath || marker != deliveryProtocolMarker ||
		terminationLog == "/dev/termination-log" || migratorPath == "/usr/local/bin/kaname-migrator" ||
		deliveryProtocolMarker == "/usr/local/share/kaname/delivery-protocol-v1" {
		t.Fatal("the launcher fixture must relocate the installed paths to its temporary files")
	}
	const registrationSIEM int64 = 20261228044329
	const providerReplacement int64 = 20261228044332
	const bindingEmptyAccount int64 = 20261228044335
	const bindingProjectProjection int64 = 20261228044338
	versions, err := readOperationManifest()
	if err != nil {
		t.Fatal(err)
	}
	boundary := slices.Index(versions, operationMigrationVersion)
	tail := []int64{registrationSIEM, providerReplacement, bindingEmptyAccount, bindingProjectProjection}
	if boundary == -1 || len(versions) <= boundary+len(tail) ||
		!slices.Equal(versions[boundary+1:boundary+1+len(tail)], tail) {
		t.Fatal("the fixture needs the operation migration and the four following release migrations")
	}
	address, err := url.Parse(baseDSN)
	if err != nil {
		t.Fatal("invalid fixture database address")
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
	execSQL := func(t *testing.T, conn *pgx.Conn, statement string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(t.Context(), statement, args...); err != nil {
			t.Fatalf("prepare the PostgreSQL fixture: %v", err)
		}
	}
	const (
		installation = "managed-up-tail-test"
		creationID   = "bc54a7e1-2071-43da-b997-fe2b680c50ad"
		password     = "managed_up_tail_fixture"
		stopAfter208 = "kaname-managed-up-tail-stop-208"
		stopAfter209 = "kaname-managed-up-tail-stop-209"
		stopAfter210 = "kaname-managed-up-tail-stop-210"
		stopAfter211 = "kaname-managed-up-tail-stop-211"
	)
	ownerName, runtimeName, writerName := "managed_up_tail_owner", "managed_up_tail_runtime", "managed_up_tail_writer"
	if from != 0 {
		suffix := fmt.Sprintf("_%d", from)
		ownerName += suffix
		runtimeName += suffix
		writerName += suffix
	}
	binding := strings.Repeat("f", 64)
	t.Setenv("KANAME_INITIALIZER_CNPG", "true")
	t.Setenv("KANAME_INSTALLATION_UID", installation)
	t.Setenv("KANAME_INITIALIZER_REVISION", "managed-up-tail-release")
	t.Setenv(bootstrapVerifierSHAEnv, "")
	t.Setenv(deliveryGenerationEnv, "")
	t.Setenv(deliveryDatabaseEnv, "")
	t.Setenv(initialization.CreationIDEnv, creationID)
	t.Setenv(initialization.WriterBindingEnv, binding)

	admin := connect(t, baseDSN)
	var pgVersion int
	err = admin.QueryRow(t.Context(), "SELECT pg_catalog.current_setting('server_version_num')::int / 10000").Scan(&pgVersion)
	if err != nil || pgVersion != 16 {
		t.Fatalf("the managed Up tail fixture requires PostgreSQL 16: %v", err)
	}
	for _, name := range []string{ownerName, runtimeName, writerName} {
		execSQL(t, admin, "CREATE ROLE "+pgx.Identifier{name}.Sanitize()+" LOGIN NOINHERIT PASSWORD '"+password+"'")
	}
	provision, err := dborigin.ProvisionedSQL(installation, creationID)
	if err != nil {
		t.Fatal(err)
	}
	newDatabase := func(t *testing.T, name string) (*pgx.Conn, func(role, application string) string) {
		t.Helper()
		database := "managed_up_tail_" + name
		t.Setenv("KANAME_PG_DATABASE", database)
		execSQL(t, admin, "CREATE DATABASE "+pgx.Identifier{database}.Sanitize()+" OWNER "+pgx.Identifier{ownerName}.Sanitize()+" TEMPLATE template0")
		target := *address
		target.Path = "/" + database
		params := target.Query()
		params.Set("search_path", "kaname,public")
		target.RawQuery = params.Encode()
		observer := connect(t, target.String())
		execSQL(t, observer, provision)
		return observer, func(role, application string) string {
			dsn := target
			dsn.User = url.UserPassword(role, password)
			params := dsn.Query()
			params.Set("application_name", application)
			dsn.RawQuery = params.Encode()
			return dsn.String()
		}
	}

	// Cancel a DDL statement in the next real migration. A sequence records
	// that the interruption was reached even though Goose rolls back the SQL.
	// Install the fixture only after the launcher has reserved the clean DB.
	installInterruption := func(t *testing.T, observer *pgx.Conn) {
		t.Helper()
		execSQL(t, observer, `CREATE SEQUENCE public.managed_up_tail_interruptions;
			GRANT USAGE ON SEQUENCE public.managed_up_tail_interruptions TO `+pgx.Identifier{ownerName}.Sanitize()+`;
			CREATE FUNCTION public.managed_up_tail_interrupt() RETURNS event_trigger
			LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $fixture$
			DECLARE
				application text := current_setting('application_name');
				head bigint;
			BEGIN
				IF application NOT IN ('kaname-managed-up-tail-stop-208','kaname-managed-up-tail-stop-209',
					'kaname-managed-up-tail-stop-210','kaname-managed-up-tail-stop-211') OR
					to_regclass('public.goose_db_version') IS NULL THEN
					RETURN;
				END IF;
				SELECT max(version_id) INTO head FROM ONLY public.goose_db_version WHERE is_applied;
				IF (application='kaname-managed-up-tail-stop-208' AND head=20261228044326) OR
					(application='kaname-managed-up-tail-stop-209' AND head=20261228044329) OR
					(application='kaname-managed-up-tail-stop-210' AND head=20261228044332) OR
					(application='kaname-managed-up-tail-stop-211' AND head=20261228044335) THEN
					PERFORM nextval('public.managed_up_tail_interruptions');
					RAISE SQLSTATE '57014' USING MESSAGE='fixture interrupted the next migration';
				END IF;
			END
			$fixture$;
			CREATE EVENT TRIGGER managed_up_tail_interrupt ON ddl_command_start WHEN TAG IN ('CREATE FUNCTION')
				EXECUTE FUNCTION public.managed_up_tail_interrupt();`)
	}
	openBootstrap := func(t *testing.T, dsn func(string, string) string) (*pgx.Conn, *operationBootstrap) {
		t.Helper()
		ctx := t.Context()
		lock, owner, err := openCheckedConnection(ctx, dsn(ownerName, ""), migratorDatabaseRole)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = lock.Close(context.Background()) })
		runtime, err := checkConnection(ctx, dsn(runtimeName, ""), runtimeDatabaseRole)
		if err != nil {
			t.Fatal(err)
		}
		writer, err := checkConnection(ctx, dsn(writerName, ""), roleWriterDatabaseRole)
		if err != nil {
			t.Fatal(err)
		}
		bootstrap, err := newOperationBootstrap(owner, runtime, writer, versions)
		if err != nil {
			t.Fatal(err)
		}
		return lock, bootstrap
	}
	reportInterruption := func(t *testing.T, observer *pgx.Conn, wantHead int64, wantHits int) {
		t.Helper()
		head, hits := int64(-1), -1
		if err := observer.QueryRow(t.Context(), `SELECT coalesce(max(version_id),0)
			FROM ONLY public.goose_db_version WHERE is_applied`).Scan(&head); err != nil {
			head = -1
		}
		if err := observer.QueryRow(t.Context(), `SELECT CASE WHEN is_called THEN last_value ELSE 0 END
			FROM public.managed_up_tail_interruptions`).Scan(&hits); err != nil {
			hits = -1
		}
		t.Logf("migration interruption expected-head=%d observed-head=%d expected-count=%d observed-count=%d",
			wantHead, head, wantHits, hits)
	}
	interruptFreshUp := func(t *testing.T, observer *pgx.Conn, dsn func(string, string) string, application string, head int64) {
		t.Helper()
		ctx := t.Context()
		lock, bootstrap := openBootstrap(t, dsn)
		defer lock.Close(ctx)
		if err := acquireInitializationLocks(ctx, lock, true); err != nil {
			t.Fatal(err)
		}
		err := migrateUnderInitializationLock(ctx, lock, bootstrap, marker, func(ctx context.Context, handoff *managedUpHandoff) error {
			if handoff == nil || !handoff.Reserved || handoff.Ledger != "" || handoff.Binding != binding {
				return errors.New("expected an empty journal and a reserved managed Up handoff")
			}
			installInterruption(t, observer)
			return runManagedMigrator(ctx, migratorCommand(ctx, dsn(ownerName, application), "", "up"), *handoff)
		})
		if err == nil {
			reportInterruption(t, observer, head, 1)
			t.Fatal("fresh Up reached the end of the migration tail without the expected interruption")
		}
	}
	type witness struct {
		ledger, generation, instance, epoch string
	}
	requireHistory := func(t *testing.T, observer *pgx.Conn, want []int64, interruptions int) {
		t.Helper()
		var history []int64
		err := observer.QueryRow(t.Context(), `SELECT ARRAY(SELECT version_id FROM ONLY public.goose_db_version
			WHERE version_id<>0 AND is_applied ORDER BY id)`).Scan(&history)
		if err != nil || !slices.Equal(history, want) {
			reportInterruption(t, observer, want[len(want)-1], interruptions)
			t.Fatalf("committed Goose journal differs at version %d: %v", want[len(want)-1], err)
		}
	}
	requireInterruptions := func(t *testing.T, observer *pgx.Conn, through int64, want int) {
		t.Helper()
		var hits int
		err := observer.QueryRow(t.Context(), `SELECT CASE WHEN is_called THEN last_value ELSE 0 END
			FROM public.managed_up_tail_interruptions`).Scan(&hits)
		if err != nil || hits != want {
			reportInterruption(t, observer, through, want)
			t.Fatalf("want %d migration interruption(s), got %d: %v", want, hits, err)
		}
	}
	checkpoint := func(t *testing.T, observer *pgx.Conn, through int64, interruptions int) witness {
		t.Helper()
		ctx := t.Context()
		var observed witness
		var exact, fenced, unprepared bool
		err := observer.QueryRow(ctx, `SELECT c.migration_ledger,p.generation::text,c.operation_instance::text,c.operation_epoch::text,
			c.phase='migrated' AND c.target_version=$1 AND c.provisioning_id=$2::uuid AND
				c.migration_ledger=`+operationLedgerStamp+`
				AND (c.operation_instance,c.operation_epoch)=(p.operation_instance,p.operation_epoch)
				AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
				AND p.operation_attachment=$3,
			p.leased AND NOT p.pending AND p.response_review_pending AND p.operation_approved_epoch IS NULL AND p.operation_seal IS NULL,
			NOT pg_catalog.has_column_privilege($4,'public.goose_db_version','version_id','SELECT')
				AND NOT pg_catalog.has_column_privilege($4,'public.goose_db_version','is_applied','SELECT')
				AND NOT EXISTS (SELECT FROM ONLY kaname.authority_role_actor_login)
			FROM ONLY kaname_bootstrap.creation c CROSS JOIN ONLY kaname.delivery_protocol p WHERE c.singleton AND p.singleton`,
			operationMigrationVersion, creationID, binding, runtimeName).Scan(&observed.ledger, &observed.generation, &observed.instance,
			&observed.epoch, &exact, &fenced, &unprepared)
		if err != nil || !exact || !fenced || !unprepared {
			reportInterruption(t, observer, through, interruptions)
			t.Fatalf("version %d was not visible with its exact migrated witness, fence and unprepared authority: %v", through, err)
		}
		requireHistory(t, observer, versions[:slices.Index(versions, through)+1], interruptions)
		requireInterruptions(t, observer, through, interruptions)
		return observed
	}
	const insertOperation = `INSERT INTO kaname.operations (id,description) VALUES ($1,'synthetic managed Up admission')`
	requireClosedAdmission := func(ctx context.Context, login, observer *pgx.Conn, id string) error {
		_, err := login.Exec(ctx, insertOperation, id)
		var postgres *pgconn.PgError
		if !errors.As(err, &postgres) || postgres.Code != "55000" || postgres.ConstraintName != "operation_admission_closed" {
			return fmt.Errorf("expected the operation admission fence for %s: %v", id, err)
		}
		var exists bool
		if err := observer.QueryRow(ctx, `SELECT EXISTS (SELECT FROM ONLY kaname.operations WHERE id=$1)`, id).Scan(&exists); err != nil || exists {
			return fmt.Errorf("refused operation %s left a row: %v", id, err)
		}
		return nil
	}
	initializeDB := func(t *testing.T, observer *pgx.Conn, dsn func(string, string) string, application, ledger string,
		reserved, fenced bool,
	) error {
		t.Helper()
		ctx := t.Context()
		if err := os.Remove(logPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		lock, bootstrap := openBootstrap(t, dsn)
		defer lock.Close(ctx)
		preparationStarted := false
		err := withInitializationLock(ctx, lock, bootstrap, dsn(ownerName, application),
			func(ctx context.Context, handoff *managedAuthorityHandoff) error {
				preparationStarted = true
				if application != "" {
					return errors.New("authority preparation started before the intended migration interruption")
				}
				if handoff == nil || !handoff.Up.Reserved || handoff.Up.Ledger != ledger ||
					handoff.Up.Binding != binding || bootstrap.reserved != reserved {
					return errors.New("unexpected reservation, grant handoff or migration starting journal")
				}
				runtime := connect(t, dsn(runtimeName, ""))
				defer runtime.Close(ctx)
				var head int64
				err := runtime.QueryRow(ctx, `SELECT max(version_id) FROM ONLY public.goose_db_version WHERE is_applied`).Scan(&head)
				if err != nil || head != versions[len(versions)-1] {
					return fmt.Errorf("runtime cannot read the completed journal through its version grant: %v", err)
				}
				var id int
				err = runtime.QueryRow(ctx, `SELECT id FROM ONLY public.goose_db_version LIMIT 1`).Scan(&id)
				var postgres *pgconn.PgError
				if !errors.As(err, &postgres) || postgres.Code != "42501" {
					return fmt.Errorf("the version grant must be limited to the version columns: %v", err)
				}
				ownerDSN, executorDSN := dsn(ownerName, ""), dsn(writerName, "")
				err = prepareAuthorityAfterImport(ctx, ownerDSN, executorDSN, runtimeName, writerName, handoff, bootstrap.verifyAuthority)
				if err != nil {
					return err
				}
				owner := connect(t, ownerDSN)
				defer owner.Close(ctx)
				if _, err := bootstrap.authority(ctx, owner); err != nil {
					return fmt.Errorf("verify the prepared authority before finishing: %w", err)
				}
				if fenced {
					return requireClosedAdmission(ctx, runtime, observer, "before-initialization-finish")
				}
				return nil
			})
		if application != "" && (preparationStarted || bootstrap.reserved != reserved) {
			t.Fatal("an interrupted managed Up reached authority preparation or had an unexpected reservation")
		}
		if err == nil && !preparationStarted {
			t.Fatal("database initialization returned success without preparing authority")
		}
		return err
	}
	type initializedState struct {
		witness
		proofRow, protocolRow, deliveryDatabase string
	}
	requireInitialized := func(t *testing.T, observer *pgx.Conn, phase string, before witness, interruptions int) initializedState {
		t.Helper()
		var state initializedState
		var actualPhase string
		var sameOrigin, proofOK bool
		err := observer.QueryRow(t.Context(), `SELECT c.phase,`+operationLedgerStamp+`,
			p.generation::text,p.operation_instance::text,p.operation_epoch::text,c.xmin::text,p.xmin::text,
			c.target_version=$1 AND c.installation_uid=$2 AND p.operation_attachment=$3
				AND p.leased AND NOT p.pending AND p.operation_seal IS NULL
				AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance),
			CASE c.phase
				WHEN 'consumed' THEN c.provisioning_id=$4::uuid AND c.migration_ledger=`+operationLedgerStamp+`
					AND (c.operation_instance,c.operation_epoch)=(p.operation_instance,p.operation_epoch)
					AND NOT p.response_review_pending AND p.operation_approved_epoch=p.operation_epoch
				WHEN 'retired' THEN c.provisioning_id<>$4::uuid AND c.migration_ledger=$5
					AND c.operation_instance IS NULL AND c.operation_epoch IS NULL
					AND p.response_review_pending AND p.operation_approved_epoch IS NULL
				ELSE false
			END
			FROM ONLY kaname_bootstrap.creation c CROSS JOIN ONLY kaname.delivery_protocol p WHERE c.singleton AND p.singleton`,
			operationMigrationVersion, installation, binding, creationID, before.ledger).
			Scan(&actualPhase, &state.ledger, &state.generation, &state.instance, &state.epoch,
				&state.proofRow, &state.protocolRow, &sameOrigin, &proofOK)
		if err != nil || actualPhase != phase || !sameOrigin || !proofOK || state.ledger == before.ledger ||
			state.generation != before.generation || state.instance != before.instance || state.epoch != before.epoch {
			t.Fatalf("completed initialization did not keep the original writer and exact %s witness: %v", phase, err)
		}
		requireHistory(t, observer, versions, interruptions)
		requireInterruptions(t, observer, versions[len(versions)-1], interruptions)
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read final delivery evidence: %v", err)
		}
		var delivery deliveryProtocolEvidence
		err = json.Unmarshal(data, &delivery)
		if err != nil || delivery.State != "leased" || delivery.Generation != state.generation ||
			delivery.Database == "" || delivery.ResponseReviewPending == nil || *delivery.ResponseReviewPending != (phase == "retired") {
			t.Fatalf("delivery completion did not report the expected %s state: %v", phase, err)
		}
		state.deliveryDatabase = delivery.Database
		return state
	}
	readAdmission := func(t *testing.T, observer *pgx.Conn, id string, state initializedState) string {
		t.Helper()
		var row string
		var bound bool
		err := observer.QueryRow(t.Context(), `SELECT xmin::text,
			execution_instance=$2::uuid AND execution_epoch=$3::uuid AND NOT done AND execution_due_at>created_at
			FROM ONLY kaname.operations WHERE id=$1`, id, state.instance, state.epoch).Scan(&row, &bound)
		if err != nil || !bound {
			t.Fatalf("runtime operation %s did not receive the original execution epoch: %v", id, err)
		}
		return row
	}

	if from != 0 {
		application, prefix := stopAfter210, providerReplacement
		if from == 211 {
			application, prefix = stopAfter211, bindingEmptyAccount
		}
		t.Run(fmt.Sprintf("resumes from committed %d", from), func(t *testing.T) {
			observer, dsn := newDatabase(t, fmt.Sprintf("resume%d", from))
			requireProjectionFunctions := func(want int) {
				t.Helper()
				var count, owned int
				err := observer.QueryRow(t.Context(), `SELECT count(*),
					count(*) FILTER (WHERE p.proowner=(SELECT nspowner FROM pg_catalog.pg_namespace WHERE nspname='kaname'))
					FROM pg_catalog.pg_proc p WHERE p.oid IN (
						pg_catalog.to_regprocedure('kaname.authority_binding_stage_capture_scoped_delta_v2(jsonb,text[],jsonb,integer,integer)'),
						pg_catalog.to_regprocedure('kaname._authority_binding_confirm_projection_v1(text,jsonb,integer,integer)'),
						pg_catalog.to_regprocedure('kaname.authority_binding_stage_rebase_publication_v5(text,text[],jsonb,bigint,uuid,integer,integer)'))`).Scan(&count, &owned)
				if err != nil || count != want || owned != want {
					t.Fatalf("want %d project projection functions owned by the schema owner, got %d functions and %d owned: %v", want, count, owned, err)
				}
			}
			interruptFreshUp(t, observer, dsn, application, prefix)
			committed := checkpoint(t, observer, prefix, 1)
			requireProjectionFunctions(0)
			if err := initializeDB(t, observer, dsn, "", committed.ledger, true, true); err != nil {
				t.Fatal(err)
			}
			consumed := requireInitialized(t, observer, "consumed", committed, 1)
			requireProjectionFunctions(3)
			runtime := connect(t, dsn(runtimeName, ""))
			operation := fmt.Sprintf("after-resume-%d", from)
			execSQL(t, runtime, insertOperation, operation)
			readAdmission(t, observer, operation, consumed)
		})
		return
	}

	t.Run("continues from both committed prefixes", func(t *testing.T) {
		observer, dsn := newDatabase(t, "resume")
		interruptFreshUp(t, observer, dsn, stopAfter208, operationMigrationVersion)
		at208 := checkpoint(t, observer, operationMigrationVersion, 1)
		var at209 witness
		if !t.Run("resumes from 208", func(t *testing.T) {
			owner := connect(t, dsn(ownerName, ""))
			if err := requireClosedAdmission(t.Context(), owner, observer, "after-208"); err != nil {
				t.Fatal(err)
			}
			if err := initializeDB(t, observer, dsn, stopAfter209, at208.ledger, true, true); err == nil {
				reportInterruption(t, observer, registrationSIEM, 2)
				t.Fatal("the second tail migration was not interrupted")
			}
			at209 = checkpoint(t, observer, registrationSIEM, 2)
			if at209.ledger == at208.ledger || at209.generation != at208.generation ||
				at209.instance != at208.instance || at209.epoch != at208.epoch {
				t.Fatal("the retry did not advance the original migrated witness")
			}
		}) {
			return
		}
		var consumed initializedState
		var firstAdmission string
		if !t.Run("consumes after 209", func(t *testing.T) {
			if err := initializeDB(t, observer, dsn, "", at209.ledger, true, true); err != nil {
				t.Fatal(err)
			}
			consumed = requireInitialized(t, observer, "consumed", at209, 2)
			runtime := connect(t, dsn(runtimeName, ""))
			execSQL(t, runtime, insertOperation, "after-consumption")
			firstAdmission = readAdmission(t, observer, "after-consumption", consumed)
		}) {
			return
		}
		t.Run("repeats consumed initialization", func(t *testing.T) {
			if err := initializeDB(t, observer, dsn, "", consumed.ledger, false, false); err != nil {
				t.Fatal(err)
			}
			if after := requireInitialized(t, observer, "consumed", at209, 2); after != consumed {
				t.Fatal("reinitialization wrote a second activation or changed the installed journal")
			}
			if after := readAdmission(t, observer, "after-consumption", consumed); after != firstAdmission {
				t.Fatal("reinitialization changed the first admitted operation")
			}
			runtime := connect(t, dsn(runtimeName, ""))
			execSQL(t, runtime, insertOperation, "after-repeat")
			readAdmission(t, observer, "after-repeat", consumed)
		})
	})

	t.Run("refuses invalid continuation of the committed prefix", func(t *testing.T) {
		observer, dsn := newDatabase(t, "refuse")
		interruptFreshUp(t, observer, dsn, stopAfter208, operationMigrationVersion)
		at208 := checkpoint(t, observer, operationMigrationVersion, 1)
		for _, tc := range []struct {
			name, change string
		}{
			{"rewritten_journal", `INSERT INTO public.goose_db_version(version_id,is_applied) VALUES (20261228044326,true)`},
			{"gap_in_tail", `INSERT INTO public.goose_db_version(version_id,is_applied) VALUES (20261228044332,true);
				UPDATE ONLY kaname_bootstrap.creation SET migration_ledger=` + operationLedgerStamp + ` WHERE singleton`},
			{"wrong_epoch", `UPDATE ONLY kaname_bootstrap.creation SET operation_epoch=gen_random_uuid() WHERE singleton`},
			{"version_reader", `GRANT SELECT (version_id, is_applied) ON public.goose_db_version TO managed_up_tail_runtime`},
			{"prepared_actor", `INSERT INTO kaname.authority_role_actor_login (singleton,runtime_oid,runtime_name,role_oid,role_name)
				SELECT true,r.oid,r.rolname,w.oid,w.rolname FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.pg_roles w
				WHERE r.rolname='managed_up_tail_runtime' AND w.rolname='managed_up_tail_writer'`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				lock, bootstrap := openBootstrap(t, dsn)
				ctx := t.Context()
				tx, err := lock.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				if _, err := tx.Exec(ctx, tc.change); err != nil {
					t.Fatal(err)
				}
				var phase, stamp string
				if err := tx.QueryRow(ctx, `SELECT phase,migration_ledger FROM ONLY kaname_bootstrap.creation
					WHERE singleton FOR UPDATE NOWAIT`).Scan(&phase, &stamp); err != nil {
					t.Fatal(err)
				}
				if resume, err := bootstrap.verifyMigrationProgress(ctx, tx, phase, &stamp); err != nil || resume {
					t.Fatalf("the invalid migration prefix passed verification: resume=%t: %v", resume, err)
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				if after := checkpoint(t, observer, operationMigrationVersion, 1); after != at208 {
					t.Fatal("the negative control changed the committed witness")
				}
			})
		}
		if !t.Run("wrong_epoch_in_launcher", func(t *testing.T) {
			execSQL(t, observer, `UPDATE ONLY kaname_bootstrap.creation SET operation_epoch=gen_random_uuid() WHERE singleton`)
			if err := initializeDB(t, observer, dsn, stopAfter208, at208.ledger, false, true); err == nil {
				reportInterruption(t, observer, operationMigrationVersion, 2)
				t.Fatal("the unreserved Up was not interrupted at the committed prefix")
			}
			requireInterruptions(t, observer, operationMigrationVersion, 2)
			var retired bool
			err := observer.QueryRow(t.Context(), `SELECT c.phase='retired'
				AND c.operation_instance IS NULL AND c.operation_epoch IS NULL AND c.migration_ledger=$1
				AND p.response_review_pending AND p.operation_approved_epoch IS NULL
				FROM ONLY kaname_bootstrap.creation c CROSS JOIN ONLY kaname.delivery_protocol p WHERE c.singleton AND p.singleton`,
				at208.ledger).Scan(&retired)
			if err != nil || !retired {
				t.Fatalf("launcher retained the mismatched epoch witness or opened admission: %v", err)
			}

			// Restore the original fixture row for the independent full negative
			// initialization below. The interrupted Up did not change the ledger.
			execSQL(t, observer, `UPDATE ONLY kaname_bootstrap.creation
				SET phase='migrated', operation_instance=$1::uuid, operation_epoch=$2::uuid
				WHERE singleton AND phase='retired' AND migration_ledger=$3`, at208.instance, at208.epoch, at208.ledger)
			if after := checkpoint(t, observer, operationMigrationVersion, 2); after != at208 {
				t.Fatal("the original committed test prefix was not restored")
			}
		}) {
			return
		}
		t.Run("wrong_provisioning_id", func(t *testing.T) {
			execSQL(t, observer, `UPDATE ONLY kaname_bootstrap.creation SET provisioning_id=gen_random_uuid() WHERE singleton`)
			if err := initializeDB(t, observer, dsn, "", at208.ledger, false, true); err != nil {
				t.Fatal(err)
			}
			requireInitialized(t, observer, "retired", at208, 2)
			runtime := connect(t, dsn(runtimeName, ""))
			if err := requireClosedAdmission(t.Context(), runtime, observer, "after-retired-initialization"); err != nil {
				t.Fatal(err)
			}
		})
	})
}
