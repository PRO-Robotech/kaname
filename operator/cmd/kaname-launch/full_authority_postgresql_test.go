// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build operator_managed_up_pg

package main

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/operator/internal/dborigin"
	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
)

func TestManagedUpProvisionedFullAuthority(t *testing.T) {
	baseDSN := os.Getenv("KANAME_MANAGED_UP_TEST_DSN")
	migrator := os.Getenv("KANAME_MANAGED_UP_TEST_EXECUTABLE")
	marker := os.Getenv("KANAME_MANAGED_UP_TEST_MARKER")
	logPath := os.Getenv("KANAME_MANAGED_UP_TEST_TERMINATION_LOG")
	if baseDSN == "" || migrator == "" || marker == "" {
		t.Skip("requires the isolated PostgreSQL fixture from the migrator launcher test")
	}
	if logPath == "" || logPath != terminationLog || migrator != migratorPath || marker != deliveryProtocolMarker ||
		terminationLog == "/dev/termination-log" || migratorPath == "/usr/local/bin/kaname-migrator" ||
		deliveryProtocolMarker == "/usr/local/share/kaname/delivery-protocol-v1" {
		t.Fatal("the fixture must relocate the launcher paths to its temporary files")
	}
	versions, err := readOperationManifest()
	if err != nil || len(versions) == 0 {
		t.Fatal("the fixture needs the product migration manifest")
	}
	const (
		database   = "managed_full_database"
		ownerName  = "managed_full_owner"
		runtime    = "managed_full_runtime"
		writer     = "managed_full_writer"
		password   = "managed_full_fixture"
		uid        = "managed-full-installation"
		creationID = "af4a3012-ce57-43cc-84c8-1596db45db49"
	)
	pin := strings.Repeat("b", 64)
	t.Setenv(initializerAuthorityModeEnv, "FULL")
	t.Setenv("KANAME_INITIALIZER_CNPG", "true")
	t.Setenv("KANAME_INSTALLATION_UID", uid)
	t.Setenv("KANAME_INITIALIZER_REVISION", "managed-full-release")
	t.Setenv("KANAME_PG_DATABASE", database)
	t.Setenv(bootstrapVerifierSHAEnv, pin)
	t.Setenv(initialization.CreationIDEnv, creationID)
	t.Setenv(initialization.WriterBindingEnv, strings.Repeat("a", 64))
	t.Setenv(deliveryGenerationEnv, "")
	t.Setenv(deliveryDatabaseEnv, "")

	ctx := t.Context()
	connect := func(dsn string) *pgx.Conn {
		t.Helper()
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatal("could not open the PostgreSQL fixture")
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		return conn
	}
	execSQL := func(conn *pgx.Conn, statement string) {
		t.Helper()
		if _, err := conn.Exec(ctx, statement); err != nil {
			t.Fatalf("execute the PostgreSQL fixture statement: %v", err)
		}
	}
	admin := connect(baseDSN)
	var pgVersion int
	if err := admin.QueryRow(ctx, `SELECT current_setting('server_version_num')::int/10000`).Scan(&pgVersion); err != nil || pgVersion != 16 {
		t.Fatal("the fixture must use isolated PostgreSQL 16")
	}
	for _, role := range []string{ownerName, runtime, writer} {
		execSQL(admin, "CREATE ROLE "+pgx.Identifier{role}.Sanitize()+" LOGIN NOINHERIT PASSWORD '"+password+"'")
	}
	address, err := url.Parse(baseDSN)
	if err != nil {
		t.Fatal("invalid PostgreSQL fixture address")
	}
	provision, err := dborigin.ProvisionedSQL(uid, creationID)
	if err != nil {
		t.Fatal(err)
	}
	newDatabase := func(name string) (*pgx.Conn, string, string, string) {
		t.Helper()
		execSQL(admin, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()+" OWNER "+ownerName+" TEMPLATE template0")
		endpoint := *address
		endpoint.Path = "/" + name
		params := endpoint.Query()
		params.Set("search_path", "kaname,public")
		endpoint.RawQuery = params.Encode()
		observer := connect(endpoint.String())
		execSQL(observer, provision)
		dsn := func(role string) string {
			target := endpoint
			target.User = url.UserPassword(role, password)
			return target.String()
		}
		return observer, dsn(ownerName), dsn(runtime), dsn(writer)
	}
	observer, ownerDSN, runtimeDSN, writerDSN := newDatabase(database)

	type afterUp func(context.Context, *operationBootstrap, *managedAuthorityHandoff) error
	initialize := func(configure func(*operationBootstrap), setup afterUp) error {
		lock, owner, err := openCheckedConnection(ctx, ownerDSN, migratorDatabaseRole)
		if err != nil {
			return err
		}
		defer lock.Close(context.Background())
		runtimeEvidence, err := checkConnection(ctx, runtimeDSN, runtimeDatabaseRole)
		if err != nil {
			return err
		}
		writerEvidence, err := checkConnection(ctx, writerDSN, roleWriterDatabaseRole)
		if err != nil {
			return err
		}
		b, err := newOperationBootstrap(owner, runtimeEvidence, writerEvidence, versions)
		if err != nil {
			return err
		}
		if configure != nil {
			configure(b)
		}
		return withInitializationLock(ctx, lock, b, ownerDSN, func(ctx context.Context, h *managedAuthorityHandoff) error {
			if h == nil || h.AuthorityMode != "FULL" || !h.Up.Reserved ||
				(h.fullOriginConsumed == b.reserved) {
				return errors.New("unexpected FULL initialization handoff")
			}
			return setup(ctx, b, h)
		})
	}

	interrupted := errors.New("synthetic lost initialization acknowledgement")
	noSetup := func(context.Context, *operationBootstrap, *managedAuthorityHandoff) error {
		return errors.New("origin rejection took place after authority setup started")
	}
	t.Run("reject-foreign-origin-before-migration", func(t *testing.T) {
		err := initialize(func(b *operationBootstrap) { b.uid = "other-installation" }, noSetup)
		if !errors.Is(err, errFullAuthorityOrigin) {
			t.Fatalf("foreign installation origin error=%v", err)
		}
		var untouched bool
		if err := observer.QueryRow(ctx, `SELECT phase='created' AND initializer IS NULL
			AND to_regclass('public.goose_db_version') IS NULL AND to_regnamespace('kaname') IS NULL
			FROM ONLY kaname_bootstrap.creation WHERE singleton`).Scan(&untouched); err != nil || !untouched {
			t.Fatal("rejected FULL startup changed a fresh foreign database")
		}
	})
	t.Run("reject-gen1-before-catalog-preparation", func(t *testing.T) {
		err := initialize(nil, func(context.Context, *operationBootstrap, *managedAuthorityHandoff) error {
			return interrupted
		})
		if !errors.Is(err, interrupted) {
			t.Fatalf("migration checkpoint error=%v", err)
		}
		err = initialize(func(b *operationBootstrap) {
			b.authorityMode = ""
			b.revision = strings.TrimPrefix(b.revision, fullInitializerPrefix)
		}, noSetup)
		if !errors.Is(err, errFullAuthorityOrigin) {
			t.Fatalf("Gen1 startup against the reserved FULL installation error=%v", err)
		}
		stage, err := readFullAuthorityStage(ctx, observer)
		if err != nil || stage != fullAuthorityUninitialized {
			t.Fatalf("mode rejection changed the authority stage: %d %v", stage, err)
		}
	})

	enrollment := []string{"--full", "--image-only", "--runtime-role", runtime, "--executor-role", writer,
		"--executor-dsn-from-env", authorityExecutorDSNEnv}
	authorityCommand := func(action, executor string, args ...string) func(context.Context, authorityPreparation) error {
		return func(ctx context.Context, prep authorityPreparation) error {
			return prep.run(ctx, executor, action, args...)
		}
	}
	steps := []struct {
		name  string
		stage fullAuthorityStage
		work  func(context.Context, authorityPreparation) error
	}{
		{"bootstrap", fullAuthorityBootstrapped, authorityCommand("bootstrap", "", "--runtime-role", runtime, "--image-only")},
		{"stage-full", fullAuthorityPrepared, authorityCommand("stage-full", "", "--image-only")},
		{"activate-full", fullAuthorityActive, authorityCommand("activate-full", "", "--image-only")},
		{"credential-writers", fullAuthorityActive, authorityCommand("enroll-credential-writers", writerDSN, enrollment...)},
		{"user-unblock", fullAuthorityActive, authorityCommand("enroll-user-unblock", writerDSN, enrollment...)},
		{"group-and-account-creation", fullAuthorityActive, func(ctx context.Context, prep authorityPreparation) error {
			return prep.installFullCreationAuthority(ctx)
		}},
		{"user-metadata", fullAuthorityActive, func(ctx context.Context, prep authorityPreparation) error {
			return prep.installFullUserMetadata(ctx)
		}},
		{"service-account-writers", fullAuthorityActive, authorityCommand("enroll-service-account-writers", writerDSN,
			append(append([]string(nil), enrollment...), "--bootstrap-pem-sha256", pin)...)},
		{"module-seed-executor", fullAuthorityActive, authorityCommand("enroll-module-seed", writerDSN, enrollment...)},
		{"module-seed-approval", fullAuthorityActive, func(ctx context.Context, prep authorityPreparation) error {
			return prep.stageFullModuleSeed(ctx)
		}},
	}
	for _, step := range steps {
		t.Run("lost-ack-after-"+step.name, func(t *testing.T) {
			err := initialize(nil, func(ctx context.Context, _ *operationBootstrap, h *managedAuthorityHandoff) error {
				owner, err := h.connect(ctx, ownerDSN, h.owner())
				if err != nil {
					return err
				}
				defer owner.Close(ctx)
				a := authorityPreparation{owner: managedAuthorityOwner{Conn: owner, handoff: h}, handoff: h,
					ownerDSN: ownerDSN, executorDSN: writerDSN, runtimeRole: runtime, executorRole: writer, verifier: pin}
				if err := step.work(ctx, a); err != nil {
					return err
				}
				return interrupted
			})
			if !errors.Is(err, interrupted) {
				t.Fatalf("owner step was interrupted before its confirmed commit: %v", err)
			}
			stage, err := readFullAuthorityStage(ctx, observer)
			if err != nil || stage != step.stage {
				t.Fatalf("owner step left unexpected phase: %d %v", stage, err)
			}
			var closed bool
			err = observer.QueryRow(ctx, `SELECT c.phase='migrated' AND p.response_review_pending AND p.operation_approved_epoch IS NULL
				FROM ONLY kaname_bootstrap.creation c CROSS JOIN ONLY kaname.delivery_protocol p
				WHERE c.singleton AND p.singleton`).Scan(&closed)
			if err != nil || !closed {
				t.Fatal("interrupted initialization opened operation admission")
			}
		})
	}

	t.Run("three-initializers-consume-one-origin", func(t *testing.T) {
		results := make(chan error, 3)
		for range cap(results) {
			go func() {
				results <- initialize(nil, func(ctx context.Context, b *operationBootstrap, h *managedAuthorityHandoff) error {
					return prepareAuthorityAfterImport(ctx, ownerDSN, writerDSN, runtime, writer, h, b.verifyAuthority)
				})
			}()
		}
		for range cap(results) {
			if err := <-results; err != nil {
				t.Errorf("replacement initializer failed: %v", err)
			}
		}
		var valid bool
		err := observer.QueryRow(ctx, `SELECT c.phase='consumed' AND NOT p.response_review_pending
			AND p.operation_approved_epoch=p.operation_epoch
			AND (c.operation_instance,c.operation_epoch)=(p.operation_instance,p.operation_epoch)
			AND (SELECT count(*) FROM ONLY kaname.authority_module_seed_approval
				WHERE selection='image-own' AND writer_contract=2)=1
			FROM ONLY kaname_bootstrap.creation c CROSS JOIN ONLY kaname.delivery_protocol p
			WHERE c.singleton AND p.singleton`).Scan(&valid)
		if err != nil || !valid {
			t.Fatal("the replacements did not preserve one confirmed FULL preparation")
		}
	})

	t.Run("reject-installed-full-as-gen1", func(t *testing.T) {
		err := initialize(func(b *operationBootstrap) {
			b.authorityMode = ""
			b.revision = strings.TrimPrefix(b.revision, fullInitializerPrefix)
		}, noSetup)
		if !errors.Is(err, errFullAuthorityOrigin) {
			t.Fatalf("Gen1 startup against confirmed FULL error=%v", err)
		}
		if stage, err := readFullAuthorityStage(ctx, observer); err != nil || stage != fullAuthorityActive {
			t.Fatalf("rejected mode changed active FULL: %d %v", stage, err)
		}
	})

	t.Run("disable-and-reenable-bootstrap-mint", func(t *testing.T) {
		for _, next := range []struct{ revision, verifier string }{
			{"bootstrap-disabled", ""}, {"bootstrap-reenabled", pin},
		} {
			t.Setenv("KANAME_INITIALIZER_REVISION", next.revision)
			t.Setenv(bootstrapVerifierSHAEnv, next.verifier)
			err := initialize(nil, func(ctx context.Context, b *operationBootstrap, h *managedAuthorityHandoff) error {
				return prepareAuthorityAfterImport(ctx, ownerDSN, writerDSN, runtime, writer, h, b.verifyAuthority)
			})
			if err != nil {
				t.Fatalf("FULL rollout %s failed: %v", next.revision, err)
			}
			var unchanged bool
			if err := observer.QueryRow(ctx, `SELECT pem_sha256=$1 FROM ONLY kaname.authority_sa_key_bootstrap_pin
				WHERE singleton`, pin).Scan(&unchanged); err != nil || !unchanged {
				t.Fatal("a bootstrap setting change replaced the original enrollment")
			}
		}
	})
	t.Run("shared-authority-during-full-replay", func(t *testing.T) {
		tx, err := observer.Begin(ctx)
		if err != nil {
			t.Fatal("start concurrent authority participant")
		}
		defer func() {
			if err := tx.Rollback(ctx); err != nil {
				t.Error("release concurrent authority participant")
			}
		}()
		if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock_shared(1262569283,0)`); err != nil {
			t.Fatal("reserve the participant barrier")
		}
		const imageApproval = `SELECT approval_id::text, xmin::text
			FROM ONLY kaname.authority_module_seed_approval
			WHERE module='iam' AND writer_contract=2 AND selection='image-own'`
		var id, xid string
		if err := tx.QueryRow(ctx, imageApproval).Scan(&id, &xid); err != nil || id == "" {
			t.Fatal("read the original FULL approval")
		}
		for _, revision := range []string{"managed-full-release", "managed-full-replacement"} {
			t.Setenv("KANAME_INITIALIZER_REVISION", revision)
			err = initialize(nil, func(ctx context.Context, b *operationBootstrap, h *managedAuthorityHandoff) error {
				return prepareAuthorityAfterImport(ctx, ownerDSN, writerDSN, runtime, writer, h, b.verifyAuthority)
			})
			if err != nil {
				t.Fatalf("a concurrent participant stopped the FULL replay: %v", err)
			}
			var nextID, nextXID string
			if err := tx.QueryRow(ctx, imageApproval).Scan(&nextID, &nextXID); err != nil || id != nextID || xid != nextXID {
				t.Fatal("FULL replay modified the original approval")
			}
		}
	})
	t.Run("reject-conflicting-bootstrap-verifier", func(t *testing.T) {
		t.Setenv(bootstrapVerifierSHAEnv, strings.Repeat("c", 64))
		err := initialize(nil, func(ctx context.Context, b *operationBootstrap, h *managedAuthorityHandoff) error {
			return prepareAuthorityAfterImport(ctx, ownerDSN, writerDSN, runtime, writer, h, b.verifyAuthority)
		})
		if !errors.Is(err, errFullAuthorityState) {
			t.Fatalf("FULL startup with a different verifier error=%v", err)
		}
		var exact bool
		if err := observer.QueryRow(ctx, `SELECT pem_sha256=$1 FROM ONLY kaname.authority_sa_key_bootstrap_pin WHERE singleton`,
			pin).Scan(&exact); err != nil || !exact {
			t.Fatal("the rejected verifier changed the recorded pin")
		}
	})
	t.Run("fresh-full-launcher", func(t *testing.T) {
		const fresh = database + "_fresh"
		t.Setenv("KANAME_PG_DATABASE", fresh)
		freshDB, freshOwnerDSN, freshRuntimeDSN, freshWriterDSN := newDatabase(fresh)
		ownerDSN, runtimeDSN, writerDSN = freshOwnerDSN, freshRuntimeDSN, freshWriterDSN
		setup := func(ctx context.Context, b *operationBootstrap, h *managedAuthorityHandoff) error {
			return prepareAuthorityAfterImport(ctx, ownerDSN, writerDSN, runtime, writer, h, b.verifyAuthority)
		}
		if err := initialize(nil, setup); err != nil {
			t.Fatalf("clean FULL initialization failed: %v", err)
		}
		t.Setenv("KANAME_INITIALIZER_REVISION", "managed-full-rollout")
		if err := initialize(nil, setup); err != nil {
			t.Fatalf("FULL rollout on the original provisioned database failed: %v", err)
		}
		var ready bool
		err := freshDB.QueryRow(ctx, `SELECT c.phase='consumed' AND NOT p.response_review_pending
			AND p.operation_approved_epoch=p.operation_epoch
			AND (SELECT required_contract=2 AND staged_contract=2 FROM ONLY kaname.authority_writer_contract WHERE singleton)
			FROM ONLY kaname_bootstrap.creation c CROSS JOIN ONLY kaname.delivery_protocol p
			WHERE c.singleton AND p.singleton`).Scan(&ready)
		if err != nil || !ready {
			t.Fatal("the clean FULL installation did not confirm authority and open operation admission")
		}
	})
	t.Logf("FULL fixture checked %d committed owner steps, three initializers and the origin fence", len(steps))
}
