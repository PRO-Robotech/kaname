// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// kaname-launch assembles connection settings from files inside the consuming
// pod. The controller never handles the database password or key ring values.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/operator/internal/deliveryhandoff"
	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
)

const (
	databaseDirectory   = "/run/kaname/postgres"
	roleWriterDirectory = "/run/kaname/role-writer"
	keysDirectory       = "/run/kaname/authn"
	runtimeRoleFile     = "/run/kaname/db-check/runtime-role"
	terminationLog      = "/dev/termination-log"

	// PostgreSQL advisory locks are database-scoped. Keep the same keys across
	// Kaname versions so concurrent replicas and rollouts all serialize.
	initializationLockNamespace int32 = 0x4b414e41
	initializationLockKey       int32 = 0x494e4954
)

var errInitializationLockLost = errors.New("the PostgreSQL initialization lock session was lost")

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, errOperationRestoreRequired) {
			if err := os.WriteFile(terminationLog, []byte(initialization.RestoreReviewMessage), 0600); err == nil {
				os.Exit(initialization.RestoreReviewExitCode)
			}
		}
		var stale *initialization.RuntimeCheckStale
		if errors.As(err, &stale) {
			if err := os.WriteFile(terminationLog, []byte(stale.TerminationMessage()), 0600); err == nil {
				os.Exit(initialization.RuntimeCheckStaleExitCode)
			}
		}
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 2 && args[0] == "install" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(exe)
		if err != nil {
			return err
		}
		return os.WriteFile(args[1], data, 0755)
	}
	if len(args) == 0 {
		return errors.New("missing launch mode")
	}
	if args[0] == "initialize" {
		if len(args) != 1 {
			return errors.New("initialize does not take arguments")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return initialize(ctx, runtimeRoleFile)
	}
	dsn, err := databaseURL(databaseDirectory)
	if err != nil {
		return err
	}
	if args[0] == "check-runtime" || args[0] == "serve" {
		dsn, err = responseReviewRuntimeDSN(dsn, os.Getenv(deliveryhandoff.PodUIDEnv),
			filepath.Join(filepath.Dir(deliveryProtocolMarker), responseReviewMarker))
		if err != nil {
			return err
		}
	}
	if args[0] == "check-runtime" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		evidence, err := checkConnection(ctx, dsn, runtimeDatabaseRole)
		if err != nil {
			return err
		}
		return writeRuntimeCheckEvidence(os.Getenv("KANAME_PG_RUNTIME_ROLE"), evidence, runtimeRoleFile, terminationLog)
	}
	if len(args) < 2 {
		return errors.New("missing program to launch")
	}
	var command []string
	switch args[0] {
	case "serve":
		if err := os.Setenv("KANAME_REPOSITORY__POSTGRES__URL", dsn); err != nil {
			return err
		}
		writer, err := databaseURL(roleWriterDirectory)
		if err != nil {
			return err
		}
		role, err := url.Parse(writer)
		if err != nil || role.User == nil {
			return errors.New("could not load the role-writer identity")
		}
		if err := os.Setenv("KANAME_REPOSITORY__POSTGRES__ROLE_WRITER__USER", role.User.Username()); err != nil {
			return err
		}
		password, _ := role.User.Password()
		if err := os.Setenv("KANAME_ROLE_WRITER_DB_PASSWORD", password); err != nil {
			return err
		}
		if os.Getenv("KANAME_WAIT_FOR_AUTHN") == "true" {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			err := waitForAuthnKeyrings(ctx, keysDirectory)
			stop()
			if err != nil {
				return err
			}
		}
		for _, key := range authnKeyrings {
			value, err := readInput(keysDirectory, key.file)
			if err != nil {
				return err
			}
			if err := os.Setenv(key.env, value); err != nil {
				return err
			}
		}
		command = args[1:]
	default:
		return errors.New("invalid launch mode")
	}
	if paths := strings.Fields(os.Getenv("KANAME_CSI_TLS_DIRS")); args[0] == "serve" && len(paths) != 0 {
		return supervise(context.Background(), command, launchEnvironment(), paths)
	}
	return syscall.Exec(command[0], command, launchEnvironment())
}

func initialize(ctx context.Context, roleFile string) error {
	runtimeRole, err := readRuntimeRole(roleFile)
	if err != nil {
		return err
	}
	if readyFile := os.Getenv("KANAME_AUTHN_READY_FILE"); readyFile != "" {
		if err := waitForAuthnReady(ctx, readyFile); err != nil {
			return err
		}
	}
	ownerDSN, err := databaseURL(databaseDirectory)
	if err != nil {
		return fmt.Errorf("migration login: %w", err)
	}
	executorDSN, err := databaseURL(roleWriterDirectory)
	if err != nil {
		return fmt.Errorf("role-writer login: %w", err)
	}
	lock, owner, err := openCheckedConnection(ctx, ownerDSN, migratorDatabaseRole)
	if err != nil {
		return fmt.Errorf("migration login: %w", err)
	}
	defer func() {
		closeContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = lock.Close(closeContext)
		// When a waiting Pod receives SIGTERM, pgx cancels its query on a
		// separate goroutine. Let that request finish before the process exits.
		select {
		case <-lock.PgConn().CleanupDone():
		case <-closeContext.Done():
		}
	}()
	executor, err := checkConnection(ctx, executorDSN, roleWriterDatabaseRole)
	if err != nil {
		return fmt.Errorf("role-writer login: %w", err)
	}
	if owner.User == runtimeRole || executor.User == runtimeRole || executor.User == owner.User {
		return errors.New("PostgreSQL migration, runtime and role-writer identities must be distinct")
	}
	runtime, err := readRuntimeCheck(roleFile)
	if err != nil || runtime.User != runtimeRole {
		return errors.New("runtime login evidence is missing or changed after db-check")
	}
	versions, err := readOperationManifest()
	if err != nil {
		return err
	}
	bootstrap, err := newOperationBootstrap(owner, runtime, executor, versions)
	if err != nil {
		return err
	}

	err = withInitializationLock(ctx, lock, bootstrap, ownerDSN, func(ctx context.Context, handoff *managedAuthorityHandoff) error {
		if bootstrap.authorityMode == authorityModeFull {
			fmt.Println("Preparing Kaname FULL authority")
		} else {
			fmt.Println("Preparing Kaname Gen1 authority")
		}
		return prepareAuthorityAfterImport(ctx, ownerDSN, executorDSN, runtimeRole, executor.User, handoff, bootstrap.verifyAuthority)
	})
	if err == nil {
		fmt.Println("PostgreSQL initialization complete")
	}
	return err
}

func withInitializationLock(ctx context.Context, lock *pgx.Conn, bootstrap *operationBootstrap, ownerDSN string,
	initialize func(context.Context, *managedAuthorityHandoff) error,
) error {
	if err := acquireInitializationLocks(ctx, lock, len(bootstrap.versions) != 0); err != nil {
		return err
	}
	var completedUp *managedUpHandoff
	if err := migrateUnderInitializationLock(ctx, lock, bootstrap, deliveryProtocolMarker, func(ctx context.Context, handoff *managedUpHandoff) error {
		fmt.Println("Applying Kaname schema migrations")
		if handoff == nil {
			return runMigrator(ctx, ownerDSN, "", "kaname-migrator up", "up")
		}
		completedUp = handoff
		return runManagedMigrator(ctx, migratorCommand(ctx, ownerDSN, "", "up"), *handoff)
	}); err != nil {
		return err
	}
	var authority *managedAuthorityHandoff
	var grantConnection authorityWriteConnection = lock
	if completedUp != nil {
		var err error
		authority, err = prepareManagedAuthority(ctx, lock, bootstrap, *completedUp)
		if err != nil {
			return err
		}
		grantConnection = managedAuthorityOwner{Conn: lock, handoff: authority, parent: true}
		if bootstrap.authorityMode == authorityModeFull {
			bootstrap.fullHandoff = authority
		}
	}
	if err := grantVersionReader(ctx, grantConnection, bootstrap.runtime.User); err != nil {
		return err
	}
	if err := withInitializationMonitor(ctx, lock, func(ctx context.Context) error { return initialize(ctx, authority) }); err != nil {
		return err
	}
	if err := bootstrap.finish(ctx, lock); err != nil {
		return err
	}
	if err := finishDeliveryProtocol(ctx, lock, bootstrap.runtime.User); err != nil {
		return err
	}
	unlock := `SELECT pg_catalog.pg_advisory_unlock($1,$2)`
	if len(bootstrap.versions) != 0 {
		unlock = `SELECT pg_catalog.pg_advisory_unlock_shared($1,$2)`
	}
	var released bool
	if err := lock.QueryRow(ctx, unlock, initializationLockNamespace, initializationLockKey).Scan(&released); err != nil || !released {
		return errInitializationLockLost
	}
	// The dedicated caller-owned session still holds the turnstile and any
	// reserved AUTH lock until initialization returns and it closes.
	return nil
}

func withInitializationMonitor(ctx context.Context, lock *pgx.Conn, work func(context.Context) error) error {
	workCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	finished, checked := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(checked)
		monitorInitializationLock(workCtx, finished, time.Second, lock.Ping, cancel)
	}()
	err := work(workCtx)
	close(finished)
	<-checked
	if cause := context.Cause(workCtx); cause != nil {
		return cause
	}
	return err
}

// The connection is dedicated to holding the lock. If it goes away, stop the
// children instead of letting this replica continue past a detected lock loss.
func monitorInitializationLock(ctx context.Context, finished <-chan struct{}, interval time.Duration,
	check func(context.Context) error, cancel context.CancelCauseFunc,
) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-finished:
			return
		case <-ticker.C:
			checkCtx, stop := context.WithTimeout(ctx, 5*time.Second)
			err := check(checkCtx)
			stop()
			if err != nil {
				cancel(errInitializationLockLost)
				return
			}
		}
	}
}

func readInput(directory, name string) (string, error) {
	content, err := os.ReadFile(filepath.Join(directory, name))
	if err != nil || len(content) == 0 {
		return "", fmt.Errorf("missing or empty mounted file: %s", name)
	}
	// Preserve all whitespace in password values. Key rings are trimmed by Kaname.
	return string(content), nil
}

func databaseURL(directory string) (string, error) {
	user, err := readInput(directory, "username")
	if err != nil {
		return "", err
	}
	user = strings.TrimSpace(user)
	if user == "" {
		return "", errors.New("mounted PostgreSQL username is blank")
	}
	password, err := readInput(directory, "password")
	if err != nil {
		return "", err
	}
	host, port, database := os.Getenv("KANAME_PG_HOST"), os.Getenv("KANAME_PG_PORT"), os.Getenv("KANAME_PG_DATABASE")
	rootCA := os.Getenv("KANAME_PG_ROOT_CA")
	if host == "" || port == "" || database == "" || rootCA == "" {
		return "", errors.New("incomplete database coordinates")
	}
	dsn := url.URL{
		Scheme: "postgres", Host: net.JoinHostPort(host, port), Path: "/" + database,
		User: url.UserPassword(user, password),
	}
	parameters := dsn.Query()
	parameters.Set("sslmode", "verify-full")
	parameters.Set("sslrootcert", rootCA)
	parameters.Set("search_path", "kaname,public")
	parameters.Set("connect_timeout", "5")
	dsn.RawQuery = parameters.Encode()
	return dsn.String(), nil
}

type databaseEvidence struct {
	User       string             `json:"user"`
	HasSchema  bool               `json:"hasSchema"`
	Target     databaseTarget     `json:"-"`
	Continuity databaseContinuity `json:"-"`
}

type databaseContinuity struct {
	SystemID     int64
	Timeline     string
	HasBootstrap bool
}

// This format is private to the init containers sharing the pod-local volume.
const runtimeCheckFileSuffix = ".check-v1"

type runtimeCheckRecord struct {
	User       string
	HasSchema  bool
	Target     databaseTarget
	Continuity databaseContinuity
}

func writeRuntimeCheckEvidence(expected string, evidence databaseEvidence, roleFile, logFile string) error {
	if strings.TrimSpace(evidence.User) == "" {
		return errors.New("PostgreSQL runtime check returned an empty role")
	}
	if expected != "" && evidence.User != expected {
		return errors.New("PostgreSQL runtime identity does not match the expected role")
	}
	if !evidence.Target.hasPrimaryIdentity() || evidence.Target.RoleOID == 0 {
		return errors.New("PostgreSQL runtime check did not prove the primary and login identity")
	}

	data, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	record, err := json.Marshal(runtimeCheckRecord(evidence))
	if err != nil {
		return err
	}
	if err := writeRuntimeCheckFile(roleFile, []byte(evidence.User)); err != nil {
		return fmt.Errorf("write checked PostgreSQL runtime role file: %w", err)
	}
	if err := writeRuntimeCheckFile(roleFile+runtimeCheckFileSuffix, record); err != nil {
		return fmt.Errorf("write private PostgreSQL runtime evidence: %w", err)
	}
	if err := os.WriteFile(logFile, data, 0600); err != nil {
		return fmt.Errorf("write PostgreSQL runtime check termination log: %w", err)
	}
	return nil
}

func writeRuntimeCheckFile(path string, data []byte) error {
	// Replace evidence atomically on retries and keep the file owner-readable only.
	file, err := os.CreateTemp(filepath.Dir(path), ".runtime-check-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func readRuntimeRole(roleFile string) (string, error) {
	data, err := os.ReadFile(roleFile)
	if err != nil {
		return "", fmt.Errorf("read checked PostgreSQL runtime role: %w", err)
	}
	role := string(data)
	if strings.TrimSpace(role) == "" {
		return "", errors.New("checked PostgreSQL runtime role is empty")
	}
	return role, nil
}

func readRuntimeCheck(roleFile string) (databaseEvidence, error) {
	role, err := readRuntimeRole(roleFile)
	if err != nil {
		return databaseEvidence{}, err
	}
	data, err := os.ReadFile(roleFile + runtimeCheckFileSuffix)
	if err != nil {
		return databaseEvidence{}, fmt.Errorf("read private PostgreSQL runtime evidence: %w", err)
	}
	var record runtimeCheckRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return databaseEvidence{}, errors.New("invalid private PostgreSQL runtime evidence")
	}
	if record.User != role {
		return databaseEvidence{}, errors.New("private PostgreSQL runtime evidence does not match the checked role")
	}
	if !record.Target.hasPrimaryIdentity() || record.Target.RoleOID == 0 {
		return databaseEvidence{}, errors.New("private PostgreSQL runtime evidence did not prove the primary and login identity")
	}
	return databaseEvidence(record), nil
}

func grantVersionReader(ctx context.Context, conn authorityWriteConnection, runtimeRole string) error {
	if runtimeRole == "" {
		return errors.New("missing PostgreSQL runtime role")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tx, err := conn.Begin(ctx)
	if err != nil {
		return errors.New("could not begin the schema version grant")
	}
	defer tx.Rollback(ctx)
	var schema string
	var usage bool
	if err := tx.QueryRow(ctx, `SELECT n.nspname, has_schema_privilege($1, n.oid, 'USAGE')
		FROM pg_class AS c JOIN pg_namespace AS n ON c.relnamespace = n.oid
		WHERE c.oid = to_regclass('goose_db_version')`, runtimeRole).Scan(&schema, &usage); err != nil {
		return errors.New("could not identify the schema version table and runtime role")
	}
	role := pgx.Identifier{runtimeRole}.Sanitize()
	if !usage {
		if _, err := tx.Exec(ctx, `GRANT USAGE ON SCHEMA `+pgx.Identifier{schema}.Sanitize()+` TO `+role); err != nil {
			return errors.New("could not grant runtime access to the schema version namespace")
		}
	}
	if _, err := tx.Exec(ctx, `GRANT SELECT (version_id, is_applied) ON TABLE `+pgx.Identifier{schema, "goose_db_version"}.Sanitize()+` TO `+role); err != nil {
		return errors.New("could not grant runtime access to the schema version columns")
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("could not commit the runtime schema version grant")
	}
	return nil
}
