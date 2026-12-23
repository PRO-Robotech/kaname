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
	if args[0] == "check-runtime" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		evidence, err := checkConnection(ctx, dsn, false)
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
		return supervise(context.Background(), command, os.Environ(), paths)
	}
	return syscall.Exec(command[0], command, os.Environ())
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
	owner, err := checkConnection(ctx, ownerDSN, true)
	if err != nil {
		return fmt.Errorf("migration login: %w", err)
	}
	executor, err := checkConnection(ctx, executorDSN, false)
	if err != nil {
		return fmt.Errorf("role-writer login: %w", err)
	}
	if owner.User == runtimeRole || executor.User == runtimeRole || executor.User == owner.User {
		return errors.New("PostgreSQL migration, runtime and role-writer identities must be distinct")
	}
	lock, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		return authorityDatabaseError("connect to PostgreSQL for the initialization lock", err)
	}
	defer func() {
		closeContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = lock.Close(closeContext)
	}()

	err = withInitializationLock(ctx, lock, func(ctx context.Context) error {
		fmt.Println("Applying Kaname schema migrations")
		if err := runMigrator(ctx, ownerDSN, "", "kaname-migrator up", "up"); err != nil {
			return err
		}
		if err := grantVersionReader(ctx, ownerDSN, runtimeRole); err != nil {
			return err
		}
		fmt.Println("Preparing Kaname Gen1 authority")
		return prepareAuthority(ctx, ownerDSN, executorDSN, runtimeRole, executor.User)
	})
	if err == nil {
		fmt.Println("PostgreSQL initialization complete")
	}
	return err
}

func withInitializationLock(ctx context.Context, lock *pgx.Conn, initialize func(context.Context) error) error {
	fmt.Println("Waiting for the PostgreSQL initialization lock")
	if _, err := lock.Exec(ctx, `SELECT pg_catalog.pg_advisory_lock($1, $2)`, initializationLockNamespace, initializationLockKey); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("waiting for the PostgreSQL initialization lock: %w", ctx.Err())
		}
		return authorityDatabaseError("acquire the PostgreSQL initialization lock", err)
	}

	workCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	finished, checked := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(checked)
		monitorInitializationLock(workCtx, finished, time.Second, lock.Ping, cancel)
	}()
	err := initialize(workCtx)
	close(finished)
	<-checked
	if cause := context.Cause(workCtx); cause != nil {
		return cause
	}
	if err != nil {
		return err
	}
	var released bool
	if err := lock.QueryRow(ctx, `SELECT pg_catalog.pg_advisory_unlock($1, $2)`, initializationLockNamespace, initializationLockKey).Scan(&released); err != nil || !released {
		return errInitializationLockLost
	}
	return nil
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
		User: url.UserPassword(strings.TrimSpace(user), password),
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
	User      string `json:"user"`
	HasSchema bool   `json:"hasSchema"`
}

func writeRuntimeCheckEvidence(expected string, evidence databaseEvidence, roleFile, logFile string) error {
	if strings.TrimSpace(evidence.User) == "" {
		return errors.New("PostgreSQL runtime check returned an empty role")
	}
	if expected != "" && evidence.User != expected {
		return errors.New("PostgreSQL runtime identity does not match the expected role")
	}

	data, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	// Replace evidence atomically on retries and keep the file owner-readable only.
	role, err := os.CreateTemp(filepath.Dir(roleFile), ".runtime-role-*")
	if err != nil {
		return fmt.Errorf("create checked PostgreSQL runtime role file: %w", err)
	}
	defer os.Remove(role.Name())
	_, writeErr := role.WriteString(evidence.User)
	if err := errors.Join(writeErr, role.Close()); err != nil {
		return fmt.Errorf("write checked PostgreSQL runtime role file: %w", err)
	}
	if err := os.Rename(role.Name(), roleFile); err != nil {
		return fmt.Errorf("publish checked PostgreSQL runtime role file: %w", err)
	}
	if err := os.WriteFile(logFile, data, 0600); err != nil {
		return fmt.Errorf("write PostgreSQL runtime check termination log: %w", err)
	}
	return nil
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

func checkConnection(ctx context.Context, dsn string, migration bool) (databaseEvidence, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return databaseEvidence{}, errors.New("PostgreSQL connection or certificate verification failed")
	}
	defer conn.Close(ctx)
	var evidence databaseEvidence
	var database string
	var writable, privileged, canCreate bool
	err = conn.QueryRow(ctx, `SELECT current_user, current_database(),
		NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off',
		(SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls FROM pg_roles WHERE rolname = current_user),
		has_database_privilege(current_user, current_database(), 'CREATE'),
		to_regnamespace('kaname') IS NOT NULL`).Scan(&evidence.User, &database, &writable, &privileged, &canCreate, &evidence.HasSchema)
	if err != nil || database != os.Getenv("KANAME_PG_DATABASE") || !writable {
		return databaseEvidence{}, errors.New("PostgreSQL target is unavailable as a writable database")
	}
	if privileged || canCreate != migration {
		return databaseEvidence{}, errors.New("PostgreSQL identity does not have the required role boundaries")
	}
	return evidence, nil
}

func grantVersionReader(ctx context.Context, dsn, runtimeRole string) error {
	if runtimeRole == "" {
		return errors.New("missing PostgreSQL runtime role")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return errors.New("migration owner could not open PostgreSQL for the schema version grant")
	}
	defer conn.Close(ctx)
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
