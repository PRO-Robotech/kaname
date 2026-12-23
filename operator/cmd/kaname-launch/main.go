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
	terminationLog      = "/dev/termination-log"
)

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
	dsn, err := databaseURL(databaseDirectory)
	if err != nil {
		return err
	}
	if args[0] == "check-runtime" {
		evidence, err := checkConnection(dsn, false)
		if err != nil {
			return err
		}
		data, err := json.Marshal(evidence)
		if err != nil {
			return err
		}
		return os.WriteFile(terminationLog, data, 0600)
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
		for _, key := range []struct{ file, env string }{
			{"jwks-keyring", "KANAME_JWKS_ENC_KEY"},
			{"second-factor-keyring", "KANAME_SECOND_FACTOR_ENC_KEY"},
		} {
			value, err := readInput(keysDirectory, key.file)
			if err != nil {
				return err
			}
			if err := os.Setenv(key.env, value); err != nil {
				return err
			}
		}
		command = args[1:]
	case "migrate", "bootstrap":
		if _, err := checkConnection(dsn, true); err != nil {
			return err
		}
		if args[0] == "bootstrap" {
			runtimeRole := os.Getenv("KANAME_PG_RUNTIME_ROLE")
			if err := grantVersionReader(dsn, runtimeRole); err != nil {
				return err
			}
			writer, err := databaseURL(roleWriterDirectory)
			if err != nil {
				return err
			}
			writerIdentity, err := checkConnection(writer, false)
			if err != nil {
				return err
			}
			if writerIdentity.User == runtimeRole {
				return errors.New("runtime and role-writer PostgreSQL identities must be distinct")
			}
			return prepareAuthority(context.Background(), dsn, writer, runtimeRole, writerIdentity.User)
		}
		if err := os.Setenv("MIGRATOR_DSN", dsn); err != nil {
			return err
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

func checkConnection(dsn string, migration bool) (databaseEvidence, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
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
	if migration && evidence.User == os.Getenv("KANAME_PG_RUNTIME_ROLE") {
		return databaseEvidence{}, errors.New("migration and runtime PostgreSQL identities must be distinct")
	}
	return evidence, nil
}

func grantVersionReader(dsn, runtimeRole string) error {
	if runtimeRole == "" {
		return errors.New("missing PostgreSQL runtime role")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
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
