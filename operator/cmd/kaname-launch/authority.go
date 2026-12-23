// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	migratorPath            = "/usr/local/bin/kaname-migrator"
	authorityExecutorDSNEnv = "KANAME_AUTHORITY_EXECUTOR_DSN"
	bootstrapVerifierSHAEnv = "KANAME_BOOTSTRAP_PEM_SHA256"
)

// prepareAuthority follows the product Gen1 installation sequence in
// .github/scripts/stand-chart.sh using existing distinct PostgreSQL logins.
func prepareAuthority(ctx context.Context, ownerDSN, executorDSN, runtimeRole, executorRole string) error {
	if ownerDSN == "" || executorDSN == "" || ownerDSN == executorDSN ||
		strings.TrimSpace(runtimeRole) == "" || strings.TrimSpace(executorRole) == "" || runtimeRole == executorRole {
		return errors.New("authority setup requires separate owner, runtime and executor PostgreSQL logins")
	}
	verifier := os.Getenv(bootstrapVerifierSHAEnv)
	if verifier != "" {
		decoded, err := hex.DecodeString(verifier)
		if err != nil || len(decoded) != 32 || verifier != strings.ToLower(verifier) {
			return errors.New("bootstrap verifier digest must be a lowercase SHA-256 hexadecimal string")
		}
	}

	// Bootstrap verifies the existing model before any activation or enrollment.
	// A different model requires the product's authority update procedure.
	if err := runAuthorityCommand(ctx, ownerDSN, "", "bootstrap", "--runtime-role", runtimeRole, "--image-only"); err != nil {
		return err
	}
	owner, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		return errors.New("migration owner could not open PostgreSQL for authority setup")
	}
	defer owner.Close(ctx)

	var phase string
	if err := owner.QueryRow(ctx, `SELECT phase FROM kaname.authority_semantic_identity WHERE singleton`).Scan(&phase); err != nil {
		return authorityDatabaseError("read the Gen1 authority phase", err)
	}
	activate, err := authorityNeedsActivation(phase)
	if err != nil {
		return err
	}
	if activate {
		if err := runAuthorityCommand(ctx, ownerDSN, "", "activate", "--image-only"); err != nil {
			return err
		}
	}

	enrollment := []string{"--gen1", "--image-only", "--runtime-role", runtimeRole,
		"--executor-role", executorRole, "--executor-dsn-from-env", authorityExecutorDSNEnv}
	if err := runAuthorityCommand(ctx, ownerDSN, executorDSN, "enroll-credential-writers", enrollment...); err != nil {
		return err
	}
	if err := installGen1Authority(ctx, owner, runtimeRole, executorRole); err != nil {
		return err
	}
	if err := runAuthorityCommand(ctx, ownerDSN, executorDSN, "enroll-user-unblock", enrollment...); err != nil {
		return err
	}
	serviceAccountEnrollment := enrollment
	if verifier != "" {
		serviceAccountEnrollment = append(serviceAccountEnrollment, "--bootstrap-pem-sha256", verifier)
	}
	if err := runAuthorityCommand(ctx, ownerDSN, executorDSN, "enroll-service-account-writers", serviceAccountEnrollment...); err != nil {
		return err
	}
	if err := runAuthorityCommand(ctx, ownerDSN, executorDSN, "enroll-module-seed", enrollment...); err != nil {
		return err
	}
	return runAuthorityCommand(ctx, ownerDSN, "", "stage-module-seed", "--gen1", "--image-only")
}

func authorityNeedsActivation(phase string) (bool, error) {
	switch phase {
	case "prepared":
		return true, nil
	case "active":
		return false, nil
	default:
		return false, errors.New("Gen1 authority is outside the prepared or active phase")
	}
}

// The product's stand-chart-authority-gen1.sql installs these contracts under
// one owner transaction after the credential command has enrolled the pair.
func installGen1Authority(ctx context.Context, owner *pgx.Conn, runtimeRole, executorRole string) error {
	err := pgx.BeginTxFunc(ctx, owner, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		for _, query := range []string{
			`SELECT kaname.authority_protocol_drain()`,
			`SELECT kaname.authority_binding_gen1_metadata_install_v1()`,
			`SELECT kaname.authority_group_gen1_metadata_install_v1()`,
		} {
			if _, err := tx.Exec(ctx, query); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `SELECT kaname.authority_account_create_install_v1($1::text::regrole, $2::text::regrole)`,
			pgx.Identifier{runtimeRole}.Sanitize(), pgx.Identifier{executorRole}.Sanitize())
		return err
	})
	if err != nil {
		return authorityDatabaseError("install the Gen1 binding, group and account authority", err)
	}
	return nil
}

func authorityDatabaseError(action string, err error) error {
	var postgres *pgconn.PgError
	if errors.As(err, &postgres) {
		return fmt.Errorf("could not %s (PostgreSQL SQLSTATE %s)", action, postgres.SQLState())
	}
	return fmt.Errorf("could not %s", action)
}

func migratorCommand(ctx context.Context, ownerDSN, executorDSN string, arguments ...string) *exec.Cmd {
	command := exec.CommandContext(ctx, migratorPath, arguments...)
	command.Env = append(os.Environ(), "MIGRATOR_DSN="+ownerDSN, authorityExecutorDSNEnv+"="+executorDSN)
	return command
}

func runAuthorityCommand(ctx context.Context, ownerDSN, executorDSN, action string, arguments ...string) error {
	return runMigrator(ctx, ownerDSN, executorDSN, "authority-bundle "+action,
		append([]string{"authority-bundle", action}, arguments...)...)
}

func runMigrator(ctx context.Context, ownerDSN, executorDSN, stage string, arguments ...string) error {
	command := migratorCommand(ctx, ownerDSN, executorDSN, arguments...)
	// Keep subprocess output private because database diagnostics can contain DSNs.
	if err := command.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s interrupted: %w", stage, context.Cause(ctx))
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Errorf("%s exited with status %d", stage, exit.ExitCode())
		}
		return fmt.Errorf("could not start %s", stage)
	}
	return nil
}
