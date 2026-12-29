// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	migratorPath                  = "/usr/local/bin/kaname-migrator"
	authorityExecutorDSNEnv       = "KANAME_AUTHORITY_EXECUTOR_DSN"
	bootstrapVerifierSHAEnv       = "KANAME_BOOTSTRAP_PEM_SHA256"
	authorityHandoffKey     int32 = 0x41555448 // AUTH
)

// prepareAuthority enrolls the three distinct PostgreSQL logins for Gen1.
func prepareAuthority(ctx context.Context, ownerDSN, executorDSN, runtimeRole, executorRole string) error {
	return prepareAuthorityAfterImport(ctx, ownerDSN, executorDSN, runtimeRole, executorRole, nil, nil)
}

func prepareAuthorityAfterImport(ctx context.Context, ownerDSN, executorDSN, runtimeRole, executorRole string,
	handoff *managedAuthorityHandoff, verify func(context.Context, authorityCompletionReader, *pgx.Conn) error,
) error {
	if ownerDSN == "" || executorDSN == "" || ownerDSN == executorDSN ||
		strings.TrimSpace(runtimeRole) == "" || strings.TrimSpace(executorRole) == "" || runtimeRole == executorRole {
		return errors.New("authority setup requires separate owner, runtime and executor PostgreSQL logins")
	}
	if handoff != nil && (verify == nil || runtimeRole != handoff.Runtime.Name || executorRole != handoff.Executor.Name) {
		return errManagedAuthorityTarget
	}
	verifier := os.Getenv(bootstrapVerifierSHAEnv)
	if verifier != "" {
		decoded, err := hex.DecodeString(verifier)
		if err != nil || len(decoded) != 32 || verifier != strings.ToLower(verifier) {
			return errors.New("bootstrap verifier digest must be a lowercase SHA-256 hexadecimal string")
		}
	}

	preparation := authorityPreparation{
		ownerDSN: ownerDSN, executorDSN: executorDSN, runtimeRole: runtimeRole, executorRole: executorRole,
		verifier: verifier, handoff: handoff,
	}
	if handoff == nil {
		owner, err := pgx.Connect(ctx, ownerDSN)
		if err != nil {
			return errors.New("migration owner could not open PostgreSQL for authority setup")
		}
		defer owner.Close(ctx)
		// The legacy initializer still waits for the importer under its outer
		// INIT lock, before reading any authority state.
		waitCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		if _, err := owner.Exec(waitCtx, `SELECT pg_catalog.pg_advisory_xact_lock($1, $2)`,
			initializationLockNamespace, authorityHandoffKey); err != nil {
			return authorityDatabaseError("wait for the pre-activation import", err)
		}
		preparation.owner = owner
	} else {
		owner, err := handoff.connect(ctx, ownerDSN, handoff.owner())
		if err != nil {
			return err
		}
		defer owner.Close(ctx)
		executor, err := handoff.connect(ctx, executorDSN, handoff.Executor)
		if err != nil {
			return err
		}
		defer executor.Close(ctx)
		preparation.owner = managedAuthorityOwner{Conn: owner, handoff: handoff}
		preparation.executor = executor
	}
	if err := preparation.prepare(ctx); err != nil {
		return err
	}
	if handoff == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	if err := handoff.check(ctx, preparation.owner, handoff.owner(), false); err != nil {
		return err
	}
	if err := handoff.check(ctx, preparation.executor, handoff.Executor, false); err != nil {
		return err
	}
	return verify(ctx, preparation.owner, preparation.executor)
}

type authorityPreparation struct {
	owner                                            authorityWriteConnection
	executor                                         *pgx.Conn
	ownerDSN, executorDSN, runtimeRole, executorRole string
	verifier                                         string
	handoff                                          *managedAuthorityHandoff
}

func (a authorityPreparation) prepare(ctx context.Context) error {
	var directOwner bool
	if err := a.owner.QueryRow(ctx, `SELECT current_user=session_user AND current_setting('role')='none'
		AND EXISTS (SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_roles r ON r.oid=c.relowner
			WHERE c.oid='kaname.authority_writer_protocol'::regclass AND r.rolname=session_user AND r.rolcanlogin)`).Scan(&directOwner); err != nil {
		return authorityDatabaseError("check the authority migration owner", err)
	}
	if !directOwner {
		return errors.New("authority setup requires the migration owner's distinct PostgreSQL login")
	}
	if a.handoff != nil && a.handoff.AuthorityMode == authorityModeFull {
		return a.prepareFull(ctx)
	}
	enrollment := []string{"--gen1", "--image-only", "--runtime-role", a.runtimeRole,
		"--executor-role", a.executorRole, "--executor-dsn-from-env", authorityExecutorDSNEnv}
	complete, err := readAuthorityCompletion(ctx, a.owner, a.runtimeRole, a.executorRole, a.verifier)
	if err != nil {
		return err
	}
	if complete != nil {
		ready, err := a.executorReady(ctx, complete)
		if err != nil {
			return err
		}
		if ready {
			if err := a.run(ctx, "", "verify", "--image-only"); err != nil {
				return err
			}
			if err := a.applyImageRolesAndEnrollWriters(ctx, *complete, enrollment); err != nil {
				return err
			}
			if err := a.ensureGroupAuthority(ctx); err != nil {
				return err
			}
			if err := ensureOperationEnrollment(ctx, a.owner, complete); err != nil {
				return err
			}
			// An older approval can confirm the bundle used by the installed writer.
			// The application needs an approval for this image's exact seed document.
			if err := a.run(ctx, "", "stage-module-seed", "--gen1", "--image-only"); err != nil {
				return err
			}
			fmt.Println("Reusing verified Kaname Gen1 authority preparation")
			return nil
		}
	}

	// Bootstrap verifies the existing model before any activation or enrollment.
	// A different model requires the product's authority update procedure.
	if err := a.run(ctx, "", "bootstrap", "--runtime-role", a.runtimeRole, "--image-only"); err != nil {
		return err
	}

	var phase string
	if err := a.owner.QueryRow(ctx, `SELECT phase FROM kaname.authority_semantic_identity WHERE singleton`).Scan(&phase); err != nil {
		return authorityDatabaseError("read the Gen1 authority phase", err)
	}
	activate, err := authorityNeedsActivation(phase)
	if err != nil {
		return err
	}
	if activate {
		if err := a.run(ctx, "", "activate", "--image-only"); err != nil {
			return err
		}
	}

	if err := a.run(ctx, a.executorDSN, "enroll-credential-writers", enrollment...); err != nil {
		return err
	}
	if err := installGen1Authority(ctx, a.owner, a.runtimeRole, a.executorRole); err != nil {
		return err
	}
	if err := a.applyImageRolesAndEnrollWriters(ctx, authorityCompletion{}, enrollment); err != nil {
		return err
	}
	if err := a.run(ctx, a.executorDSN, "enroll-user-unblock", enrollment...); err != nil {
		return err
	}
	serviceAccountEnrollment := enrollment
	if a.verifier != "" {
		serviceAccountEnrollment = append(serviceAccountEnrollment, "--bootstrap-pem-sha256", a.verifier)
	}
	if err := a.run(ctx, a.executorDSN, "enroll-service-account-writers", serviceAccountEnrollment...); err != nil {
		return err
	}
	if err := a.run(ctx, a.executorDSN, "enroll-module-seed", enrollment...); err != nil {
		return err
	}
	if err := a.ensureGroupAuthority(ctx); err != nil {
		return err
	}
	return a.run(ctx, "", "stage-module-seed", "--gen1", "--image-only")
}

type authorityCompletion struct {
	runtimeOID, executorOID       uint32
	modelID, catalogID, projector string
	fullApprovalID                string
	projectEnrolled, roleEnrolled bool
}

type authorityCompletionReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// The owner-only image approval is immutable and is staged last. An active
// phase without the approval and matching enrolled LOGINs can be a partial
// installation. Kaname startup still checks the exact embedded seed document.
func readAuthorityCompletion(ctx context.Context, owner authorityCompletionReader, runtimeRole, executorRole, verifier string) (*authorityCompletion, error) {
	const query = `SELECT runtime.oid, executor.oid, bundle.model_id, bundle.catalog_id, bundle.projector_version,
			EXISTS (SELECT FROM ONLY kaname.authority_project_create_executor),
			kaname.authority_role_gen1_installation_required_v1()
		FROM ONLY kaname.authority_role_actor_login AS pair
		JOIN pg_catalog.pg_roles AS runtime ON (runtime.oid, runtime.rolname)=(pair.runtime_oid, pair.runtime_name)
		JOIN pg_catalog.pg_roles AS executor ON (executor.oid, executor.rolname)=(pair.role_oid, pair.role_name)
		JOIN ONLY kaname.authority_account_create_executor AS account
			ON (account.runtime_oid, account.runtime_name, account.executor_oid, account.executor_name)=
			   (pair.runtime_oid, pair.runtime_name, pair.role_oid, pair.role_name)
		JOIN ONLY kaname.authority_sa_create_executor AS service_account
			ON (service_account.runtime_oid, service_account.runtime_name, service_account.executor_oid, service_account.executor_name)=
			   (pair.runtime_oid, pair.runtime_name, pair.role_oid, pair.role_name)
		JOIN ONLY kaname.authority_sa_key_bootstrap_pin AS pin ON pin.runtime_oid=pair.runtime_oid
		CROSS JOIN kaname.authority_protocol_read_bundle() AS bundle
		WHERE pair.singleton AND account.singleton AND service_account.singleton AND pin.singleton
			AND runtime.rolname::text=$1 AND executor.rolname::text=$2
			AND runtime.oid<>executor.oid AND ($3='' OR pin.pem_sha256=$3)
			AND kaname._authority_role_actor_ordinary_login_v1(runtime.oid)
			AND kaname._authority_role_actor_ordinary_login_v1(executor.oid)
			AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members WHERE roleid=executor.oid)
			AND EXISTS (SELECT FROM ONLY kaname.authority_semantic_identity WHERE singleton AND phase='active')
			AND EXISTS (SELECT FROM ONLY kaname.authority_writer_contract WHERE singleton AND required_contract=1 AND staged_contract=1)
			AND EXISTS (SELECT FROM ONLY kaname.authority_module_seed_approval AS approval
				WHERE approval.module='iam' AND approval.selection='image-own' AND approval.writer_contract=1
					AND approval.publication_revision IS NULL AND approval.publication_digest IS NULL
					AND (approval.model_id, approval.catalog_id, approval.projector_version)=
					    (bundle.model_id, bundle.catalog_id, bundle.projector_version))
			AND pg_catalog.has_schema_privilege(executor.oid, 'kaname', 'USAGE')
			AND pg_catalog.has_function_privilege(executor.oid,
				'kaname.authority_module_seed_execute_ready_v1(oid,text,integer,text,text,text,bigint,text)', 'EXECUTE')`
	var found authorityCompletion
	err := owner.QueryRow(ctx, query, runtimeRole, executorRole, verifier).
		Scan(&found.runtimeOID, &found.executorOID, &found.modelID, &found.catalogID, &found.projector,
			&found.projectEnrolled, &found.roleEnrolled)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, authorityDatabaseError("read completed Kaname Gen1 authority preparation", err)
	}
	return &found, nil
}

func (a authorityPreparation) executorReady(ctx context.Context, c *authorityCompletion) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn := a.executor
	if conn == nil {
		var err error
		conn, err = pgx.Connect(ctx, a.executorDSN)
		if err != nil {
			return false, errors.New("could not connect as the Gen1 role writer to verify its enrollment")
		}
		defer conn.Close(ctx)
	}
	return c.executorReady(ctx, conn, a.runtimeRole, a.executorRole)
}

func (c authorityCompletion) executorReady(ctx context.Context, conn *pgx.Conn, runtimeRole, executorRole string) (bool, error) {
	var ready bool
	err := pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT current_user=session_user AND EXISTS (
			SELECT FROM pg_catalog.pg_roles WHERE oid=$1::oid AND rolname=session_user AND rolname::text=$2)
			AND kaname.authority_module_seed_execute_ready_v1($3::oid, $4::text, 1, $5::text, $6::text, $7::text, 0::bigint, '') IS TRUE`,
			c.executorOID, executorRole, c.runtimeOID, runtimeRole, c.modelID, c.catalogID, c.projector).Scan(&ready); err != nil {
			return err
		}
		if ready && c.projectEnrolled {
			return requireProjectAuthority(ctx, tx, runtimeRole)
		}
		return nil
	})
	if err != nil {
		return false, authorityDatabaseError("verify the Gen1 role writer enrollment", err)
	}
	return ready, nil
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

// Each product command checks the exact Gen1 bundle, role pair and writer
// dependencies under the owner barrier, then verifies the executor login.
// A failed second enrollment can resume after the committed first one.
func (c authorityCompletion) missingWriters() []string {
	var actions []string
	if !c.projectEnrolled {
		actions = append(actions, "enroll-project-create-gen1")
	}
	if !c.roleEnrolled {
		actions = append(actions, "enroll-role-gen1")
	}
	return actions
}

func (a authorityPreparation) applyImageRolesAndEnrollWriters(ctx context.Context, c authorityCompletion, enrollment []string) error {
	// The image can declare new system roles after an upgrade. Apply them as
	// the migration owner on every initialization, before API startup or new
	// writer enrollment. INIT already serializes the owner commands across Pods.
	if err := a.run(ctx, "", "apply-module-roles", "--gen1", "--image-only"); err != nil {
		return err
	}
	// Pre-upgrade installations may already have staged the seed while either
	// signed writer was missing.
	for _, action := range c.missingWriters() {
		if err := a.run(ctx, a.executorDSN, action, enrollment...); err != nil {
			return err
		}
	}
	return nil
}

func requireProjectAuthority(ctx context.Context, executor authorityCompletionReader, runtimeRole string) error {
	var ready bool
	err := executor.QueryRow(ctx, `SELECT current_user=session_user AND
		kaname.authority_project_create_gen1_ready_v1($1::text::regrole::oid, $2::text) IS TRUE`,
		pgx.Identifier{runtimeRole}.Sanitize(), runtimeRole).Scan(&ready)
	if err != nil {
		return authorityDatabaseError("verify the Gen1 project creator", err)
	}
	if !ready {
		return errors.New("Gen1 project creator does not match the enrolled role pair")
	}
	return nil
}

// Metadata enrollment alone does not install the signed CreateGroup command.
// Check the actual executor on every startup. Do not drain a ready installation
// or overwrite an existing pair when it fails verification.
func (a authorityPreparation) ensureGroupAuthority(ctx context.Context) error {
	var installed bool
	if err := a.owner.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.authority_group_create_executor)`).Scan(&installed); err != nil {
		return authorityDatabaseError("read the Gen1 group creator", err)
	}
	if !installed {
		err := pgx.BeginFunc(ctx, a.owner, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `SELECT kaname.authority_group_create_install_v1($1::text::regrole, $2::text::regrole)
				WHERE NOT EXISTS (SELECT FROM ONLY kaname.authority_group_create_executor)`,
				pgx.Identifier{a.runtimeRole}.Sanitize(), pgx.Identifier{a.executorRole}.Sanitize())
			return err
		})
		if err != nil {
			return authorityDatabaseError("install the Gen1 group creator", err)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	executor := a.executor
	if executor == nil {
		var err error
		executor, err = pgx.Connect(ctx, a.executorDSN)
		if err != nil {
			return errors.New("could not connect to verify the Gen1 group creator")
		}
		defer executor.Close(ctx)
	}
	return requireGroupAuthority(ctx, executor, a.runtimeRole, a.executorRole)
}

func requireGroupAuthority(ctx context.Context, executor authorityCompletionReader, runtimeRole, executorRole string) error {
	var ready bool
	err := executor.QueryRow(ctx, `SELECT current_user=session_user AND session_user::text=$3
		AND kaname.authority_group_create_ready_v1($1::text::regrole::oid, $2::text) IS TRUE
		AND NOT has_any_column_privilege(current_user, 'kaname.groups', 'INSERT')`,
		pgx.Identifier{runtimeRole}.Sanitize(), runtimeRole, executorRole).Scan(&ready)
	if err != nil {
		return authorityDatabaseError("verify the Gen1 group creator", err)
	}
	if !ready {
		return errors.New("Gen1 group creator does not match the enrolled role pair")
	}
	return nil
}

// Register the dependent commands in order under one owner transaction.
func installGen1Authority(ctx context.Context, owner authorityWriteConnection, runtimeRole, executorRole string) error {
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
	env := slices.DeleteFunc(launchEnvironment(), func(item string) bool {
		return strings.HasPrefix(item, managedAuthorityEnv+"=") ||
			strings.HasPrefix(item, initializerAuthorityModeEnv+"=")
	})
	command.Env = append(env, "MIGRATOR_DSN="+ownerDSN, authorityExecutorDSNEnv+"="+executorDSN)
	return command
}

func newAuthorityCommand(ctx context.Context, handoff *managedAuthorityHandoff, ownerDSN, executorDSN, action string, arguments ...string) (*exec.Cmd, error) {
	command := migratorCommand(ctx, ownerDSN, executorDSN,
		append([]string{"authority-bundle", action}, arguments...)...)
	if handoff != nil {
		if handoff.AuthorityMode != "" && handoff.AuthorityMode != authorityModeFull {
			return nil, errInitializerAuthorityMode
		}
		data, err := json.Marshal(handoff)
		if err != nil {
			return nil, errors.New("could not encode the PostgreSQL authority handoff")
		}
		command.Env = append(command.Env, managedAuthorityEnv+"="+string(data))
	}
	return command, nil
}

func (a authorityPreparation) run(ctx context.Context, executorDSN, action string, arguments ...string) error {
	command, err := newAuthorityCommand(ctx, a.handoff, a.ownerDSN, executorDSN, action, arguments...)
	if err != nil {
		return err
	}
	return runMigratorCommand(ctx, command, "authority-bundle "+action)
}

func runMigrator(ctx context.Context, ownerDSN, executorDSN, stage string, arguments ...string) error {
	return runMigratorCommand(ctx, migratorCommand(ctx, ownerDSN, executorDSN, arguments...), stage)
}

func runMigratorCommand(ctx context.Context, command *exec.Cmd, stage string) error {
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
