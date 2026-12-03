// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestEnrollProjectCreateGen1ThroughMigrator(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ownerDSN, _ := registrationOriginDB(t, "fresh")
	ctx := context.Background()
	owner, err := pgxpool.New(ctx, ownerDSN)
	require.NoError(t, err)
	t.Cleanup(owner.Close)

	newLogin := func() (string, string) {
		t.Helper()
		login, password := ids.NewID("rol"), ids.NewID("pwd")
		quoted := pgx.Identifier{login}.Sanitize()
		_, err := owner.Exec(ctx, "CREATE ROLE "+quoted+" LOGIN NOINHERIT PASSWORD '"+password+"'")
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := owner.Exec(ctx, "DROP OWNED BY "+quoted)
			require.NoError(t, err)
			_, err = owner.Exec(ctx, "DROP ROLE "+quoted)
			require.NoError(t, err)
		})
		address, err := url.Parse(ownerDSN)
		require.NoError(t, err)
		address.User = url.UserPassword(login, password)
		return login, address.String()
	}
	runtime, runtimeDSN := newLogin()
	executor, executorDSN := newLogin()
	other, otherDSN := newLogin()

	lifecycle := func(action string, args ...string) {
		t.Helper()
		_, _, err := runCommandFS(t, migrations.FS, append([]string{
			"authority-bundle", action, "--dsn", ownerDSN,
		}, args...), nil)
		require.NoError(t, err)
	}
	lifecycle("bootstrap", "--image-only", "--runtime-role", runtime)

	const executorEnv = "KANAME_TEST_PROJECT_CREATION_EXECUTOR_DSN"
	enroll := func(login, seat string) (string, error) {
		t.Helper()
		out, _, err := runCommandFS(t, migrations.FS, []string{
			"authority-bundle", projectCreateGen1EnrollmentAction, "--dsn", ownerDSN,
			"--gen1", "--image-only", "--runtime-role", runtime, "--executor-role", login,
			"--executor-dsn-from-env", executorEnv,
		}, map[string]string{executorEnv: seat})
		if err != nil {
			require.Empty(t, out)
		}
		return out, err
	}
	countEnrollments := func() (count int) {
		t.Helper()
		require.NoError(t, owner.QueryRow(ctx, `SELECT count(*) FROM ONLY kaname.authority_project_create_executor`).Scan(&count))
		return count
	}
	_, err = enroll(executor, executorDSN)
	require.ErrorContains(t, err, "existing configured runtime/executor LOGIN pair")
	require.Zero(t, countEnrollments())

	const configure = `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`
	_, err = owner.Exec(ctx, configure, runtime, executor)
	require.NoError(t, err)
	_, err = enroll(other, otherDSN)
	require.ErrorContains(t, err, "requires the existing role pair")
	_, err = enroll(executor, runtimeDSN)
	require.ErrorContains(t, err, "does not match the primary database and LOGIN")
	require.Zero(t, countEnrollments())

	_, err = enroll(executor, executorDSN)
	require.ErrorContains(t, err, "requires Account.Create and Personal enrollment for the same Gen1 LOGIN pair")
	require.Zero(t, countEnrollments())
	const projectInstall = `SELECT kaname.authority_project_create_gen1_install_v1($1::regrole,$2::regrole)`
	ownerInstall := func(statements ...string) error {
		t.Helper()
		return pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
				return err
			}
			for _, sql := range statements {
				if _, err := tx.Exec(ctx, sql, runtime, executor); err != nil {
					return err
				}
			}
			return nil
		})
	}
	err = ownerInstall(projectInstall)
	require.ErrorContains(t, err, "requires Account.Create and Personal enrollment for the same Gen1 LOGIN pair")
	require.Zero(t, countEnrollments())
	require.NoError(t, ownerInstall(
		`SELECT kaname.authority_account_create_install_v1($1::regrole,$2::regrole)`,
		`SELECT kaname.authority_sa_create_install_v1($1::regrole,$2::regrole)`,
	))

	const personalReady = "kaname.authority_personal_bootstrap_ready_v1()"
	_, err = owner.Exec(ctx, "ALTER FUNCTION "+personalReady+" SET search_path=pg_catalog")
	require.NoError(t, err)
	_, err = enroll(executor, executorDSN)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Zero(t, countEnrollments())
	err = ownerInstall(projectInstall)
	require.ErrorContains(t, err, "requires Account.Create and Personal enrollment for the same Gen1 LOGIN pair")
	require.Zero(t, countEnrollments())
	_, err = owner.Exec(ctx, "ALTER FUNCTION "+personalReady+" SET search_path=pg_catalog,pg_temp")
	require.NoError(t, err)

	const guard = "kaname._authority_project_create_gen1_insert_v1()"
	_, err = owner.Exec(ctx, "ALTER FUNCTION "+guard+" SET search_path=pg_catalog")
	require.NoError(t, err)
	_, err = enroll(executor, executorDSN)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Zero(t, countEnrollments())
	_, err = owner.Exec(ctx, "ALTER FUNCTION "+guard+" SET search_path=pg_catalog,pg_temp")
	require.NoError(t, err)

	type enrollmentReceipt struct {
		Action   string                 `json:"action"`
		Profile  string                 `json:"profile"`
		Identity grantcoverage.Identity `json:"identity"`
	}
	readReceipt := func() enrollmentReceipt {
		t.Helper()
		out, err := enroll(executor, executorDSN)
		require.NoError(t, err)
		var receipt enrollmentReceipt
		require.NoError(t, json.Unmarshal([]byte(out), &receipt))
		require.Equal(t, projectCreateGen1EnrollmentAction, receipt.Action)
		require.Equal(t, "gen1", receipt.Profile)
		require.NotEmpty(t, receipt.Identity.ModelID)
		require.NotEmpty(t, receipt.Identity.CatalogID)
		require.NotEmpty(t, receipt.Identity.ProjectorVersion)
		return receipt
	}
	prepared := readReceipt()
	require.Equal(t, 1, countEnrollments())
	finite, err := pgxpool.New(ctx, executorDSN)
	require.NoError(t, err)
	t.Cleanup(finite.Close)
	requirePairReady := func() {
		t.Helper()
		var ready bool
		require.NoError(t, finite.QueryRow(ctx, `WITH runtime AS (
				SELECT oid,rolname::text AS name FROM pg_catalog.pg_roles WHERE rolname::text=$1)
			SELECT kaname.authority_account_create_ready_v1(oid,name)
			   AND kaname.authority_personal_bootstrap_ready_v1()
			   AND kaname.authority_project_create_gen1_ready_v1(oid,name)
			   AND kaname.authority_sa_create_ready_v1(oid,name)
			FROM runtime`, runtime).Scan(&ready))
		require.True(t, ready, "the authenticated finite seat must retain all installed ports")

		for _, marker := range []string{"authority_account_create_executor", "authority_project_create_executor", "authority_sa_create_executor"} {
			require.NoError(t, owner.QueryRow(ctx, `SELECT
			  (SELECT count(*) FROM aclexplode(c.relacl) a JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
			    WHERE a.grantee<>c.relowner AND r.rolname::text=$2 AND a.privilege_type='SELECT' AND NOT a.is_grantable)=1
			  AND (SELECT count(*) FROM aclexplode(c.relacl) a WHERE a.grantee<>c.relowner)=1
			  FROM pg_catalog.pg_class c WHERE c.oid=to_regclass('kaname.'||$1)`, marker, runtime).Scan(&ready))
			require.True(t, ready, marker)
		}
	}
	requirePairReady()
	_, err = owner.Exec(ctx, `DELETE FROM ONLY kaname.authority_account_create_executor WHERE singleton`)
	var dependency *pgconn.PgError
	require.ErrorAs(t, err, &dependency)
	require.Equal(t, "23503", dependency.Code)
	require.Equal(t, "authority_project_create_executor_account_pair_fk", dependency.ConstraintName)

	const marker = `SELECT xmin::text FROM ONLY kaname.authority_project_create_executor WHERE singleton`
	var before, after string
	require.NoError(t, owner.QueryRow(ctx, marker).Scan(&before))
	lifecycle("bootstrap", "--image-only", "--runtime-role", runtime)
	requirePairReady()
	require.Equal(t, prepared, readReceipt())

	lifecycle("activate", "--image-only")
	lifecycle("bootstrap", "--image-only", "--runtime-role", runtime)
	requirePairReady()
	require.Equal(t, prepared, readReceipt())

	_, err = owner.Exec(ctx, configure, runtime, executor)
	require.NoError(t, err)
	requirePairReady()
	require.Equal(t, prepared, readReceipt())
	require.NoError(t, owner.QueryRow(ctx, marker).Scan(&after))
	require.Equal(t, before, after, "repeating enrollment for the existing pair does not rewrite the marker")

	const installer = "kaname.authority_project_create_gen1_install_v1(regrole,regrole)"
	const apply = "kaname.authority_project_create_gen1_apply_v1(timestamptz,integer,integer,oid,text)"
	const ready = "kaname.authority_project_create_gen1_ready_v1(oid,text)"
	requireExecute := func(login, signature string, want bool) {
		t.Helper()
		var execute bool
		require.NoError(t, owner.QueryRow(ctx, `SELECT has_function_privilege($1::text,$2::text,'EXECUTE')`,
			login, signature).Scan(&execute))
		require.Equal(t, want, execute, "%s execute %s", login, signature)
	}
	requireExecute(executor, apply, true)
	requireExecute(executor, ready, true)
	requireExecute(runtime, apply, false)
	requireExecute(other, apply, false)
	requireExecute(executor, installer, false)
	requireExecute(runtime, installer, false)

	// Reissuing the same pair preserves issued ports without reviving a revoked port.
	_, err = owner.Exec(ctx, "REVOKE EXECUTE ON FUNCTION "+apply+" FROM "+pgx.Identifier{executor}.Sanitize())
	require.NoError(t, err)
	_, err = owner.Exec(ctx, configure, runtime, executor)
	require.NoError(t, err)
	requireExecute(executor, apply, false)
	requireExecute(executor, ready, true)

	// Rotating away and back leaves the enrollment row and does not revive its privileges.
	_, err = owner.Exec(ctx, configure, runtime, other)
	require.NoError(t, err)
	requireExecute(executor, ready, false)
	requireExecute(other, ready, false)
	_, err = enroll(other, otherDSN)
	require.ErrorContains(t, err, "already enrolled for another LOGIN pair")
	_, err = owner.Exec(ctx, configure, runtime, executor)
	require.NoError(t, err)
	requireExecute(executor, ready, false)
	_, err = owner.Exec(ctx, configure, runtime, executor)
	require.NoError(t, err)
	requireExecute(executor, ready, false)
	requireExecute(executor, apply, false)

	lifecycle("close")
	lifecycle("stage-full", "--image-only")
	lifecycle("activate-full", "--image-only")
	_, err = enroll(executor, executorDSN)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.NoError(t, owner.QueryRow(ctx, marker).Scan(&after))
	require.Equal(t, before, after)
}
