// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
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

func TestEnrollCredentialWritersThroughMigrator(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ownerDSN, _ := registrationOriginDB(t, "fresh")
	ctx := context.Background()
	owner, err := pgxpool.New(ctx, ownerDSN)
	require.NoError(t, err)
	t.Cleanup(owner.Close)

	const executorEnv = "KANAME_TEST_CREDENTIAL_ENROLLMENT_EXECUTOR_DSN"
	newLogin := func() (string, string, string) {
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
		return login, password, address.String()
	}
	runtime, _, runtimeDSN := newLogin()
	executor, password, executorDSN := newLogin()
	other, _, otherDSN := newLogin()

	runEnrollment := func(action, dsn, login, seat string, flags ...string) (string, error) {
		t.Helper()
		args := append([]string{"authority-bundle", action, "--dsn", dsn,
			"--runtime-role", runtime, "--executor-role", login, "--executor-dsn-from-env", executorEnv}, flags...)
		out, stderr, err := runCommandFS(t, migrations.FS, args, map[string]string{executorEnv: seat})
		require.False(t, strings.Contains(out+stderr, password), "executor password appeared in command output")
		if err != nil {
			require.False(t, strings.Contains(err.Error(), password), "executor password appeared in command error")
			require.Empty(t, out, "a refused command must emit no receipt")
		}
		return out, err
	}
	run := func(dsn, login, seat string, flags ...string) (string, error) {
		t.Helper()
		return runEnrollment(enrollAuthenticationWritersAction, dsn, login, seat, flags...)
	}
	lifecycle := func(action string) {
		t.Helper()
		_, _, err := runCommandFS(t, migrations.FS, []string{"authority-bundle", action, "--dsn", ownerDSN, "--image-only"}, nil)
		require.NoError(t, err)
	}
	acl := func(login, signature string) bool {
		t.Helper()
		var execute bool
		require.NoError(t, owner.QueryRow(ctx, `SELECT pg_catalog.has_function_privilege($1::text,$2::text,'EXECUTE')`, login, signature).Scan(&execute))
		return execute
	}
	const accessKey = "kaname.authority_access_key_registration_execute_v1(timestamptz)"
	const userToken = "kaname.authority_user_token_issue_ready_v1()"
	const gen1Reset = "kaname.authority_reset_second_factor_staged_ready_v1(oid,text,text,text,text)"
	const fullReset = "kaname.authority_reset_second_factor_full_ready_v1(oid,text,text,text,text,bigint,text)"
	const gen1ResetCreate = "kaname.authority_reset_second_factor_staged_create_v1(oid,text,text,text,text,text,text,text,bytea,text,text,text,timestamptz)"
	const gen1ResetApply = "kaname.authority_reset_second_factor_staged_apply_v1(oid,text,text,text,text,text,text,bytea,text,text,text,timestamptz,text,text,bytea)"
	const fullResetCreate = "kaname.authority_reset_second_factor_full_create_v1(oid,text,text,text,text,text,text,text,bytea,text,text,text,timestamptz,bigint,text)"
	const fullResetApply = "kaname.authority_reset_second_factor_full_apply_v1(oid,text,text,text,text,text,text,bytea,text,text,text,timestamptz,text,text,bytea,bigint,text)"
	const gen1Unblock = "kaname.authority_user_unblock_gen1_execute_v1(bytea)"
	const fullUnblock = "kaname.authority_user_unblock_full_execute_v1(bytea)"
	const fullUnblockReady = "kaname.authority_user_unblock_full_ready_v1(oid,text,text,text,text,bigint,text)"
	const membershipReady = "kaname.membership_access_ready(oid,text,text,text,text,bigint,text)"
	const membershipFinish = "kaname.membership_access_finish(timestamptz,text,timestamptz)"
	pairCount := func() int {
		t.Helper()
		var count int
		require.NoError(t, owner.QueryRow(ctx, `SELECT count(*) FROM ONLY kaname.authority_role_actor_login`).Scan(&count))
		return count
	}
	type enrollmentReceipt struct {
		Action   string                 `json:"action"`
		Profile  string                 `json:"profile"`
		Identity grantcoverage.Identity `json:"identity"`
		Revision int64                  `json:"revision"`
		Digest   string                 `json:"digest"`
	}
	readReceipt := func(action string, flags ...string) enrollmentReceipt {
		t.Helper()
		out, err := runEnrollment(action, ownerDSN, executor, executorDSN, flags...)
		require.NoError(t, err)
		var result enrollmentReceipt
		require.NoError(t, json.Unmarshal([]byte(out), &result))
		require.Equal(t, action, result.Action)
		require.NotEmpty(t, result.Identity.ModelID)
		require.NotEmpty(t, result.Identity.CatalogID)
		require.NotEmpty(t, result.Identity.ProjectorVersion)
		return result
	}
	receipt := func(flags ...string) enrollmentReceipt {
		t.Helper()
		return readReceipt(enrollAuthenticationWritersAction, flags...)
	}

	_, _, err = runCommandFS(t, migrations.FS, []string{"authority-bundle", "bootstrap", "--dsn", ownerDSN,
		"--image-only", "--runtime-role", runtime}, nil)
	require.NoError(t, err)
	const roleInstaller = "kaname.authority_role_gen1_install_v1()"
	const roleApply = "kaname._authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz)"
	const rolePrivate = "kaname._authority_role_gen1_prepare_v1(jsonb,jsonb,jsonb,text,text,text,jsonb,oid,text)"
	roleInstalled := func() bool {
		t.Helper()
		var installed bool
		require.NoError(t, owner.QueryRow(ctx, `SELECT kaname.authority_role_gen1_installation_required_v1()`).Scan(&installed))
		return installed
	}
	_, err = runEnrollment(roleGen1EnrollmentAction, ownerDSN, executor, executorDSN, "--gen1", "--image-only")
	require.ErrorContains(t, err, "existing configured runtime/executor LOGIN pair")
	require.Zero(t, pairCount())
	require.False(t, roleInstalled())
	require.False(t, acl(executor, roleApply))
	_, err = run(ownerDSN, executor, runtimeDSN, "--gen1", "--image-only")
	require.ErrorContains(t, err, "does not match the primary database and LOGIN")
	require.Zero(t, pairCount())
	invalidDSN := "postgres://executor:%zz" + password + "@127.0.0.1/invalid"
	_, err = run(ownerDSN, executor, invalidDSN, "--gen1", "--image-only")
	require.ErrorContains(t, err, "не удалось разобрать DSN executor")
	badLogin, err := url.Parse(executorDSN)
	require.NoError(t, err)
	badLogin.User = url.UserPassword(executor, password+"-invalid")
	_, err = run(ownerDSN, executor, badLogin.String(), "--gen1", "--image-only")
	require.ErrorContains(t, err, "open credential executor connection")
	require.Zero(t, pairCount())
	_, err = run(ownerDSN, executor, executorDSN, "--full", "--image-only")
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	_, err = runEnrollment(userUnblockEnrollmentAction, ownerDSN, executor, executorDSN, "--full", "--image-only")
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Zero(t, pairCount())
	require.False(t, acl(executor, fullUnblock))
	_, err = run(runtimeDSN, executor, executorDSN, "--gen1", "--image-only")
	var denied *pgconn.PgError
	require.ErrorAs(t, err, &denied)
	require.Equal(t, "42501", denied.Code)
	require.Zero(t, pairCount())
	_, err = runEnrollment(roleGen1EnrollmentAction, runtimeDSN, executor, executorDSN, "--gen1", "--image-only")
	require.ErrorAs(t, err, &denied)
	require.Equal(t, "42501", denied.Code)
	require.False(t, roleInstalled())

	// A rejected UserToken install rolls back just that step. The command
	// emits a receipt only after a retry proves all three live admissions.
	_, err = owner.Exec(ctx, `ALTER TABLE kaname.user_oauth_clients DISABLE TRIGGER user_oauth_clients_quota_count`)
	require.NoError(t, err)
	_, err = run(ownerDSN, executor, executorDSN, "--gen1", "--image-only")
	require.ErrorContains(t, err, "install UserToken Issue")
	require.Equal(t, 1, pairCount())
	require.True(t, acl(executor, accessKey))
	require.False(t, acl(executor, userToken))
	require.False(t, acl(executor, gen1Reset))
	_, err = owner.Exec(ctx, `ALTER TABLE kaname.user_oauth_clients ENABLE TRIGGER user_oauth_clients_quota_count`)
	require.NoError(t, err)
	prepared := receipt("--gen1", "--image-only")
	require.Equal(t, "gen1", prepared.Profile)
	// The Membership command checks the actual pair and primary endpoint
	// before granting any of its ports.
	_, err = runEnrollment(membershipAccessEnrollmentAction, ownerDSN, executor, runtimeDSN, "--gen1", "--image-only")
	require.ErrorContains(t, err, "does not match the primary database and LOGIN")
	wrongDatabase, err := url.Parse(executorDSN)
	require.NoError(t, err)
	wrongDatabase.Path += "_different"
	_, err = runEnrollment(membershipAccessEnrollmentAction, ownerDSN, executor, wrongDatabase.String(), "--gen1", "--image-only")
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	_, err = runEnrollment(membershipAccessEnrollmentAction, runtimeDSN, executor, executorDSN, "--gen1", "--image-only")
	require.ErrorAs(t, err, &denied)
	require.Equal(t, "42501", denied.Code)
	require.False(t, acl(executor, membershipReady))
	require.Equal(t, enrollmentReceipt{Action: membershipAccessEnrollmentAction, Profile: "gen1", Identity: prepared.Identity},
		readReceipt(membershipAccessEnrollmentAction, "--gen1", "--image-only", "--expected-catalog", prepared.Identity.CatalogID))
	for _, signature := range []string{membershipReady, membershipFinish} {
		require.True(t, acl(executor, signature), signature)
		require.False(t, acl(runtime, signature), signature)
		require.False(t, acl(other, signature), signature)
	}
	require.False(t, acl(executor, gen1Unblock), "Membership enrollment does not install User.Unblock")

	// Установка Role требует готового BindingMetadata на той же паре LOGIN.
	{
		args := []string{"--gen1", "--image-only", "--expected-catalog", prepared.Identity.CatalogID}
		_, err := runEnrollment(roleGen1EnrollmentAction, ownerDSN, other, otherDSN, args...)
		require.ErrorContains(t, err, "requires the existing role pair")
		_, err = runEnrollment(roleGen1EnrollmentAction, ownerDSN, executor, runtimeDSN, args...)
		require.ErrorContains(t, err, "does not match the configured LOGIN")
		_, err = runEnrollment(roleGen1EnrollmentAction, ownerDSN, executor, executorDSN, args...)
		require.ErrorContains(t, err, "requires installed Gen1 BindingMetadata")
		require.False(t, roleInstalled())
		require.False(t, acl(executor, roleApply))

		_, err = owner.Exec(ctx, `SELECT kaname.authority_protocol_drain(); SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
		require.NoError(t, err)
		seatName := pgx.Identifier{executor}.Sanitize()
		_, err = owner.Exec(ctx, "GRANT EXECUTE ON FUNCTION "+rolePrivate+" TO "+seatName)
		require.NoError(t, err)
		_, err = runEnrollment(roleGen1EnrollmentAction, ownerDSN, executor, executorDSN, args...)
		require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
		require.False(t, roleInstalled())
		require.False(t, acl(executor, roleApply))
		_, err = owner.Exec(ctx, "REVOKE EXECUTE ON FUNCTION "+rolePrivate+" FROM "+seatName)
		require.NoError(t, err)

		_, err = owner.Exec(ctx, "ALTER FUNCTION "+roleApply+" SET search_path=pg_catalog")
		require.NoError(t, err)
		_, err = runEnrollment(roleGen1EnrollmentAction, ownerDSN, executor, executorDSN, args...)
		require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
		require.False(t, roleInstalled())
		require.False(t, acl(executor, roleApply))
		_, err = owner.Exec(ctx, "ALTER FUNCTION "+roleApply+" SET search_path=pg_catalog,pg_temp")
		require.NoError(t, err)

		registered := readReceipt(roleGen1EnrollmentAction, args...)
		require.Equal(t, enrollmentReceipt{Action: roleGen1EnrollmentAction, Profile: "gen1", Identity: prepared.Identity}, registered)
		require.True(t, roleInstalled())
		for _, signature := range []string{
			roleApply,
			"kaname._authority_role_gen1_fence_v1(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,jsonb,text,text,text,oid,text,text,integer,integer,jsonb)",
			"kaname._authority_role_gen1_decision_clock_v1(jsonb,jsonb,oid,text,timestamptz,integer)",
		} {
			require.True(t, acl(executor, signature))
			require.False(t, acl(runtime, signature))
			require.False(t, acl(other, signature))
		}
		require.False(t, acl(executor, roleInstaller))
		require.False(t, acl(runtime, roleInstaller))
		require.False(t, acl(executor, rolePrivate))
		const facadeVersion = `SELECT xmin::text FROM pg_catalog.pg_proc WHERE oid=$1::regprocedure`
		var beforeRetry, afterRetry string
		require.NoError(t, owner.QueryRow(ctx, facadeVersion, roleApply).Scan(&beforeRetry))
		require.Equal(t, registered, readReceipt(roleGen1EnrollmentAction, args...))
		require.NoError(t, owner.QueryRow(ctx, facadeVersion, roleApply).Scan(&afterRetry))
		require.Equal(t, beforeRetry, afterRetry)
	}
	unblock := func() {
		t.Helper()
		result := readReceipt(userUnblockEnrollmentAction, "--gen1", "--image-only", "--expected-catalog", prepared.Identity.CatalogID)
		require.Equal(t, "gen1", result.Profile)
		require.Equal(t, prepared.Identity, result.Identity)
		for _, signature := range []string{gen1Unblock, accessKey, userToken, gen1Reset} {
			require.True(t, acl(executor, signature))
			require.False(t, acl(runtime, signature))
			require.False(t, acl(other, signature))
		}
	}
	require.False(t, acl(executor, gen1Unblock))
	var executeDefinition string
	require.NoError(t, owner.QueryRow(ctx, `SELECT pg_get_functiondef($1::regprocedure)`, gen1Unblock).Scan(&executeDefinition))
	_, err = owner.Exec(ctx, `CREATE OR REPLACE FUNCTION kaname.authority_user_unblock_gen1_execute_v1(p_response bytea) RETURNS timestamptz
		LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
		BEGIN RAISE EXCEPTION 'test port unavailable'; END; $$`)
	require.NoError(t, err)
	_, err = runEnrollment(userUnblockEnrollmentAction, ownerDSN, executor, executorDSN, "--gen1", "--image-only")
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.False(t, acl(executor, gen1Unblock), "a drifted port must never be granted")
	require.False(t, acl(runtime, gen1Unblock))
	require.True(t, acl(executor, gen1Reset), "refusing Unblock preserves existing writer permissions")
	_, err = owner.Exec(ctx, executeDefinition)
	require.NoError(t, err)
	unblock()
	lifecycle("activate")
	require.Equal(t, prepared, receipt("--gen1", "--image-only", "--expected-catalog", prepared.Identity.CatalogID))
	require.Equal(t, enrollmentReceipt{Action: roleGen1EnrollmentAction, Profile: "gen1", Identity: prepared.Identity},
		readReceipt(roleGen1EnrollmentAction, "--gen1", "--image-only", "--expected-catalog", prepared.Identity.CatalogID))
	unblock()

	const accessKeyIssuer = "kaname.authority_access_key_registration_enter_gen1_v1(text,text,text,jsonb,oid,text)"
	const userTokenIssuer = "kaname.authority_user_token_issue_enter_gen1_v1(text,text,text,jsonb,oid,text)"
	const bindingMeta = "kaname.authority_binding_gen1_metadata_execute_v1(jsonb,timestamptz)"
	const keyIssue = "kaname.authority_sa_key_issue_execute_v1(timestamptz)"
	_, err = owner.Exec(ctx, `SELECT kaname.authority_sa_key_issue_install_v1($1::regrole,$2::regrole,NULL)`, runtime, executor)
	require.NoError(t, err)
	requireIncumbentAdjuncts := func() {
		t.Helper()
		for _, signature := range []string{
			accessKey, accessKeyIssuer, userToken, userTokenIssuer, gen1Reset, gen1ResetCreate, gen1ResetApply,
			gen1Unblock, roleApply, bindingMeta, keyIssue,
		} {
			require.True(t, acl(executor, signature), signature)
			require.False(t, acl(other, signature), signature)
		}
		for _, signature := range []string{fullReset, fullResetCreate, fullResetApply} {
			require.False(t, acl(executor, signature), "refresh cannot enroll an absent port")
		}
	}
	const unlisted = "kaname.test_unlisted_refresh_function()"
	_, err = owner.Exec(ctx, "CREATE FUNCTION "+unlisted+" RETURNS boolean LANGUAGE sql AS 'SELECT true'")
	require.NoError(t, err)
	_, err = owner.Exec(ctx, "REVOKE ALL ON FUNCTION "+unlisted+" FROM PUBLIC")
	require.NoError(t, err)
	_, err = owner.Exec(ctx, "GRANT EXECUTE ON FUNCTION "+unlisted+" TO "+pgx.Identifier{executor}.Sanitize())
	require.NoError(t, err)
	require.True(t, acl(executor, unlisted))
	requireIncumbentAdjuncts()
	const samePair = `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`
	_, err = owner.Exec(ctx, samePair, runtime, executor)
	require.NoError(t, err)
	require.False(t, acl(executor, unlisted), "baseline still scrubs unlisted rights")
	requireIncumbentAdjuncts()

	_, err = run(ownerDSN, other, otherDSN, "--gen1", "--image-only")
	require.ErrorContains(t, err, "requires the existing role pair")
	require.True(t, acl(executor, gen1Reset))
	require.False(t, acl(other, gen1Reset))

	_, _, err = runCommandFS(t, migrations.FS, []string{"authority-bundle", "close", "--dsn", ownerDSN}, nil)
	require.NoError(t, err)
	_, err = owner.Exec(ctx, samePair, runtime, executor)
	require.NoError(t, err)
	requireIncumbentAdjuncts()
	lifecycle("stage-full")
	lifecycle("activate-full")
	_, err = runEnrollment(roleGen1EnrollmentAction, ownerDSN, executor, executorDSN, "--gen1", "--image-only")
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	static := receipt("--full", "--image-only")
	require.Equal(t, "full", static.Profile)
	require.Zero(t, static.Revision)
	require.Equal(t, prepared.Identity, static.Identity)
	require.True(t, acl(executor, gen1Reset), "reusing the pair preserves adjunct ACLs outside the selected install")
	_, err = owner.Exec(ctx, samePair, runtime, executor)
	require.NoError(t, err)
	for _, signature := range []string{accessKey, userToken, gen1Reset, gen1ResetCreate, gen1ResetApply, fullReset, fullResetCreate, fullResetApply} {
		require.True(t, acl(executor, signature))
		require.False(t, acl(runtime, signature))
		require.False(t, acl(other, signature))
	}

	_, err = runEnrollment(userUnblockEnrollmentAction, ownerDSN, other, otherDSN, "--full", "--image-only")
	require.ErrorContains(t, err, "requires the existing role pair")
	_, err = runEnrollment(userUnblockEnrollmentAction, ownerDSN, executor, runtimeDSN, "--full", "--image-only")
	require.ErrorContains(t, err, "does not match the primary database and LOGIN")
	require.False(t, acl(executor, fullUnblock))
	require.False(t, acl(executor, fullUnblockReady))
	staticUnblock := readReceipt(userUnblockEnrollmentAction, "--full", "--image-only", "--expected-catalog", static.Identity.CatalogID)
	require.Equal(t, enrollmentReceipt{Action: userUnblockEnrollmentAction, Profile: "full", Identity: static.Identity}, staticUnblock)
	for _, signature := range []string{fullUnblock, fullUnblockReady, fullReset, gen1Unblock} {
		require.True(t, acl(executor, signature))
		require.False(t, acl(runtime, signature))
		require.False(t, acl(other, signature))
	}
	seat, err := pgxpool.New(ctx, executorDSN)
	require.NoError(t, err)
	t.Cleanup(seat.Close)
	checkFullUnblockSeat := func(identity grantcoverage.Identity, revision int64, digest string, want bool) {
		t.Helper()
		var ready bool
		require.NoError(t, seat.QueryRow(ctx, `SELECT kaname.authority_user_unblock_full_ready_v1(
		  (SELECT oid FROM pg_catalog.pg_roles WHERE rolname::text=$1),$1,$2,$3,$4,$5,$6)`,
			runtime, identity.ModelID, identity.CatalogID, identity.ProjectorVersion, revision, digest).Scan(&ready))
		require.Equal(t, want, ready)
	}
	checkFullUnblockSeat(static.Identity, 0, "", true)
	require.Equal(t, enrollmentReceipt{Action: membershipAccessEnrollmentAction, Profile: "full", Identity: static.Identity},
		readReceipt(membershipAccessEnrollmentAction, "--full", "--image-only", "--expected-catalog", static.Identity.CatalogID))

	lifecycle("bootstrap-publication")
	_, err = run(ownerDSN, executor, executorDSN, "--full", "--publication", "--expected-revision", "2")
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	_, err = run(ownerDSN, executor, executorDSN, "--full", "--image-only")
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	published := receipt("--full", "--publication")
	require.EqualValues(t, 1, published.Revision)
	require.Equal(t, "sha256:"+published.Identity.ModelID, published.Digest)
	require.Equal(t, static.Identity, published.Identity)
	publicationArgs := []string{"--full", "--publication", "--expected-revision", strconv.FormatInt(published.Revision, 10),
		"--expected-digest", published.Digest, "--expected-catalog", published.Identity.CatalogID}
	require.Equal(t, published, receipt(publicationArgs...))

	for _, flags := range [][]string{
		{"--full", "--image-only"},
		{"--full", "--publication", "--expected-revision", strconv.FormatInt(published.Revision+1, 10)},
		{"--full", "--publication", "--expected-digest", "sha256:" + strings.Repeat("0", 64)},
		{"--full", "--publication", "--expected-catalog", strings.Repeat("0", 64)},
	} {
		_, err = runEnrollment(userUnblockEnrollmentAction, ownerDSN, executor, executorDSN, flags...)
		require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
		_, err = runEnrollment(membershipAccessEnrollmentAction, ownerDSN, executor, executorDSN, flags...)
		require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	}
	checkFullUnblockSeat(static.Identity, 0, "", false)
	wantPublished := published
	wantPublished.Action = userUnblockEnrollmentAction
	require.Equal(t, wantPublished, readReceipt(userUnblockEnrollmentAction, publicationArgs...))
	checkFullUnblockSeat(published.Identity, published.Revision, published.Digest, true)
	wantMembership := published
	wantMembership.Action = membershipAccessEnrollmentAction
	require.Equal(t, wantMembership, readReceipt(membershipAccessEnrollmentAction, publicationArgs...))

	// The head remains readable after a manual close. Enrollment requires
	// the owner to stage and activate that exact published revision again.
	_, _, err = runCommandFS(t, migrations.FS, []string{"authority-bundle", "close", "--dsn", ownerDSN}, nil)
	require.NoError(t, err)
	_, err = runEnrollment(userUnblockEnrollmentAction, ownerDSN, executor, executorDSN, publicationArgs...)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	checkFullUnblockSeat(published.Identity, published.Revision, published.Digest, false)
	_, _, err = runCommandFS(t, migrations.FS,
		[]string{"authority-bundle", "stage-full", "--dsn", ownerDSN, "--publication"}, nil)
	require.NoError(t, err)
	_, err = runEnrollment(userUnblockEnrollmentAction, ownerDSN, executor, executorDSN, publicationArgs...)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	checkFullUnblockSeat(published.Identity, published.Revision, published.Digest, false)
	_, _, err = runCommandFS(t, migrations.FS,
		[]string{"authority-bundle", "activate-full", "--dsn", ownerDSN, "--publication"}, nil)
	require.NoError(t, err)
	require.Equal(t, wantPublished, readReceipt(userUnblockEnrollmentAction, publicationArgs...))
}
