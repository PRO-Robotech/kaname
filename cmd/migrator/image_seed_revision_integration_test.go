// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/servicemanifest"
	"github.com/PRO-Robotech/kaname/internal/testsupport/publicreadfixture"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestImageSeedRevisionRequiresNewOwnerApproval(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	clearAddressEnv(t)
	ctx := context.Background()
	current, err := servicemanifest.Load()
	require.NoError(t, err)
	revision, declared := current.Revision()
	require.True(t, declared)
	require.EqualValues(t, 1, revision)
	currentBytes := servicemanifest.Raw()
	legacyBytes, err := publicreadfixture.WithoutRevision(currentBytes)
	require.NoError(t, err)
	legacy, err := manifest.Load(legacyBytes)
	require.NoError(t, err)
	_, declared = legacy.Revision()
	require.False(t, declared)
	legacyPlan, err := moduleseed.CompileSignedPlan(ctx, manifest.DeliveredDocument{Manifest: legacy, Bytes: legacyBytes})
	require.NoError(t, err)
	require.NotNil(t, legacyPlan)
	currentPlan, err := moduleseed.CompileSignedPlan(ctx, manifest.DeliveredDocument{Manifest: current, Bytes: currentBytes})
	require.NoError(t, err)
	require.NotNil(t, currentPlan)
	require.Equal(t, legacyPlan.ActionsJSON(), currentPlan.ActionsJSON())
	require.Equal(t, legacyPlan.EffectDigest(), currentPlan.EffectDigest())
	require.NotEqual(t, legacyPlan.RawDigest(), currentPlan.RawDigest())
	t.Logf("legacy IAM %s, numbered IAM %s, common effect %s", legacyPlan.RawDigest(), currentPlan.RawDigest(), currentPlan.EffectDigest())
	reformattedBytes := append(bytes.Clone(currentBytes), '\n')
	reformatted, err := manifest.Load(reformattedBytes, manifest.RequireRevision())
	require.NoError(t, err)
	reformattedPlan, err := moduleseed.CompileSignedPlan(ctx, manifest.DeliveredDocument{Manifest: reformatted, Bytes: reformattedBytes})
	require.NoError(t, err)
	require.NotNil(t, reformattedPlan)
	require.Equal(t, currentPlan.DocumentDigest(), reformattedPlan.DocumentDigest())
	require.Equal(t, currentPlan.EffectDigest(), reformattedPlan.EffectDigest())
	require.NotEqual(t, currentPlan.RawDigest(), reformattedPlan.RawDigest())

	dsn, db := registrationOriginDB(t, "fresh")
	dbPool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(dbPool.Close)
	newLogin := func() (string, string, *kanamepg.Repository) {
		t.Helper()
		login, password := ids.NewID("rol"), ids.NewID("pwd")
		quoted := pgx.Identifier{login}.Sanitize()
		_, err := db.Exec("CREATE ROLE " + quoted + " LOGIN NOINHERIT PASSWORD '" + password + "'")
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := db.Exec("DROP OWNED BY " + quoted)
			require.NoError(t, err)
			_, err = db.Exec("DROP ROLE " + quoted)
			require.NoError(t, err)
		})
		address, err := url.Parse(dsn)
		require.NoError(t, err)
		address.User = url.UserPassword(login, password)
		pool, err := pgxpool.New(ctx, address.String())
		require.NoError(t, err)
		t.Cleanup(pool.Close)
		return login, address.String(), kanamepg.New(pool, nil)
	}
	runtime, _, runtimeRepo := newLogin()
	seat, seatDSN, seatRepo := newLogin()
	run := func(action string, flags ...string) string {
		t.Helper()
		args := append([]string{"authority-bundle", action, "--dsn", dsn}, flags...)
		out, _, err := runCommandFS(t, migrations.FS, args, nil)
		require.NoError(t, err)
		return out
	}
	run("bootstrap", "--image-only", "--runtime-role", runtime)
	run("activate", "--image-only")
	_, err = db.Exec(`SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, runtime, seat)
	require.NoError(t, err)
	const seatEnv = "KANAME_TEST_IMAGE_SEED_EXECUTOR_DSN"
	t.Setenv(seatEnv, seatDSN)
	run("enroll-module-seed", "--gen1", "--image-only", "--runtime-role", runtime, "--executor-role", seat, "--executor-dsn-from-env", seatEnv)
	bundle, err := runtimeRepo.LoadAuthorityBundle(ctx, authzmodel.DSL)
	require.NoError(t, err)
	target := kanamepg.ModuleSeedApprovalTarget{Identity: bundle.Identity(), WriterContract: 1}
	executor, err := kanamepg.NewEnrolledModuleSeedExecutor(ctx, runtimeRepo, seatRepo, bundle, target)
	require.NoError(t, err)
	requireUnapproved := func(plan *moduleseed.SignedPlan) {
		t.Helper()
		refused, err := executor.Apply(ctx, plan, kanamepg.ModuleSeedImageOwn, &revision)
		require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
		require.ErrorContains(t, err, "no owner approval for this exact module seed document and effect plan")
		require.Empty(t, refused.ApprovalID)
	}

	require.Equal(t, "1", registrationScalar(t, db, `SELECT count(*)::text FROM ONLY kaname.catalog_module
		WHERE module='iam' AND live AND applied_revision IS NULL AND applied_digest IS NULL`))
	var journalRows int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM ONLY kaname.resource_journal`).Scan(&journalRows))
	require.Positive(t, journalRows, "the migration chain must leave historical events to compare")
	t.Logf("historical resource journal contains %d rows", journalRows)
	storage := func() string {
		t.Helper()
		return registrationScalar(t, db, `SELECT jsonb_build_array(
			(SELECT jsonb_build_array(xmin::text,to_jsonb(m)) FROM ONLY kaname.catalog_module m WHERE module='iam'),
			(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.sequence_no) FROM ONLY kaname.resource_journal j))::text`)
	}
	before := storage()
	// Restore the old approval through the owner entry point. The current CLI
	// always supplies its own embedded bytes for this selection.
	var legacyID string
	require.NoError(t, pgx.BeginFunc(ctx, dbPool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT kaname.authority_module_seed_approval_stage_v1(
			$1,'image-own',NULL,$2,$3,$4,$5,1,$6,$7,$8,0,'',NULL)::text`,
			legacyPlan.Module(), legacyPlan.DocumentDigest(), legacyPlan.RawDigest(), legacyPlan.EffectDigest(), legacyPlan.ActionsJSON(),
			target.ModelID, target.CatalogID, target.ProjectorVersion).Scan(&legacyID)
	}))
	require.NotEmpty(t, legacyID)
	legacyApproval := func() string {
		t.Helper()
		var row string
		require.NoError(t, db.QueryRow(`SELECT jsonb_build_array(xmin::text,to_jsonb(a))::text
			FROM ONLY kaname.authority_module_seed_approval a WHERE approval_id=$1 AND document_revision IS NULL`, legacyID).Scan(&row))
		return row
	}
	oldRow := legacyApproval()
	first, err := executor.Apply(ctx, legacyPlan, kanamepg.ModuleSeedImageOwn, nil)
	require.NoError(t, err)
	require.Equal(t, legacyID, first.ApprovalID)
	requireUnapproved(currentPlan)
	require.Equal(t, "1", registrationScalar(t, db, `SELECT count(*)::text FROM ONLY kaname.authority_module_seed_approval`))
	require.Equal(t, before, storage())
	require.Equal(t, oldRow, legacyApproval())

	var approval struct {
		ID       string `json:"approval_id"`
		Revision int64  `json:"document_revision"`
		Raw      string `json:"raw_digest"`
	}
	t.Setenv("KANAME_MANIFESTS__CONTRACT", "current")
	require.NoError(t, json.Unmarshal([]byte(run(stageModuleSeedAction, "--gen1", "--image-only")), &approval))
	require.NotEmpty(t, approval.ID)
	require.NotEqual(t, legacyID, approval.ID)
	require.Equal(t, revision, approval.Revision)
	require.Equal(t, currentPlan.RawDigest(), approval.Raw)
	newResult, err := executor.Apply(ctx, currentPlan, kanamepg.ModuleSeedImageOwn, &revision)
	require.NoError(t, err)
	require.Equal(t, approval.ID, newResult.ApprovalID)
	requireUnapproved(reformattedPlan)
	replay, err := executor.Apply(ctx, legacyPlan, kanamepg.ModuleSeedImageOwn, nil)
	require.NoError(t, err)
	require.Equal(t, first, replay)
	require.Equal(t, "2", registrationScalar(t, db, `SELECT count(*)::text FROM ONLY kaname.authority_module_seed_approval`))
	require.Equal(t, before, storage())
	require.Equal(t, oldRow, legacyApproval())
}
