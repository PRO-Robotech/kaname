// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestMigratorBootstrapRejectsWholeDeliveryBeforeWriting(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	clearAddressEnv(t)
	dsn, db := registrationOriginDB(t, "fresh")
	runtime := ids.NewID("rol")
	role := pgx.Identifier{runtime}.Sanitize()
	_, err := db.Exec("CREATE ROLE " + role + " LOGIN NOINHERIT")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := db.Exec("DROP OWNED BY " + role)
		require.NoError(t, err)
		_, err = db.Exec("DROP ROLE " + role)
		require.NoError(t, err)
	})

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "01-first.yaml"),
		[]byte("apiVersion: iam/v1\nmodule: deliveryfirst\nrevision: 1\n"), 0o600))
	lastPath := filepath.Join(dir, "99-last.yaml")
	const last = "apiVersion: iam/v1\nmodule: deliverylast\n"
	require.NoError(t, os.WriteFile(lastPath, []byte(last), 0o600))
	snapshot := func() string {
		t.Helper()
		return registrationScalar(t, db, `SELECT jsonb_build_array(
			(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)) FROM ONLY kaname.catalog_module m),
			(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM ONLY kaname.catalog_resource r),
			(SELECT jsonb_agg(to_jsonb(v) ORDER BY to_jsonb(v)) FROM ONLY kaname.catalog_verb v),
			(SELECT to_jsonb(h) FROM ONLY kaname.authority_bundle_handoff h WHERE singleton),
			(SELECT to_jsonb(i) FROM ONLY kaname.authority_semantic_identity i WHERE singleton))::text`)
	}
	args := []string{"authority-bundle", "bootstrap", "--dsn", dsn, "--runtime-role", runtime, "--manifest-dir", dir}
	t.Setenv("KANAME_MANIFESTS__CONTRACT", "current")
	before := snapshot()
	out, _, err := runCommandFS(t, migrations.FS, args, nil)
	require.ErrorContains(t, err, "manifest: revision is required")
	require.ErrorContains(t, err, "99-last.yaml")
	require.Empty(t, out)
	require.Equal(t, before, snapshot(), "rejecting the last file must leave the entire catalog and handoff intact")

	require.NoError(t, os.WriteFile(lastPath, []byte(last+"revision: 1\n"), 0o600))
	out, _, err = runCommandFS(t, migrations.FS, args, nil)
	require.NoError(t, err)
	require.Contains(t, out, `"bootstrapped":true`)
	require.Equal(t, "2", registrationScalar(t, db, `SELECT count(*)::text FROM ONLY kaname.catalog_module
		WHERE module IN ('deliveryfirst', 'deliverylast') AND live AND applied_revision = 1`))
}
