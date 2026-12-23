// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"database/sql"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

func TestLogicalRestoreFunctionPrivileges(t *testing.T) {
	if testing.Short() {
		t.Skip("integration")
	}
	const before, after = 20261221161000, 20261224020000
	ctx := t.Context()
	db, err := sql.Open("pgx", pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithTableName("public.goose_db_version"), goose.WithDisableGlobalRegistry(true))
	require.NoError(t, err)
	check := func(expected bool) {
		t.Helper()
		var storage, labels bool
		require.NoError(t, db.QueryRowContext(ctx, `SELECT kaname._authority_full_contract_storage_v3(),
            kaname.authority_access_label_storage_valid_v1()`).Scan(&storage, &labels))
		require.Equal(t, expected, storage)
		require.Equal(t, expected, labels)
	}

	// An ordinary upgrade remains reversible.
	_, err = provider.UpTo(ctx, after)
	require.NoError(t, err)
	check(true)
	_, err = provider.DownTo(ctx, before)
	require.NoError(t, err)
	check(true)

	// Recreate only the public probes, as pg_restore does when the source ACL
	// is equivalent to the default. The Kind profile exercises a full archive.
	probes := []string{
		"kaname.authority_access_label_fact_fresh_v1(text,text,text,text)",
		"kaname.authority_role_own_retention_prepare_v1(integer,integer,integer)",
		"kaname.authority_role_own_retention_verify_v1(jsonb,integer)",
	}
	for _, signature := range probes {
		var definition string
		require.NoError(t, db.QueryRowContext(ctx,
			"SELECT pg_catalog.pg_get_functiondef($1::text::regprocedure)", signature).Scan(&definition))
		_, err = db.ExecContext(ctx, "DROP FUNCTION "+signature+";\n"+definition)
		require.NoError(t, err)
	}
	check(false)
	_, err = provider.UpTo(ctx, after)
	require.NoError(t, err)
	check(true)
	for _, signature := range probes {
		var implicit bool
		require.NoError(t, db.QueryRowContext(ctx, `SELECT proacl IS NULL FROM pg_catalog.pg_proc
            WHERE oid=$1::text::regprocedure`, signature).Scan(&implicit))
		require.True(t, implicit, signature)
	}
	_, err = provider.DownTo(ctx, before)
	require.ErrorContains(t, err, "Previous Kaname requires explicit function ACLs")
	check(true)
	version, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.EqualValues(t, after, version)
}
