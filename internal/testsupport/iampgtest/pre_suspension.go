// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package iampgtest

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/migrations"
)

// PreSuspensionAccounts gives current readers the account set of a historical
// schema. Before the suspension migration every existing account was active.
// Never substitute this projection on a database with real suspension state.
func PreSuspensionAccounts(t *testing.T, db *sql.DB, reader string) {
	t.Helper()
	var before bool
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT
		to_regclass('kaname.authority_account_access_state') IS NULL AND
		to_regclass('kaname.active_account_ids') IS NULL`).Scan(&before))
	require.True(t, before, "expected the schema before account suspension")
	_, err := db.ExecContext(t.Context(), `CREATE VIEW kaname.active_account_ids WITH (security_barrier=true) AS
		SELECT DISTINCT id AS account_id FROM ONLY kaname.accounts
		WHERE has_table_privilege(current_user,'kaname.accounts','SELECT')`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := db.Exec("DROP VIEW kaname.active_account_ids")
		require.NoError(t, err)
	})
	if reader != "" {
		// PostgreSQL quotes the exact installed role as an identifier.
		// An unknown role must fail the fixture before any grant is issued.
		var grant string
		require.NoError(t, db.QueryRowContext(t.Context(), `
			SELECT pg_catalog.format('GRANT SELECT ON kaname.active_account_ids TO %I', rolname)
			FROM pg_catalog.pg_roles WHERE rolname::text = $1`, reader).Scan(&grant))
		_, err = db.ExecContext(t.Context(), grant)
		require.NoError(t, err)
	}
}

// SeedBeforeGrantGuard installs historical grants on an isolated, freshly
// migrated pgtest clone. Both caller measurements run at the original version.
// The production trigger is never disabled or bypassed on the current schema.
func SeedBeforeGrantGuard(t *testing.T, db *sql.DB, seed func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithTableName("public.goose_db_version"), goose.WithDisableGlobalRegistry(true))
	require.NoError(t, err)
	const previous int64 = 20261221085000
	head, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Greater(t, head, previous)
	_, err = provider.DownTo(ctx, previous)
	require.NoError(t, err)
	version, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, previous, version)
	seed()
	_, err = provider.Up(ctx)
	require.NoError(t, err)
	version, err = provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, head, version)
}
