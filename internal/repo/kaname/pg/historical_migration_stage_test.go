// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"embed"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

const (
	historicalMigrationBaselineVersion = 20261228044120
	historicalMigrationLastCloneStage  = 20261228044335 // binding_empty_account, before project projection
)

var historicalMigrationBaseline struct {
	once sync.Once
	db   *historicalMigrationTemplate
}

type historicalMigrationTemplate struct {
	name        string
	dsn         url.URL
	maintenance *pgx.ConnConfig
	sequence    atomic.Uint64
}

func canCloneHistoricalMigrationStage(stage migrationStage) bool {
	source, embedded := stage.source.(embed.FS)
	return embedded && source == migrations.FS &&
		stage.version >= historicalMigrationBaselineVersion && stage.version <= historicalMigrationLastCloneStage
}

func createHistoricalMigrationTemplate(t *testing.T) *historicalMigrationTemplate {
	t.Helper()
	dsn := pgtest.NewEmptyDB(t)
	// The starting image contains only embedded SQL through the baseline.
	// applyStagedMigrations closes its pool before PostgreSQL copies the files.
	applyStagedMigrations(t, dsn, migrationStage{source: migrations.FS, version: historicalMigrationBaselineVersion})

	databaseURL, err := url.Parse(dsn)
	require.NoError(t, err)
	maintenance, err := pgx.ParseConfig(dsn)
	require.NoError(t, err)
	raw := maintenance.Database
	maintenance.Database = "postgres"
	admin := stdlib.OpenDB(*maintenance)
	defer func() { require.NoError(t, admin.Close()) }()

	// CREATE DATABASE copies the database contents. Verify there are no
	// database-level defaults or ACLs that PostgreSQL would omit.
	var cloneable bool
	require.NoError(t, admin.QueryRowContext(t.Context(), `SELECT datdba=current_user::regrole
		AND datacl IS NULL
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_db_role_setting WHERE setdatabase=d.oid)
		FROM pg_catalog.pg_database d WHERE datname=$1`, raw).Scan(&cloneable))
	require.True(t, cloneable, "historical migration baseline must be owned by the fixture and use default database ACLs and settings")

	// pgtest.Run owns the dedicated container and removes this closed database
	// at process exit. pgtest.NewEmptyDB still drops the raw input at test cleanup.
	name := fmt.Sprintf("%s_stage_%d", raw, historicalMigrationBaselineVersion)
	quoted := pgx.Identifier{name}.Sanitize()
	_, err = admin.ExecContext(t.Context(), "CREATE DATABASE "+quoted+
		" TEMPLATE "+pgx.Identifier{raw}.Sanitize()+" ALLOW_CONNECTIONS false")
	require.NoError(t, err)
	return &historicalMigrationTemplate{name: name, dsn: *databaseURL, maintenance: maintenance}
}

func cloneHistoricalMigrationStage(t *testing.T) string {
	t.Helper()
	historicalMigrationBaseline.once.Do(func() {
		historicalMigrationBaseline.db = createHistoricalMigrationTemplate(t)
	})
	template := historicalMigrationBaseline.db
	require.NotNil(t, template, "historical migration baseline initialization failed")

	name := fmt.Sprintf("%s_c%d", template.name, template.sequence.Add(1))
	quoted := pgx.Identifier{name}.Sanitize()
	admin := stdlib.OpenDB(*template.maintenance)
	admin.SetMaxIdleConns(0)
	t.Cleanup(func() { require.NoError(t, admin.Close()) })
	_, err := admin.ExecContext(t.Context(), "CREATE DATABASE "+quoted+
		" TEMPLATE "+pgx.Identifier{template.name}.Sanitize())
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
		defer cancel()
		_, err := admin.ExecContext(ctx, "DROP DATABASE IF EXISTS "+quoted+" WITH (FORCE)")
		require.NoError(t, err)
	})

	dsn := template.dsn
	dsn.Path = "/" + name
	return dsn.String()
}

func TestHistoricalMigrationBaselineEligibility(t *testing.T) {
	require.True(t, canCloneHistoricalMigrationStage(migrationStage{source: migrations.FS, version: historicalMigrationBaselineVersion}))
	require.True(t, canCloneHistoricalMigrationStage(migrationStage{source: migrations.FS, version: historicalMigrationLastCloneStage}))
	for _, stage := range []migrationStage{
		{source: migrations.FS},
		{source: migrations.FS, version: historicalMigrationBaselineVersion - 1},
		{source: migrations.FS, version: historicalMigrationLastCloneStage + 1},
		{source: migrations.Historical, version: historicalMigrationBaselineVersion},
		{source: fstest.MapFS{}, version: historicalMigrationBaselineVersion},
		{version: historicalMigrationBaselineVersion},
	} {
		require.False(t, canCloneHistoricalMigrationStage(stage))
	}
}

func TestHistoricalMigrationBaselineIsolation(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	initial := migrationStage{source: migrations.FS, version: historicalMigrationBaselineVersion}
	next := bindingVerificationMigration(t)
	open := func(t *testing.T, stage migrationStage) *pgx.Conn {
		t.Helper()
		conn, err := pgx.Connect(t.Context(), setupStagedMigrationDB(t, stage))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close(context.Background())) })
		return conn
	}
	check := func(t *testing.T, conn *pgx.Conn, version int64, hasVerification bool) {
		t.Helper()
		var current int64
		var verification, marker, pristine bool
		require.NoError(t, conn.QueryRow(t.Context(), `SELECT
			(SELECT version_id FROM public.goose_db_version ORDER BY id DESC LIMIT 1),
			to_regclass('kaname_reconcile.binding_verification_delta') IS NOT NULL,
			to_regclass('public.historical_clone_marker') IS NOT NULL,
			ARRAY(SELECT id FROM ONLY kaname.users ORDER BY id)=ARRAY['usr1a18042d81fb438d6']::text[]
			AND NOT EXISTS (SELECT FROM ONLY kaname.operation_admissions)
			AND NOT EXISTS (SELECT FROM ONLY kaname.authority_role_actor_login)
			AND to_regclass('kaname.operation_execution_instance') IS NULL`).Scan(&current, &verification, &marker, &pristine))
		require.Equal(t, version, current)
		require.Equal(t, hasVerification, verification)
		require.False(t, marker)
		require.True(t, pristine)
	}

	var dropped string
	if !t.Run("isolated-clones", func(t *testing.T) {
		first, second := open(t, initial), open(t, initial)
		dropped = first.Config().Database
		require.NotEqual(t, dropped, second.Config().Database)
		check(t, first, initial.version, false)
		_, err := first.Exec(t.Context(), "CREATE TABLE public.historical_clone_marker (id integer)")
		require.NoError(t, err)

		db := stdlib.OpenDB(*first.Config())
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		applied, err := stagedMigrationProvider(t, db, initial.source).UpByOne(t.Context())
		require.NoError(t, err)
		require.Equal(t, next.version, applied.Source.Version)
		check(t, second, initial.version, false)
	}) {
		return
	}

	later := open(t, next)
	check(t, later, next.version, true)

	// Check the entire ordered Goose history against a fresh direct UpTo.
	// The installation timestamps differ by construction.
	directDSN := pgtest.NewEmptyDB(t)
	applyStagedMigrations(t, directDSN, next)
	direct, err := pgx.Connect(t.Context(), directDSN)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, direct.Close(context.Background())) })
	check(t, direct, next.version, true)
	history := func(conn *pgx.Conn) string {
		t.Helper()
		var result string
		require.NoError(t, conn.QueryRow(t.Context(), `
			SELECT jsonb_agg(jsonb_build_array(id, version_id, is_applied) ORDER BY id)::text
			FROM ONLY public.goose_db_version`).Scan(&result))
		return result
	}
	require.Equal(t, history(direct), history(later))

	var templateClosed, cloneDropped bool
	require.NoError(t, later.QueryRow(t.Context(), `SELECT
		NOT (SELECT datallowconn FROM pg_catalog.pg_database WHERE datname=$1),
		NOT EXISTS (SELECT FROM pg_catalog.pg_database WHERE datname=$2)`,
		historicalMigrationBaseline.db.name, dropped).Scan(&templateClosed, &cloneDropped))
	require.True(t, templateClosed)
	require.True(t, cloneDropped)
}
