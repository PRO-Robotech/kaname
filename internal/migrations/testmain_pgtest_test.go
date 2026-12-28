// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"context"
	"database/sql"
	"os"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/testsupport/iamtemplate"
)

// TestMain runs one Postgres per test binary. Tests that inspect the current
// schema take isolated copies of a template migrated once in this container.
// Tests that exercise migration history use NewEmptyDB to replay the chain
// and stop at the exact versions under test.
func TestMain(m *testing.M) {
	os.Exit(pgtest.Run(m, pgtest.Config{
		Name:    "iamdrop",
		Migrate: iamtemplate.WithOperationProtocol(migrateIAMTemplate),
	}))
}

func migrateIAMTemplate(ctx context.Context, dsn string) error {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithTableName("public.goose_db_version"), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		return err
	}
	_, err = provider.Up(ctx)
	return err
}

func openMigratedIAM(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", pgtest.NewDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}
