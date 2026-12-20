// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/migratorrun"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

func TestIORIHistoryBootstrapResumesAsDatabaseOwner(t *testing.T) {
	if testing.Short() {
		t.Skip("real PostgreSQL owner bootstrap")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	adminDSN := pgtest.NewEmptyDB(t)
	admin, err := pgx.Connect(ctx, adminDSN)
	require.NoError(t, err)
	defer admin.Close(context.Background())
	var database string
	require.NoError(t, admin.QueryRow(ctx, `SELECT current_database()`).Scan(&database))
	role := fmt.Sprintf("iori_migrate_%d", admin.PgConn().PID())
	quoted := pgx.Identifier{role}.Sanitize()
	_, err = admin.Exec(ctx, "CREATE ROLE "+quoted+" LOGIN PASSWORD 'iori-db-owner-test' NOSUPERUSER NOCREATEROLE NOBYPASSRLS")
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, err := pgx.Connect(context.Background(), adminDSN)
		if err == nil {
			defer cleanup.Close(context.Background())
			_, _ = cleanup.Exec(context.Background(), "REASSIGN OWNED BY "+quoted+" TO CURRENT_USER; DROP OWNED BY "+quoted+"; DROP ROLE "+quoted)
		}
	})
	_, err = admin.Exec(ctx, "ALTER DATABASE "+pgx.Identifier{database}.Sanitize()+" OWNER TO "+quoted)
	require.NoError(t, err)
	cfg, err := pgx.ParseConfig(adminDSN)
	require.NoError(t, err)
	cfg.User, cfg.Password = role, "iori-db-owner-test"
	owner, err := pgx.ConnectConfig(ctx, cfg)
	require.NoError(t, err)
	defer owner.Close(context.Background())
	var elevated bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT rolsuper OR rolcreaterole OR rolbypassrls FROM pg_roles
		WHERE rolname=session_user`).Scan(&elevated))
	require.False(t, elevated)
	require.NoError(t, recordFreshIORIBootstrap(ctx, owner))
	// The runner uses a separate connection made from the same owner DSN.
	ownerDSN, err := pgx.ParseConfig(adminDSN)
	require.NoError(t, err)
	ownerDSN.User, ownerDSN.Password = cfg.User, cfg.Password
	const connect = "user=%s password=%s host=%s port=%d dbname=%s sslmode=disable"
	runner, err := migratorrun.New(migratorrun.Config{Service: "kaname", Dialect: "postgres",
		DSN: fmt.Sprintf(connect, role, cfg.Password, cfg.Host, cfg.Port, cfg.Database), FS: migrations.FS, MigrationsDir: "."})
	require.NoError(t, err)
	require.NoError(t, runner.Up(ctx, ""))
	require.NoError(t, owner.Close(ctx))
	resumed, err := pgx.ConnectConfig(ctx, ownerDSN)
	require.NoError(t, err)
	defer resumed.Close(context.Background())
	require.NoError(t, recordFreshIORIBootstrap(ctx, resumed), "the owner proof survives loss of the first connection after up")
	tx, err := resumed.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(context.Background())
	_, err = tx.Exec(ctx, `SELECT kaname.iori_registration_begin_history()`)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback(ctx))
	require.NoError(t, recordFreshIORIBootstrap(ctx, resumed), "the final marker and proof consumption roll back together")
	_, err = resumed.Exec(ctx, `SELECT kaname.iori_registration_begin_history()`)
	require.NoError(t, err)
	var ready, pending bool
	require.NoError(t, resumed.QueryRow(ctx, `SELECT kaname.iori_registration_history_ready(),
		EXISTS (SELECT FROM ONLY public.kaname_iori_history_bootstrap)`).Scan(&ready, &pending))
	require.True(t, ready)
	require.False(t, pending)
	require.Error(t, recordFreshIORIBootstrap(ctx, resumed), "an already migrated database cannot mint a new initial proof")
	require.NoError(t, runFreshIORIBootstrap(ctx, resumed, func() error {
		t.Fatal("an acknowledged marker on the original primary must prevent a second migration")
		return nil
	}), "the exact bootstrap retry resolves a lost final commit response")
	require.NoError(t, runner.Up(ctx, ""))
	require.NoError(t, resumed.QueryRow(ctx, `SELECT kaname.iori_registration_history_ready()`).Scan(&ready))
	require.True(t, ready, "ordinary migration reruns preserve the active marker")
}
