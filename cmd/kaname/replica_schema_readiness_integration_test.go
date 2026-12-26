// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/schemaguard"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
)

// An old replica cannot bless a future schema. Exercise its actual HTTP
// handlers against a private database before and after a committed change
// on a different connection. A failed/rolled back change must not affect it.
func TestReplicaReadinessRejectsUnknownMigration(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, bootRolesTestDSN(t))
	require.NoError(t, err)
	defer pool.Close()
	schema, err := schemaguard.Describe(migrations.FS)
	require.NoError(t, err)
	require.Positive(t, schema.Files)
	read := schemaguard.PgxVersionReader(pool)
	checkVersion := func(want int64) {
		t.Helper()
		got, err := read(ctx)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	checkVersion(schema.Version)
	operations.Start()
	probes := buildReadiness(pool, metrics.NewRegistry())
	check := func(ready bool) {
		t.Helper()
		live := httptest.NewRecorder()
		probes.LiveHandler().ServeHTTP(live, httptest.NewRequestWithContext(ctx, http.MethodGet, "/healthz", nil))
		require.Equal(t, http.StatusOK, live.Code)
		r := httptest.NewRecorder()
		probes.ReadyHandler().ServeHTTP(r, httptest.NewRequestWithContext(ctx, http.MethodGet, "/readyz", nil))
		if ready {
			require.Equal(t, http.StatusOK, r.Code)
			require.JSONEq(t, `{"status":"ready"}`, r.Body.String())
			return
		}
		require.Equal(t, http.StatusServiceUnavailable, r.Code)
		require.JSONEq(t, fmt.Sprintf(`{"status":"not_ready","dependencies":[{"name":%q,"status":"down"}]}`, schemaguard.CheckerName), r.Body.String())
	}
	check(true)
	const insert = `INSERT INTO public.goose_db_version(version_id,is_applied) VALUES ($1,true)`
	next := schema.Version + 1
	func() {
		tx, err := pool.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(ctx, insert, next)
		require.NoError(t, err)
		checkVersion(schema.Version)
		check(true)
		require.NoError(t, tx.Rollback(ctx))
	}()
	check(true)
	_, err = pool.Exec(ctx, insert, next)
	require.NoError(t, err)
	checkVersion(next)
	check(false)
	checkVersion(next)
	// Only the migration ledger of this disposable fixture is restored.
	tag, err := pool.Exec(ctx, `DELETE FROM public.goose_db_version WHERE version_id=$1 AND is_applied`, next)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	checkVersion(schema.Version)
	check(true)
}
