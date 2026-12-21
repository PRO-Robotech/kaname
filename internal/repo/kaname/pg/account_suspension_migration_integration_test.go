// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

func TestAccountSuspensionMigrations(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	_, prev := historicalMigrationStage(t, "_accounts_track_suspension_revision.sql")
	current, _ := historicalMigrationStage(t, "_account_scope_requires_active.sql")
	ctx, pool, _ := authorityTestDB(t, migrationStage{source: current.source, version: prev})
	_, a := kac127SeedUserAndAccount(t, ctx, pool, "susold")
	db := stdlib.OpenDB(*pool.Config().ConnConfig)
	defer db.Close()
	p := stagedMigrationProvider(t, db, current.source)
	check := func(id string, suspended bool, revision int64) {
		t.Helper()
		var got bool
		var rev int64
		require.NoError(t, pool.QueryRow(ctx, `SELECT suspended,revision FROM kaname.authority_account_access_state WHERE account_id=$1`, id).Scan(&got, &rev))
		require.Equal(t, suspended, got)
		require.Equal(t, revision, rev)
	}
	_, err := p.UpTo(ctx, current.version)
	require.NoError(t, err)
	check(a, false, 0)
	_, b := kac127SeedUserAndAccount(t, ctx, pool, "susnew")
	check(b, false, 0)
	_, err = p.DownTo(ctx, prev)
	require.NoError(t, err)
	_, err = p.UpTo(ctx, current.version)
	require.NoError(t, err)
	check(a, false, 0)
	check(b, false, 0)
	const change = `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=$3 WHERE account_id=$1`
	_, err = pool.Exec(ctx, change, a, true, 2)
	require.ErrorContains(t, err, "42501")
	check(a, false, 0)
	_, err = pool.Exec(ctx, change, a, true, 1)
	require.NoError(t, err)
	_, err = p.DownTo(ctx, prev)
	require.ErrorContains(t, err, "Cannot remove write protection during account suspension")
	check(a, true, 1)
	check(b, false, 0)
	_, err = pool.Exec(ctx, change, a, false, 2)
	require.NoError(t, err)
	_, err = p.DownTo(ctx, prev)
	require.ErrorContains(t, err, "Cannot drop account suspension history")
	check(a, false, 2)
}
