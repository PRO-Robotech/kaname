// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

func TestAccountSuspensionMigrations(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	_, prev := historicalMigrationStage(t, "_accounts_track_suspension_revision.sql")
	current, _ := historicalMigrationStage(t, "_account_cluster_reconcile.sql")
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

	// Each Down commits separately. A rollback stopping at the preceding
	// migration must not already have discarded the journal's ownership.
	events, beforeEvents := historicalMigrationStage(t, "_subscription_event_ownership.sql")
	_, err = p.UpTo(ctx, events.version)
	require.NoError(t, err)
	_, err = p.DownTo(ctx, beforeEvents)
	require.NoError(t, err)
	_, err = p.UpTo(ctx, events.version)
	require.NoError(t, err)

	_, err = pool.Exec(ctx, change, b, true, 1)
	require.NoError(t, err)
	_, err = p.DownTo(ctx, prev)
	require.ErrorContains(t, err, "Cannot remove subscription protection during account suspension")
	check(b, true, 1)
	_, err = pool.Exec(ctx, change, b, false, 2)
	require.NoError(t, err)

	// The attempt to migrate must wait for an in-flight producer and see
	// its committed event even when there were no earlier origins.
	project := padOrTrim20("prj_kac127susrollback")
	tx := mustBeginTx(t, ctx, pool)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "INSERT INTO kaname.projects(id,account_id,name) VALUES($1,$2,'susrollback')", project, a)
	require.NoError(t, err)
	const evidence = `SELECT j.sequence_no,o.generation::text FROM kaname.subscription_origin o
		JOIN kaname.resource_journal j USING (sequence_no)
		WHERE o.native='iam.project' AND o.target=$1 AND o.account_id=$2 AND j.resource_id=$1`
	var seq, after int64
	var generation, retained string
	require.NoError(t, tx.QueryRow(ctx, evidence, project, a).Scan(&seq, &generation))
	require.NotEmpty(t, generation)
	pid := tx.Conn().PgConn().PID()
	result := make(chan error, 1)
	go func() {
		_, downErr := p.DownTo(ctx, beforeEvents)
		result <- downErr
	}()
	require.Eventually(t, func() bool {
		var blocked bool
		err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database()
			AND wait_event_type='Lock' AND $1::integer=ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked)
		return err == nil && blocked
	}, 5*time.Second, 10*time.Millisecond)
	require.NoError(t, tx.Commit(ctx))
	require.ErrorContains(t, <-result, "Cannot discard subscription event ownership")
	require.NoError(t, pool.QueryRow(ctx, evidence, project, a).Scan(&after, &retained))
	require.Equal(t, seq, after)
	require.Equal(t, generation, retained)
	version, err := p.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, events.version, version)
}
