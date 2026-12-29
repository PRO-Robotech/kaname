// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A restart of the primary, a restore into another database or a change of
// build needs a fresh census. Unstamped builds and explicit repairs do too.
const startupCensusOrigin = `jsonb_build_array($2::text,
	(SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname=current_database()),
	extract(epoch FROM pg_catalog.pg_postmaster_start_time()))`

// runStartupCensus only coordinates one bounded database snapshot per kind.
// The transaction lock also excludes a legacy scanner during mixed rollout.
// scan must use tx only. Never hold this lock for per-object effects or logs.
func runStartupCensus(ctx context.Context, pool *pgxpool.Pool, key int64, revision string, scan func(pgx.Tx) error) (bool, error) {
	executed, retry, err := startupCensusAttempt(ctx, pool, key, revision, scan)
	if retry && ctx.Err() == nil {
		// The previous census committed after this transaction took its
		// snapshot but before it acquired the lock. No scan has started.
		// Read the committed marker once on a fresh snapshot.
		executed, _, err = startupCensusAttempt(ctx, pool, key, revision, scan)
	}
	return executed, err
}

func startupCensusAttempt(ctx context.Context, pool *pgxpool.Pool, key int64, revision string, scan func(pgx.Tx) error) (bool, bool, error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return false, false, err
	}
	// pgx discards the connection if rollback fails. A serialization retry
	// can only follow a marker read, before the scan has started.
	defer func() { _ = rollbackInstallation(ctx, tx) }()
	var acquired bool
	if err = tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, key).Scan(&acquired); err != nil || !acquired {
		return false, false, err
	}
	if revision != "" {
		var recent bool
		err = tx.QueryRow(ctx, `SELECT coalesce(origin=`+startupCensusOrigin+`
			AND finished_at BETWEEN statement_timestamp()-interval '5 minutes' AND statement_timestamp(),false)
			FROM kaname.startup_sweep_schedule WHERE kind=$1 FOR UPDATE`, key, revision).Scan(&recent)
		if err != nil || recent {
			var db *pgconn.PgError
			return false, errors.As(err, &db) && db.Code == "40001", err
		}
	}
	if err = scan(tx); err != nil {
		return false, false, err
	}
	if revision != "" {
		if _, err = tx.Exec(ctx, `UPDATE kaname.startup_sweep_schedule
			SET origin=`+startupCensusOrigin+`,finished_at=clock_timestamp() WHERE kind=$1`, key, revision); err != nil {
			return false, false, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return false, false, err
	}
	return true, false, nil
}
