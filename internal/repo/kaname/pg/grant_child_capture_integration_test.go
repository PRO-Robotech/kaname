// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

type grantChildCaptureQueryCounter int

func (c *grantChildCaptureQueryCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	(*c)++
	return ctx
}

func (*grantChildCaptureQueryCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func TestCaptureGrantChildrenPages(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	config, err := pgx.ParseConfig(pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	var queries grantChildCaptureQueryCounter
	config.Tracer = &queries
	ctx := t.Context()
	conn, err := pgx.ConnectConfig(ctx, config)
	require.NoError(t, err)
	defer conn.Close(ctx)

	// Exercise one short tail, one short first page, and one exact multiple
	// of the page size. The table order is part of the prelock contract.
	fixtures := []struct {
		table string
		count int
	}{
		{"kaname.access_binding_emitted_tuples", bindingStagePage + 3},
		{"kaname.access_binding_subjects", 3},
		{"kaname.access_binding_target_members", 2 * bindingStagePage},
	}
	_, err = conn.Exec(ctx, `CREATE SCHEMA kaname`)
	require.NoError(t, err)
	for _, fixture := range fixtures {
		_, err = conn.Exec(ctx, `CREATE TABLE `+fixture.table+` (binding_id text NOT NULL, padding text NOT NULL)`)
		require.NoError(t, err)
		// Separate transactions give xmin two distinct values. Interleaved
		// foreign rows and padding exercise gaps and block boundaries in ctid.
		for _, batch := range []int{fixture.count / 2, fixture.count - fixture.count/2} {
			_, err = conn.Exec(ctx, `INSERT INTO `+fixture.table+` (binding_id,padding)
				SELECT CASE WHEN n % 2 = 0 THEN 'selected' ELSE 'other' END, repeat('x',128)
				FROM generate_series(1,$1::int*2) AS n ORDER BY n`, batch)
			require.NoError(t, err)
		}
	}

	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	require.NoError(t, createGrantChildSpool(ctx, tx))
	captureCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	before := queries
	require.NoError(t, captureGrantChildren(captureCtx, tx, "absent"))
	require.Equal(t, 3, int(queries-before), "one empty page per table")
	before = queries
	require.NoError(t, captureGrantChildren(captureCtx, tx, "selected"))
	require.Equal(t, 2+1+3, int(queries-before), "one query per page, including the exact-multiple terminator")

	offset := 0
	for index, fixture := range fixtures {
		var mismatches int
		require.NoError(t, tx.QueryRow(ctx, `WITH expected AS (
			SELECT $1::bigint + row_number() OVER (ORDER BY ctid) AS seq, ctid AS row_tid, xmin::text AS row_xmin
			FROM `+fixture.table+` WHERE binding_id='selected'
		), actual AS (
			SELECT seq,row_tid,row_xmin FROM pg_temp.kaname_grant_child_stage
			WHERE table_index=$2 AND binding_id='selected'
		)
		SELECT count(*) FROM expected FULL JOIN actual USING (seq,row_tid,row_xmin)
		WHERE expected.seq IS NULL OR actual.seq IS NULL`, offset, index).Scan(&mismatches))
		require.Zero(t, mismatches, "sequence, ctid, and xmin must match in table %d", index)
		offset += fixture.count
	}
	var total int
	require.NoError(t, tx.QueryRow(ctx, `SELECT count(*) FROM pg_temp.kaname_grant_child_stage`).Scan(&total))
	require.Equal(t, offset, total, "only selected rows are staged")
}
