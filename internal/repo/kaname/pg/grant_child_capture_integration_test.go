// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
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

type bindingChildQuery struct {
	table int32
	args  []any
}

type bindingChildStageTrace struct {
	reads, locks []bindingChildQuery
	inserts      []int
}

func (trace *bindingChildStageTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(query.SQL, "INSERT INTO pg_temp.kaname_grant_child_stage(") {
		trace.inserts = append(trace.inserts, len(query.Args[1].([]int32)))
	}
	for index, table := range grantChildTables {
		if !strings.Contains(query.SQL, "FROM "+table) {
			continue
		}
		switch {
		case strings.Contains(query.SQL, "AND ctid>$2::tid"):
			trace.reads = append(trace.reads, bindingChildQuery{int32(index), slices.Clone(query.Args[:3])})
		case strings.HasSuffix(query.SQL, "AND xmin::text=$3 FOR UPDATE"):
			trace.locks = append(trace.locks, bindingChildQuery{int32(index), slices.Clone(query.Args)})
		}
	}
	return ctx
}

func (*bindingChildStageTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestBindingChildStagePages(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	config, err := pgx.ParseConfig(pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	var trace bindingChildStageTrace
	config.Tracer = &trace
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, config)
	require.NoError(t, err)
	defer conn.Close(ctx)
	_, err = conn.Exec(ctx, `CREATE SCHEMA kaname`)
	require.NoError(t, err)
	for _, table := range grantChildTables {
		_, err = conn.Exec(ctx, `CREATE TABLE `+table+` (binding_id text NOT NULL, padding text NOT NULL)`)
		require.NoError(t, err)
	}

	for _, tc := range []struct {
		name  string
		count [3]int
	}{
		{"empty", [3]int{}},
		{"255_across_tables", [3]int{1, 2, 252}},
		{"256_exact", [3]int{256, 0, 0}},
		{"256_across_tables", [3]int{250, 0, 6}},
		{"257_with_continuation", [3]int{257, 0, 0}},
		{"257_across_tables", [3]int{241, 16, 0}},
		{"512_exact", [3]int{512, 0, 0}},
		{"512_across_tables", [3]int{255, 256, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := conn.Exec(ctx, "DISCARD TEMP")
			require.NoError(t, err)
			for index, table := range grantChildTables {
				_, err = conn.Exec(ctx, "TRUNCATE "+table)
				require.NoError(t, err)
				count := tc.count[index]
				for _, batch := range []int{count / 2, count - count/2} {
					_, err = conn.Exec(ctx, `INSERT INTO `+table+` (binding_id,padding)
						SELECT CASE WHEN n % 2 = 0 THEN 'selected' ELSE 'other' END, repeat('x',128)
						FROM generate_series(1,$1::int*2+1) AS n ORDER BY n`, batch)
					require.NoError(t, err)
				}
			}

			snapshot, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
			require.NoError(t, err)
			defer snapshot.Rollback(ctx)
			expected, reads := expectedBindingChildren(t, ctx, snapshot, tc.count)
			trace = bindingChildStageTrace{}
			var stage bindingChildStage
			require.NoError(t, stage.capture(ctx, snapshot, "selected", nil))
			for _, size := range trace.inserts {
				require.Positive(t, size)
				require.LessOrEqual(t, size, bindingStagePage)
			}
			if tc.name == "512_across_tables" {
				require.Equal(t, []int{256, 255}, trace.inserts)
			}
			require.Equal(t, reads, trace.reads, "same source pages and keyset cursors as the SQL spool")
			require.Equal(t, len(expected) >= bindingStagePage, stage.spilled)
			require.Equal(t, "selected", string(stage.id))
			var hasSpool bool
			require.NoError(t, snapshot.QueryRow(ctx, `SELECT pg_catalog.to_regclass('pg_temp.kaname_grant_child_stage') IS NOT NULL`).Scan(&hasSpool))
			require.Equal(t, stage.spilled, hasSpool)
			if stage.spilled {
				require.Nil(t, stage.rows, "spill releases the client buffer")
				rows, err := snapshot.Query(ctx, `SELECT seq,table_index,binding_id,row_tid::text,row_xmin
					FROM pg_temp.kaname_grant_child_stage ORDER BY seq`)
				require.NoError(t, err)
				defer rows.Close()
				for i, want := range expected {
					require.True(t, rows.Next())
					var seq int64
					var binding string
					var actual grantChildIdentity
					require.NoError(t, rows.Scan(&seq, &actual.index, &binding, &actual.tid, &actual.xmin))
					require.Equal(t, int64(i+1), seq)
					require.Equal(t, "selected", binding)
					require.Equal(t, want, actual)
				}
				require.False(t, rows.Next())
				require.NoError(t, rows.Err())
			} else {
				require.LessOrEqual(t, cap(stage.rows), bindingStagePage)
				require.Equal(t, expected, stage.rows)
			}
			require.NoError(t, snapshot.Commit(ctx))

			// A committed change to foreign rows has no bearing on this stage.
			for _, table := range grantChildTables {
				_, err = conn.Exec(ctx, "UPDATE "+table+" SET padding='foreign change' WHERE binding_id='other'")
				require.NoError(t, err)
			}
			trace.locks = nil
			writer, err := conn.Begin(ctx)
			require.NoError(t, err)
			defer writer.Rollback(ctx)
			require.NoError(t, stage.lock(ctx, writer))
			require.Len(t, trace.locks, len(expected))
			for i, want := range expected {
				require.Equal(t, bindingChildQuery{want.index, []any{"selected", want.tid, want.xmin}}, trace.locks[i])
			}
			require.NoError(t, writer.Rollback(ctx))

			if len(expected) == 0 {
				return
			}
			// Update the last identity so the writer must reach it in both
			// representations. The new row version cannot satisfy the snapshot.
			last := expected[len(expected)-1]
			var tid, xmin string
			require.NoError(t, conn.QueryRow(ctx, "UPDATE "+grantChildTables[last.index]+
				" SET padding='late change' WHERE binding_id='selected' AND ctid=$1::tid RETURNING ctid::text,xmin::text",
				last.tid).Scan(&tid, &xmin))
			require.NotEqual(t, last.tid, tid)
			require.NotEqual(t, last.xmin, xmin)
			trace.locks = nil
			staleWriter, err := conn.Begin(ctx)
			require.NoError(t, err)
			defer staleWriter.Rollback(ctx)
			require.ErrorIs(t, stage.lock(ctx, staleWriter), kaname.ErrAuthorityClassificationChanged)
			require.Len(t, trace.locks, len(expected))
		})
	}
}

func expectedBindingChildren(t *testing.T, ctx context.Context, tx pgx.Tx, counts [3]int) ([]grantChildIdentity, []bindingChildQuery) {
	t.Helper()
	var all []grantChildIdentity
	var reads []bindingChildQuery
	for index, table := range grantChildTables {
		first := len(all)
		rows, err := tx.Query(ctx, "SELECT ctid::text,xmin::text FROM "+table+" AS source WHERE binding_id='selected' ORDER BY source.ctid")
		require.NoError(t, err)
		defer rows.Close()
		for rows.Next() {
			row := grantChildIdentity{index: int32(index)}
			require.NoError(t, rows.Scan(&row.tid, &row.xmin))
			all = append(all, row)
		}
		require.NoError(t, rows.Err())
		require.Len(t, all[first:], counts[index])
		reads = append(reads, bindingChildQuery{int32(index), []any{"selected", firstGrantChildTID, bindingStagePage}})
		for n := bindingStagePage; n <= counts[index]; n += bindingStagePage {
			reads = append(reads, bindingChildQuery{int32(index), []any{"selected", all[first+n-1].tid, bindingStagePage}})
		}
	}
	return all, reads
}
