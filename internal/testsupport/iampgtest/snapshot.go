// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package iampgtest

import (
	"database/sql"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// SnapshotKanameRows records the stored rows and relation names in the Kaname
// schema together with the Goose ledger, using one consistent read-only view.
// Sorted rows make comparisons insensitive to physical order and retain multiplicity.
func SnapshotKanameRows(t testing.TB, db *sql.DB) []string {
	t.Helper()
	return snapshotRows(t, db, "(r.*)::text", true)
}

// SnapshotKanameJSONRows keeps JSON member structure for an inventory of fields.
// The field-aware inventory covers Kaname relations without the Goose ledger.
func SnapshotKanameJSONRows(t testing.TB, db *sql.DB) []string {
	t.Helper()
	return snapshotRows(t, db, "pg_catalog.row_to_json(r.*)::text", false)
}

func snapshotRows(t testing.TB, db *sql.DB, rowSQL string, includeLedger bool) []string {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	// Record each relation even when it has no rows. ONLY scans each table's
	// own storage, so catalogued partitions and inherited tables count once.
	queries := scanSnapshotRows(t, tx, `
		WITH relations AS (
			SELECT pg_catalog.format('%I.%I', n.nspname, c.relname) AS qualified_name,
			       c.relkind, c.relispopulated
			FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relkind IN ('r', 'p', 'm')
			  AND (n.nspname = 'kaname' OR ($2 AND n.nspname = 'public' AND c.relname = 'goose_db_version'))
		)
		SELECT pg_catalog.format('SELECT pg_catalog.jsonb_build_array(%L::text)::text', qualified_name)
		       || CASE WHEN relkind = 'p' OR (relkind = 'm' AND NOT relispopulated) THEN ''
		               ELSE pg_catalog.format(
		                   ' UNION ALL SELECT pg_catalog.jsonb_build_array(%L::text, %s)::text FROM %s%s AS r',
		                   qualified_name, $1::text, CASE WHEN relkind = 'r' THEN 'ONLY ' ELSE '' END, qualified_name)
		          END
		FROM relations`, rowSQL, includeLedger)
	require.NotEmpty(t, queries, "system role cutover fixture has no relations")
	rows := scanSnapshotRows(t, tx, strings.Join(queries, "\nUNION ALL\n"))
	require.NoError(t, tx.Commit())
	return rows
}

func scanSnapshotRows(t testing.TB, tx *sql.Tx, query string, args ...any) []string {
	t.Helper()
	rows, err := tx.QueryContext(t.Context(), query, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()

	var result []string
	for rows.Next() {
		var row string
		require.NoError(t, rows.Scan(&row))
		result = append(result, row)
	}
	require.NoError(t, rows.Err())
	slices.Sort(result)
	return result
}
