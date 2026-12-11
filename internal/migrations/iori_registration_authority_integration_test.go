// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

const (
	ioriRegistrationPreviousVersion int64 = 20261203100002
	ioriRegistrationVersion         int64 = 20261211012126
)

func requireIORIRegistrationSchema(t *testing.T, db *sql.DB, applied bool) {
	t.Helper()
	version, err := goose.GetDBVersion(db)
	require.NoError(t, err)
	expected := ioriRegistrationPreviousVersion
	if applied {
		expected = ioriRegistrationVersion
	}
	require.Equal(t, expected, version)
	var lifecycle, history, scopes, scopeFunction bool
	require.NoError(t, db.QueryRow(`SELECT
		to_regclass('kaname.authority_iori_registration_lifecycle') IS NOT NULL,
		to_regclass('kaname.authority_iori_registration_history') IS NOT NULL,
		EXISTS (SELECT FROM information_schema.columns
			WHERE table_schema = 'kaname' AND table_name = 'registration_account_writer_assignment'
			AND column_name = 'initial_registration_scopes'),
		to_regprocedure('kaname.registration_initial_scopes_valid(jsonb)') IS NOT NULL`).
		Scan(&lifecycle, &history, &scopes, &scopeFunction))
	require.Equal(t, applied, lifecycle)
	require.Equal(t, applied, history)
	require.Equal(t, applied, scopes)
	require.Equal(t, applied, scopeFunction)

	var enabledTriggers int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM pg_trigger
		WHERE tgenabled = 'A' AND (
			(tgrelid = 'kaname.resource_mirror'::regclass AND tgname LIKE 'iori_registration_%')
			OR (tgrelid = 'kaname.registration_account_writer_assignment'::regclass
				AND tgname LIKE 'registration_account_writer_history_%'))`).Scan(&enabledTriggers))
	if applied {
		require.Equal(t, 6, enabledTriggers)
	} else {
		require.Zero(t, enabledTriggers)
	}
}

func ioriRegistrationLedgerEntries(t *testing.T, db *sql.DB) int {
	t.Helper()
	var entries int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM public.goose_db_version`).Scan(&entries))
	return entries
}

func TestIORIRegistrationAuthorityMigrationRoundTrip(t *testing.T) {
	db := serOpenAt(t, ioriRegistrationPreviousVersion)
	_, err := db.Exec(`INSERT INTO kaname.registration_account_writer_assignment
		(assignment_id, account_id, module, binding_id)
		VALUES ('legacy', 'acc00000000000000001', 'iori', 'legacy-binding')`)
	require.NoError(t, err)
	require.NoError(t, goose.UpTo(db, ".", ioriRegistrationVersion))
	require.NoError(t, goose.UpTo(db, ".", ioriRegistrationVersion))
	requireIORIRegistrationSchema(t, db, true)

	var entries int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM public.goose_db_version
		WHERE version_id = $1 AND is_applied`, ioriRegistrationVersion).Scan(&entries))
	require.Equal(t, 1, entries)
	var scope string
	require.NoError(t, db.QueryRow(`SELECT initial_registration_scopes::text
		FROM kaname.registration_account_writer_assignment WHERE assignment_id = 'legacy'`).Scan(&scope))
	require.Equal(t, "[]", scope)

	require.NoError(t, goose.DownTo(db, ".", ioriRegistrationPreviousVersion))
	requireIORIRegistrationSchema(t, db, false)
	require.NoError(t, goose.UpTo(db, ".", ioriRegistrationVersion))
	requireIORIRegistrationSchema(t, db, true)
	require.NoError(t, db.QueryRow(`SELECT initial_registration_scopes::text
		FROM kaname.registration_account_writer_assignment WHERE assignment_id = 'legacy'`).Scan(&scope))
	require.Equal(t, "[]", scope)
}

func TestIORIRegistrationAuthorityMigrationPreservesHistoryOnDown(t *testing.T) {
	for _, tc := range []struct {
		name, insert, remains, refusal string
	}{
		{
			name: "revoked assignment",
			insert: `INSERT INTO kaname.registration_account_writer_assignment
				(assignment_id, account_id, module, binding_id, initial_registration_scopes, removed_at)
				VALUES ('revoked', 'acc00000000000000001', 'iori', 'revoked-binding',
					'[{"project_id":"prj00000000000000001","resource_types":["iori.application"]}]', clock_timestamp())`,
			remains: `SELECT count(*) FROM kaname.registration_account_writer_assignment
				WHERE assignment_id = 'revoked' AND removed_at IS NOT NULL AND initial_registration_scopes <> '[]'`,
			refusal: "scoped registration writer assignment history is irreversible",
		},
		{
			name: "retired resource",
			insert: `INSERT INTO kaname.authority_iori_registration_lifecycle
				(object_type, object_id, project_id, account_id, source_version, retired_through)
				VALUES ('iori.application', 'retired', 'prj00000000000000001', 'acc00000000000000001',
					'2026-12-01T00:00:00Z', '2026-12-01T00:00:01Z')`,
			remains: `SELECT count(*) FROM kaname.authority_iori_registration_lifecycle
				WHERE object_id = 'retired' AND retired_through IS NOT NULL`,
			refusal: "cannot downgrade while Iori registration history exists",
		},
		{
			name: "history marker",
			insert: `INSERT INTO kaname.authority_iori_registration_history
				(system_identifier, database_oid, timeline)
				SELECT (pg_control_system()).system_identifier, oid,
					left(pg_walfile_name(pg_current_wal_lsn()), 8)
				FROM pg_database WHERE datname = current_database()`,
			remains: `SELECT count(*) FROM kaname.authority_iori_registration_history`,
			refusal: "cannot downgrade while Iori registration history exists",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := serOpenAt(t, ioriRegistrationVersion)
			_, err := db.Exec(tc.insert)
			require.NoError(t, err)
			entries := ioriRegistrationLedgerEntries(t, db)
			require.ErrorContains(t, goose.DownTo(db, ".", ioriRegistrationPreviousVersion), tc.refusal)
			requireIORIRegistrationSchema(t, db, true)
			require.Equal(t, entries, ioriRegistrationLedgerEntries(t, db))
			var remaining int
			require.NoError(t, db.QueryRow(tc.remains).Scan(&remaining))
			require.Equal(t, 1, remaining)
		})
	}
}

func TestIORIRegistrationAuthorityMigrationDownWaitsForScopeWriter(t *testing.T) {
	db := serOpenAt(t, ioriRegistrationVersion)
	entries := ioriRegistrationLedgerEntries(t, db)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	writer, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback() }()
	var writerPID int
	require.NoError(t, writer.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&writerPID))
	_, err = writer.ExecContext(ctx, `INSERT INTO kaname.registration_account_writer_assignment
		(assignment_id, account_id, module, binding_id, initial_registration_scopes)
		VALUES ('racing', 'acc00000000000000001', 'iori', 'racing-binding',
			'[{"project_id":"prj00000000000000001","resource_types":["iori.application"]}]')`)
	require.NoError(t, err)

	downDone := make(chan error, 1)
	go func() {
		downDone <- goose.DownToContext(ctx, db, ".", ioriRegistrationPreviousVersion)
	}()
	require.Eventually(t, func() bool {
		var waiting bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM pg_locks
			WHERE relation = 'kaname.registration_account_writer_assignment'::regclass
			AND mode = 'AccessExclusiveLock' AND NOT granted
			AND $1 = ANY(pg_blocking_pids(pid)))`, writerPID).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 25*time.Millisecond, "Down must wait for the assignment writer to finish")

	require.NoError(t, writer.Commit())
	select {
	case err := <-downDone:
		require.ErrorContains(t, err, "scoped registration writer assignment history is irreversible")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	requireIORIRegistrationSchema(t, db, true)
	require.Equal(t, entries, ioriRegistrationLedgerEntries(t, db))
	var scopeExists bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT FROM kaname.registration_account_writer_assignment
		WHERE assignment_id = 'racing' AND initial_registration_scopes <> '[]')`).Scan(&scopeExists))
	require.True(t, scopeExists)
}
