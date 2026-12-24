// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestOperationUserManifestRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	const previous, current = 20261224063000, 20261224063100
	db := serOpenAt(t, previous)
	snapshot := func() string {
		t.Helper()
		var definitions string
		require.NoError(t, db.QueryRow(`SELECT jsonb_agg(jsonb_build_array(p.oid,pg_get_functiondef(p.oid),p.proacl,p.proowner)
  ORDER BY p.oid)::text FROM pg_catalog.pg_proc p WHERE p.oid IN (
   'kaname._authority_metadata_user_operation_triggers_v1()'::regprocedure,
   'kaname._authority_metadata_user_exports_v1(oid,boolean)'::regprocedure,
   'kaname.authority_metadata_user_install_v1(regrole,regrole,boolean)'::regprocedure)`).Scan(&definitions))
		return definitions
	}
	check := func() {
		t.Helper()
		var ok bool
		require.NoError(t, db.QueryRow(`SELECT kaname._authority_metadata_user_operation_triggers_v1()`).Scan(&ok))
		require.True(t, ok)
		for _, change := range []string{
			"ALTER TABLE kaname.operations DISABLE TRIGGER operation_standing_change_finish",
			"ALTER TABLE kaname.operations ENABLE TRIGGER membership_access_receipt_finish",
			"ALTER TABLE kaname.operations DISABLE TRIGGER operation_member_result_finish",
			"ALTER TABLE kaname.operations DISABLE TRIGGER operation_sa_result_finish",
			`DROP TRIGGER operation_standing_change_finish ON kaname.operations;
     CREATE CONSTRAINT TRIGGER operation_standing_change_finish AFTER UPDATE OF done ON kaname.operations
       DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NOT OLD.done AND NEW.done)
       EXECUTE FUNCTION kaname.operation_standing_guard();
     ALTER TABLE kaname.operations ENABLE ALWAYS TRIGGER operation_standing_change_finish`,
		} {
			func() {
				tx, err := db.Begin()
				require.NoError(t, err)
				defer func() { _ = tx.Rollback() }()
				_, err = tx.Exec(change)
				require.NoError(t, err)
				var accepted bool
				require.NoError(t, tx.QueryRow(`SELECT kaname._authority_metadata_user_operation_triggers_v1()`).Scan(&accepted))
				require.False(t, accepted, "unexpected manifest for %s", change)
			}()
		}
	}
	original := snapshot()
	require.NoError(t, goose.UpTo(db, ".", current))
	check()
	updated := snapshot()
	require.NotEqual(t, original, updated)
	require.NoError(t, goose.DownTo(db, ".", previous))
	require.Equal(t, original, snapshot())
	require.NoError(t, goose.UpTo(db, ".", current))
	check()
	require.Equal(t, updated, snapshot())
}
