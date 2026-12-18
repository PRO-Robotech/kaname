// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"
)

// KN-RFR-13. Compare actual installed bodies, including transitive pins.
// A successful rollback followed by another upgrade must keep both contracts closed.
func TestRelationFactRemovalRestoresInstalledBodies(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	_, before := versionsOf(t, "20261218110000_module_admits_class_grants_only_on_containers.sql")
	after, module := versionsOf(t, "20261218110100_relation_fact_remembers_its_removal.sql")
	db := upIAMMigrationsTo(t, pgtest.NewEmptyDB(t), before)
	snapshot := func(hasModule, hasRemoval bool) string {
		t.Helper()
		var digest string
		var column, trace, closed bool
		require.NoError(t, db.QueryRow(`
   SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid='kaname.catalog_module'::regclass
           AND attname='class_grants_only_on_containers' AND NOT attisdropped),
          to_regclass('kaname.relation_fact_removal') IS NOT NULL,
          kaname._authority_full_contract_storage_v3(),
          (SELECT encode(sha256(convert_to(jsonb_object_agg(
             oid::regprocedure::text, jsonb_build_array(
                prosrc, obj_description(oid, 'pg_proc'),
                CASE WHEN oid='kaname.relation_fact_fold_row(text,jsonb,timestamptz)'::regprocedure
                     THEN pg_get_functiondef(oid) END))::text,'UTF8')),'hex')
             FROM pg_proc WHERE pronamespace='kaname'::regnamespace)`).Scan(&column, &trace, &closed, &digest))
		require.True(t, closed)
		require.Equal(t, hasModule, column)
		require.Equal(t, hasRemoval, trace)
		return digest
	}
	original := snapshot(false, false)
	require.NoError(t, goose.UpTo(db, ".", after))
	applied := snapshot(true, true)
	require.NotEqual(t, original, applied)
	require.NoError(t, goose.DownTo(db, ".", module))
	require.Equal(t, original, snapshot(true, false))
	require.NoError(t, goose.DownTo(db, ".", before))
	require.Equal(t, original, snapshot(false, false))
	require.NoError(t, goose.UpTo(db, ".", after))
	require.Equal(t, applied, snapshot(true, true))
}
