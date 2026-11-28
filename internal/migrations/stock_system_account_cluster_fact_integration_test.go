// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestStockSystemAccountClusterFact(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const (
		account = "acc1a18042d81fb438d6"
		parent  = "cluster:cluster_root"
	)
	version, previous := registryDeliveryVersions(t)
	db := serOpenAt(t, previous)
	state := func() [3]int {
		t.Helper()
		var result [3]int
		require.NoError(t, db.QueryRow(`SELECT
 (SELECT count(*) FROM ONLY kaname.relation_fact WHERE (object_type,object_id,relation)=('account',$1,'cluster')),
 (SELECT count(*) FROM ONLY kaname.relation_fact f JOIN ONLY kaname.fga_outbox o ON o.created_at=f.source_version
  WHERE (f.object_type,f.object_id,f.relation,f.subject)=('account',$1,'cluster',$2)
   AND (f.condition_name,f.condition_params)=('','{}'::jsonb) AND o.event_type='fga.tuple.write'
   AND o.payload=jsonb_build_object('user',$2::text,'relation','cluster','object','account:'||$1)),
 (SELECT count(*) FROM ONLY kaname.fga_outbox WHERE event_type='fga.tuple.write'
  AND payload=jsonb_build_object('user',$2::text,'relation','cluster','object','account:'||$1))`, account, parent).
			Scan(&result[0], &result[1], &result[2]))
		return result
	}
	require.Equal(t, [3]int{}, state())

	const writeConflictingParent = `INSERT INTO kaname.fga_outbox(event_type,payload)
 VALUES($1,jsonb_build_object('object','account:'||$2::text,'relation','cluster','user','cluster:unexpected_cluster'))`
	_, err := db.Exec(writeConflictingParent, "fga.tuple.write", account)
	require.NoError(t, err)
	err = goose.UpTo(db, ".", version)
	requirePgRefusal(t, err, "23514", "stock_system_account_parent_fact", "a conflicting hierarchy pointer stops the migration")
	require.Equal(t, [3]int{1, 0, 0}, state(), "failed migration leaves the conflicting row untouched")
	actualVersion, err := goose.GetDBVersion(db)
	require.NoError(t, err)
	require.Equal(t, previous, actualVersion)
	var owners int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM ONLY kaname.relation_fact
 WHERE (object_type,object_id,relation)=('account',$1,'owner')`, account).Scan(&owners))
	require.Zero(t, owners, "the failed delivery also rolls back the owner fact written before the cluster check")
	_, err = db.Exec(writeConflictingParent, "fga.tuple.delete", account)
	require.NoError(t, err)
	require.Equal(t, [3]int{}, state())

	require.NoError(t, goose.UpTo(db, ".", version))
	require.Equal(t, [3]int{1, 1, 1}, state(), "exactly one canonical parent folds from the ordinary journal")
	require.NoError(t, goose.DownTo(db, ".", previous))
	require.Equal(t, [3]int{1, 1, 1}, state(), "rollback retains the established cluster pointer")
	require.NoError(t, goose.UpTo(db, ".", version))
	require.Equal(t, [3]int{1, 1, 1}, state(), "reapplying preserves the established fact and journal")
}
