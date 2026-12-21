// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestOperationInstances_HistoryGrantRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous = 20261220192500
	const current = 20261221015000
	db := serOpenAt(t, previous)
	person := serSeedPerson(t, db, "hg42")
	var account, generation string
	require.NoError(t, db.QueryRow(`SELECT a.id,g.generation::text FROM kaname.accounts a JOIN kaname.operation_live_instances g ON g.object_type='iam.account' AND a.id=g.object_id WHERE a.owner_user_id=$1`, person).Scan(&account, &generation))
	check := func() {
		t.Helper()
		var live string
		var access bool
		require.NoError(t, db.QueryRow(`SELECT generation::text,kaname.operation_history_allowed('iam.account',$1,$2) FROM kaname.operation_live_target('iam.account',$1)`, account, person).Scan(&live, &access))
		require.Equal(t, generation, live)
		require.False(t, access)
		var hasHold bool
		require.NoError(t, db.QueryRow(`SELECT EXISTS (SELECT FROM information_schema.columns
  WHERE table_schema='kaname' AND table_name='operation_admissions'
    AND column_name='deletion_hold' AND data_type='jsonb' AND is_nullable='YES')`).Scan(&hasHold))
		require.True(t, hasHold)
		var v3 bool
		require.NoError(t, db.QueryRow("SELECT to_regprocedure('kaname.authority_metadata_group_access_label_ready_v3()') IS NOT NULL").Scan(&v3))
		require.True(t, v3)
	}
	require.NoError(t, goose.UpTo(db, ".", current))
	check()
	require.NoError(t, goose.DownTo(db, ".", previous))
	var removed bool
	require.NoError(t, db.QueryRow(`SELECT to_regprocedure('kaname.authority_metadata_group_access_label_ready_v3()') IS NULL
 AND to_regnamespace('kaname_history') IS NULL AND to_regclass('kaname.operation_admissions') IS NULL AND to_regprocedure('kaname.operation_live_target(text,text)') IS NULL`).Scan(&removed))
	require.True(t, removed)
	require.NoError(t, goose.UpTo(db, ".", current))
	check()
}
