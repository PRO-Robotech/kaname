// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"database/sql"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestOperationInstances_CommitRollbackAndReuse(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous = 20261219230000
	const current = 20261220192000
	db := serOpenAt(t, previous)
	owner := serSeedPerson(t, db, "oh17")
	var account string
	require.NoError(t, db.QueryRow("SELECT id FROM kaname.accounts WHERE owner_user_id=$1", owner).Scan(&account))
	const id = "prj0000000000000oh17"
	const insert = "INSERT INTO kaname.projects (id,account_id,name) VALUES ($1,$2,'test-oh17')"
	_, err := db.Exec(insert, id, account)
	require.NoError(t, err)
	require.NoError(t, goose.UpTo(db, ".", current))

	// All seven sources have both the row-level and bulk paths enabled.
	for _, table := range []string{"accounts", "projects", "service_accounts", "groups", "users", "roles", "access_bindings"} {
		var triggers int
		require.NoError(t, db.QueryRow(`SELECT count(*) FROM pg_trigger
 WHERE tgrelid=to_regclass('kaname.'||$1::text)
 AND tgfoid='kaname.operation_track_instance()'::regprocedure
 AND tgenabled='A' AND NOT tgisinternal
 AND ((tgname='operation_instance_changed' AND tgtype=29)
 OR (tgname='operation_instance_truncated' AND tgtype=32))`, table).Scan(&triggers))
		require.Equal(t, 2, triggers, table)
	}
	const lookup = "SELECT generation::text FROM kaname.operation_live_instances WHERE object_type=$1 AND object_id=$2"
	read := func(kind, key string) string {
		t.Helper()
		var gen string
		require.NoError(t, db.QueryRow(lookup, kind, key).Scan(&gen))
		require.NotEmpty(t, gen)
		return gen
	}
	project := read("iam.project", id)
	require.NotEqual(t, project, read("iam.account", account))
	require.NotEqual(t, project, read("iam.user", owner))
	var generation string
	require.ErrorIs(t, db.QueryRow(lookup, "iam.role", id).Scan(&generation), sql.ErrNoRows)

	_, err = db.Exec("UPDATE kaname.projects SET id=id,description='edited' WHERE id=$1", id)
	require.NoError(t, err)
	require.Equal(t, project, read("iam.project", id))

	tx, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec("DELETE FROM kaname.projects WHERE id=$1", id)
	require.NoError(t, err)
	require.ErrorIs(t, tx.QueryRow(lookup, "iam.project", id).Scan(&generation), sql.ErrNoRows)
	_, err = tx.Exec(insert, id, account)
	require.NoError(t, err)
	require.NoError(t, tx.QueryRow(lookup, "iam.project", id).Scan(&generation))
	require.NotEqual(t, project, generation)
	require.NoError(t, tx.Rollback())
	require.Equal(t, project, read("iam.project", id), "rollback restores the original generation")

	_, err = db.Exec("DELETE FROM kaname.projects WHERE id=$1", id)
	require.NoError(t, err)
	require.ErrorIs(t, db.QueryRow(lookup, "iam.project", id).Scan(&generation), sql.ErrNoRows)
	_, err = db.Exec(insert, id, account)
	require.NoError(t, err)
	next := read("iam.project", id)
	require.NotEqual(t, project, next)
	require.NotEqual(t, generation, next, "a rolled-back incarnation cannot be adopted")
	var ready bool
	require.NoError(t, db.QueryRow("SELECT kaname._authority_full_contract_storage_v3()").Scan(&ready))
	require.True(t, ready, "full writer storage contract")
	require.NoError(t, goose.DownTo(db, ".", previous))
	var removed bool
	require.NoError(t, db.QueryRow("SELECT to_regclass('kaname.operation_live_instances') IS NULL").Scan(&removed))
	require.True(t, removed)
	require.NoError(t, goose.UpTo(db, ".", current))
	require.NotEqual(t, next, read("iam.project", id))
}
