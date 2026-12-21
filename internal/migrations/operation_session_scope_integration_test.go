// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestOperationInstances_SessionScopeRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous = 20261220192000
	const current = 20261220192500
	db := serOpenAt(t, previous)
	person := serSeedPerson(t, db, "oh18")
	var account string
	require.NoError(t, db.QueryRow("SELECT id FROM kaname.accounts WHERE owner_user_id=$1", person).Scan(&account))
	require.NoError(t, goose.UpTo(db, ".", current))
	_, err := db.Exec(`INSERT INTO kaname.human_sessions
  (id,user_id,bearer_digest,authenticated_at,last_presented_at,expires_at,assurance_level,presented_methods,operation_scope,operation_account_id)
  VALUES ('hss-00000000000000018',$1,repeat('a',64),now(),now(),now()+interval '1 hour','1',ARRAY['password'],'account',$2)`, person, account)
	require.NoError(t, err)
	require.ErrorContains(t, goose.DownTo(db, ".", previous), "end account-bound sessions")
	var mode string
	require.NoError(t, db.QueryRow("SELECT scope_mode FROM kaname.operation_live_session($1,'hss-00000000000000018',NULL)", person).Scan(&mode))
	require.Equal(t, "account", mode)

	other := serSeedPerson(t, db, "oh18b")
	_, err = db.Exec("UPDATE kaname.human_sessions SET user_id=$1 WHERE id='hss-00000000000000018'", other)
	requirePgRefusal(t, err, "23001", "", "a scoped session cannot move to another person")
	_, err = db.Exec("UPDATE kaname.human_sessions SET user_id=$1, operation_scope=NULL WHERE id='hss-00000000000000018'", other)
	requirePgRefusal(t, err, "23001", "", "withdrawal cannot transfer a scoped session")
	_, err = db.Exec("UPDATE kaname.human_sessions SET ended_at=now(),ended_reason='logout' WHERE user_id=$1", person)
	require.NoError(t, err)
	require.NoError(t, goose.DownTo(db, ".", previous))
	require.NoError(t, goose.UpTo(db, ".", current))
	var unknown bool
	require.NoError(t, db.QueryRow("SELECT operation_scope IS NULL FROM kaname.human_sessions WHERE user_id=$1", person).Scan(&unknown))
	require.True(t, unknown)

	_, err = db.Exec("UPDATE kaname.human_sessions SET user_id=$1, operation_scope='global' WHERE id='hss-00000000000000018'", other)
	requirePgRefusal(t, err, "23001", "", "reassignment cannot establish a scope")
	_, err = db.Exec("UPDATE kaname.human_sessions SET user_id=$1 WHERE id='hss-00000000000000018'", other)
	require.NoError(t, err)
	require.NoError(t, db.QueryRow("SELECT operation_scope IS NULL FROM kaname.human_sessions WHERE user_id=$1", other).Scan(&unknown))
	require.True(t, unknown)
}
