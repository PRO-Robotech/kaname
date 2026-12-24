// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package migrations_test

import (
	"database/sql"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestMembershipAccessTransitionAndRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous, current = 20261224050000, 20261224051000
	db := serOpenAt(t, previous)
	require.NoError(t, goose.UpTo(db, ".", current))
	require.NoError(t, goose.DownTo(db, ".", previous))
	require.NoError(t, goose.UpTo(db, ".", current))
	const fn = "kaname_history.record_membership_access(text,bytea,text,text,text,text,uuid,bigint,boolean,text)"
	var private bool
	require.NoError(t, db.QueryRow(`SELECT NOT p.prosecdef AND p.pronamespace='kaname_history'::regnamespace
    AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
    FROM pg_proc p WHERE oid=to_regprocedure($1)`, fn).Scan(&private))
	require.True(t, private)
	owner := serSeedPerson(t, db, "amt111")
	member := serSeedPerson(t, db, "amt112")
	var a, b string
	require.NoError(t, db.QueryRow("SELECT id FROM kaname.accounts WHERE owner_user_id=$1", owner).Scan(&a))
	require.NoError(t, db.QueryRow("SELECT id FROM kaname.accounts WHERE owner_user_id=$1", member).Scan(&b))
	var membership, generation string
	invite := func() {
		t.Helper()
		require.NoError(t, db.QueryRow(`INSERT INTO kaname.memberships(id,user_id,account_id,state)
      VALUES (kaname.membership_mirror_id($1,$2),$1,$2,'PENDING') RETURNING id`, member, a).Scan(&membership))
		require.NoError(t, db.QueryRow(`SELECT generation::text FROM kaname_history.membership_instances
      WHERE membership_id=$1`, membership).Scan(&generation))
	}
	activate := func() {
		t.Helper()
		tag, err := db.Exec("UPDATE kaname.memberships SET state='ACTIVE' WHERE id=$1 AND state='PENDING'", membership)
		require.NoError(t, err)
		n, err := tag.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, n)
	}
	type rowReader interface{ QueryRow(string, ...any) *sql.Row }
	change := func(q rowReader, key, op, incarnation string, revision int, pause bool) (string, error) {
		t.Helper()
		var receipt string
		err := q.QueryRow(`SELECT kaname_history.record_membership_access(
      $1,sha256(convert_to($2,'UTF8')),$3,$4,$5,$6,$7::uuid,$8,$9,
      CASE WHEN $9 THEN 'ABUSE' ELSE 'ABUSE_RESOLVED' END)`,
			owner, key, op, membership, a, member, incarnation, revision, pause).Scan(&receipt)
		return receipt, err
	}
	type snapshot struct {
		allowed, bAllowed          bool
		revision, events           int
		a, b, all, other, namedAll string
		reverseA, reverseB         string
	}
	read := func() snapshot {
		t.Helper()
		var s snapshot
		require.NoError(t, db.QueryRow(`SELECT kaname.membership_access_allowed($1,$3),
        kaname.membership_access_allowed($2,$3),
        coalesce((SELECT revision FROM kaname_history.membership_access WHERE account_id=$1 AND user_id=$3),0),
        (SELECT count(*) FROM kaname_history.membership_changes WHERE account_id=$1 AND user_id=$3),
        kaname.read_page_visibility('user:'||$3,ARRAY[$1::text]),
        kaname.read_page_visibility('user:'||$3,ARRAY[$2::text]),
        kaname.read_page_visibility('user:'||$3,NULL),
        kaname.read_page_visibility('user:'||$4::text,ARRAY[$1::text]),
        kaname.read_page_visibility('user:'||$3,ARRAY['all']),
        kaname.read_page_visibility('reverse',ARRAY[$1::text]),
        kaname.read_page_visibility('reverse',ARRAY[$2::text])`, a, b, member, owner).Scan(
			&s.allowed, &s.bAllowed, &s.revision, &s.events, &s.a, &s.b, &s.all, &s.other,
			&s.namedAll, &s.reverseA, &s.reverseB))
		return s
	}
	require.True(t, read().allowed, "standalone grants require no membership")
	invite()
	_, err := change(db, "key1", "op1", generation, 0, true)
	requirePgRefusal(t, err, "55000", "", "PENDING is not an active membership")
	activate()
	before := read()
	require.True(t, before.allowed)
	require.Zero(t, before.events)
	tx, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	receipt, err := change(tx, "key1", "op1", generation, 0, true)
	require.NoError(t, err)
	require.Equal(t, "op1", receipt)
	require.NoError(t, tx.Rollback())
	require.Equal(t, before, read(), "an aborted change publishes neither decision nor event")
	receipt, err = change(db, "key1", "op1", generation, 0, true)
	require.NoError(t, err)
	require.Equal(t, "op1", receipt)
	stopped := before
	stopped.allowed = false
	stopped.revision, stopped.events = 1, 1
	require.Equal(t, stopped, read())
	receipt, err = change(db, "key1", "unused", generation, 0, true)
	require.NoError(t, err)
	require.Equal(t, "op1", receipt)
	_, err = change(db, "key1", "other", generation, 1, false)
	requirePgRefusal(t, err, "22023", "", "key bound to the initial decision")
	_, err = change(db, "key2", "op2", generation, 0, false)
	requirePgRefusal(t, err, "55000", "", "resume requires the current revision")
	require.Equal(t, stopped, read())
	err = goose.DownTo(db, ".", previous)
	requirePgRefusal(t, err, "55000", "", "cannot discard transition receipts")
	require.Equal(t, stopped, read())

	receipt, err = change(db, "key2", "op2", generation, 1, false)
	require.NoError(t, err)
	require.Equal(t, "op2", receipt)
	resumed := read()
	require.True(t, resumed.allowed)
	require.True(t, resumed.bAllowed)
	require.Equal(t, 2, resumed.revision)
	require.Equal(t, 2, resumed.events)
	require.NotEqual(t, stopped.a, resumed.a)
	require.NotEqual(t, stopped.all, resumed.all)
	require.Equal(t, stopped.b, resumed.b)
	require.Equal(t, stopped.other, resumed.other)
	require.Equal(t, stopped.namedAll, resumed.namedAll)
	require.NotEqual(t, stopped.reverseA, resumed.reverseA)
	require.Equal(t, stopped.reverseB, resumed.reverseB)
	_, err = change(db, "key3", "op3", generation, 2, true)
	require.NoError(t, err)
	oldGeneration, oldID := generation, membership
	_, err = db.Exec("DELETE FROM kaname.memberships WHERE id=$1", membership)
	require.NoError(t, err)
	require.False(t, read().allowed, "removing a row must not release suppressed rights")
	invite()
	require.NotEqual(t, oldGeneration, generation)
	require.Equal(t, oldID, membership)
	activate()
	_, err = change(db, "key4", "op4", oldGeneration, 3, false)
	requirePgRefusal(t, err, "55000", "", "stale incarnation")
	_, err = change(db, "key2", "op2", oldGeneration, 1, false)
	requirePgRefusal(t, err, "55000", "", "replay across incarnations")
	require.False(t, read().allowed)
	require.Equal(t, 3, read().events)
}
