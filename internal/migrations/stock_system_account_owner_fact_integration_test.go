// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func registryDeliveryVersions(t *testing.T) (version, previous int64) {
	t.Helper()
	version, previous = versionsOf(t, migrations.RegistryDeliveryFile)
	require.Equal(t, int64(20261121160000), previous, "registry delivery starts at the main migration tip")
	return version, previous
}

func TestStockSystemAccountOwnerFact(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const (
		account = "acc1a18042d81fb438d6"
		owner   = "usr1a18042d81fb438d6"
		carrier = "acb13303edeb2b3605c8"
	)
	version, previous := registryDeliveryVersions(t)
	db := serOpenAt(t, previous)

	state := func() [4]int {
		t.Helper()
		var state [4]int
		require.NoError(t, db.QueryRow(`SELECT
 (SELECT count(*) FROM kaname.relation_fact WHERE (object_type,object_id,relation)=('account',$1,'owner')),
 (SELECT count(*) FROM kaname.relation_fact f JOIN kaname.fga_outbox o ON o.created_at=f.source_version
  WHERE (f.object_type,f.object_id,f.relation,f.subject)=('account',$1,'owner','user:'||$2)
   AND f.condition_name='' AND f.condition_params='{}'::jsonb AND o.event_type='fga.tuple.write'
   AND o.payload=jsonb_build_object('user','user:'||$2,'relation','owner','object','account:'||$1)),
 (SELECT count(*) FROM kaname.access_binding_emitted_tuples
  WHERE (binding_id,fga_user,relation,object,source,member_object_type,member_object_id)=($3,'user:'||$2,'owner','account:'||$1,'binding','','')),
 (SELECT count(*) FROM kaname.fga_outbox WHERE event_type='fga.tuple.write'
  AND payload=jsonb_build_object('user','user:'||$2,'relation','owner','object','account:'||$1))`, account, owner, carrier).
			Scan(&state[0], &state[1], &state[2], &state[3]))
		return state
	}
	require.Equal(t, [4]int{}, state(), "the stock owner path is absent before the migration")

	const setCarrierProtection = `UPDATE kaname.access_bindings SET deletion_protection=$2 WHERE id=$1`
	_, err := db.Exec(setCarrierProtection, carrier, false)
	require.NoError(t, err)
	err = goose.UpTo(db, ".", version)
	requirePgRefusal(t, err, "23514", "stock_system_account_owner_source", "the bootstrap requires the exact protected stock owner binding")
	require.Equal(t, [4]int{}, state(), "binding refusal writes no canonical effects")
	_, err = db.Exec(setCarrierProtection, carrier, true)
	require.NoError(t, err)

	const conflict = `INSERT INTO kaname.fga_outbox(event_type,payload)
 VALUES($1,jsonb_build_object('object','account:'||$2,'relation','owner','user','user:usr00000000000000001'))`
	_, err = db.Exec(conflict, "fga.tuple.write", account)
	require.NoError(t, err)
	err = goose.UpTo(db, ".", version)
	requirePgRefusal(t, err, "23514", "stock_system_account_owner_fact", "a conflicting folded owner must stop migration")
	got, err := goose.GetDBVersion(db)
	require.NoError(t, err)
	require.Equal(t, previous, got)
	require.Equal(t, [4]int{1, 0, 0, 0}, state(), "refusal preserves the conflict and writes no canonical effects")

	_, err = db.Exec(conflict, "fga.tuple.delete", account)
	require.NoError(t, err)
	require.Equal(t, [4]int{}, state())
	require.NoError(t, goose.UpTo(db, ".", version))
	require.Equal(t, [4]int{1, 1, 1, 1}, state(), "stock owner must have one unconditional fact folded from its own journal and one revoke ledger row")

	require.NoError(t, goose.DownTo(db, ".", previous))
	require.Equal(t, [4]int{1, 1, 1, 1}, state(), "rollback retains the established stock ownership")
	require.NoError(t, goose.UpTo(db, ".", version))
	require.Equal(t, [4]int{1, 1, 1, 1}, state(), "reapplying the migration preserves the established stock ownership")
}
