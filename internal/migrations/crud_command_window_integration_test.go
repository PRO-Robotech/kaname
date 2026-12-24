// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestCRUDCommandWindowRestoresOwnerContract(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous, current = 20261224061000, 20261224061500
	db := serOpenAt(t, previous)
	type state struct{ grants, definitions string }
	read := func(installed bool) state {
		t.Helper()
		var s state
		var ok bool
		var count, changed int
		require.NoError(t, db.QueryRow(`SELECT kaname._authority_full_contract_storage_v3(), count(*),
   count(*) FILTER(WHERE strpos(prosrc, 'command_window_v1')>0),
   jsonb_agg(jsonb_build_array(oid, proowner,proacl,prosecdef,proconfig) ORDER BY oid)::text,
   jsonb_agg(encode(sha256(convert_to(prosrc,'UTF8')),'hex') ORDER BY oid)::text
   FROM pg_catalog.pg_proc WHERE oid IN (
     'kaname.authority_resource_crud_body_values_v3()'::regprocedure,
     'kaname._authority_crud_require_completion_v3(jsonb)'::regprocedure,
     'kaname._authority_crud_command_plan_v3(jsonb,jsonb)'::regprocedure,
     'kaname._authority_crud_storage_v3()'::regprocedure,
     'kaname._authority_full_contract_storage_v3()'::regprocedure,
     'kaname.authority_metadata_service_account_access_label_ready_v1()'::regprocedure,
     'kaname._authority_metadata_user_exports_v1(oid,boolean)'::regprocedure,
     'kaname.authority_metadata_user_install_v1(regrole,regrole,boolean)'::regprocedure)`).Scan(&ok, &count, &changed, &s.grants, &s.definitions))
		require.True(t, ok)
		require.Equal(t, 8, count)
		if installed {
			require.Equal(t, 2, changed)
		} else {
			require.Zero(t, changed)
		}
		return s
	}
	initial := read(false)
	require.NoError(t, goose.UpTo(db, ".", current))
	active := read(true)
	require.Equal(t, initial.grants, active.grants)
	require.NotEqual(t, initial.definitions, active.definitions)
	require.NoError(t, goose.DownTo(db, ".", previous))
	require.Equal(t, initial, read(false))
	require.NoError(t, goose.UpTo(db, ".", current))
	require.Equal(t, active, read(true))
}
