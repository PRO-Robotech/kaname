// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestProjectCreateWindowRestoresOwnerContract(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous, current = 20261224061500, 20261224062000
	db := serOpenAt(t, previous)
	// Compare the entire owner graph across rollback, including readiness
	// functions of other writers that share Apply.
	type state struct{ grants, definitions string }
	read := func(installed bool) state {
		t.Helper()
		var s state
		var ready, private bool
		var changed int
		require.NoError(t, db.QueryRow(`SELECT kaname._authority_full_contract_storage_v3(),
   to_regprocedure('kaname._authority_project_create_apply_window_v1(jsonb,jsonb,timestamptz,integer,integer)') IS NOT NULL,
   count(*) FILTER(WHERE
     (p.oid='kaname.authority_resource_crud_body_values_v3()'::regprocedure AND strpos(p.prosrc,'{intent,input,AccountID}')>0)
     OR (p.oid='kaname._authority_crud_require_completion_v3(jsonb)'::regprocedure AND strpos(p.prosrc,'project_apply_until_v1')>0)
     OR (p.oid='kaname.authority_project_create_protected_insert_v1(jsonb,integer,integer)'::regprocedure AND strpos(p.prosrc,'project_apply_until_v1')>0)),
   jsonb_agg(jsonb_build_array(p.oid,p.proowner,p.proacl,p.prosecdef,p.proconfig) ORDER BY p.oid)::text,
   jsonb_agg(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') ORDER BY p.oid)::text
   FROM pg_catalog.pg_proc p WHERE p.pronamespace='kaname'::regnamespace AND p.proname<>'_authority_project_create_apply_window_v1'`).Scan(&ready, &private, &changed, &s.grants, &s.definitions))
		require.True(t, ready)
		require.Equal(t, installed, private)
		if installed {
			require.Equal(t, 3, changed)
		} else {
			require.Zero(t, changed)
		}
		return s
	}
	before := read(false)
	require.NoError(t, goose.UpTo(db, ".", current))
	installed := read(true)
	require.Equal(t, before.grants, installed.grants)
	require.NotEqual(t, before.definitions, installed.definitions)
	require.NoError(t, goose.DownTo(db, ".", previous))
	require.Equal(t, before, read(false))
	require.NoError(t, goose.UpTo(db, ".", current))
	require.Equal(t, installed, read(true))
}
