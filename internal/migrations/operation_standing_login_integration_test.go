// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestOperationStandingLoginRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous, current = 20261224060500, 20261224061000
	db := serOpenAt(t, previous)
	check := func(installed bool) {
		t.Helper()
		var guards, sessionGuards int
		var public, stamp, column bool
		require.NoError(t, db.QueryRow(`SELECT
  (SELECT count(*) FROM pg_trigger WHERE tgfoid=to_regprocedure('kaname.operation_standing_guard()')
    AND tgrelid IN ('kaname.operations'::regclass,'kaname.operation_admissions'::regclass) AND tgenabled='A'
    AND tgdeferrable=(tgname LIKE '%_finish') AND tginitdeferred=tgdeferrable),
  (SELECT count(*) FROM pg_trigger WHERE tgfoid='kaname.operation_creation_login()'::regprocedure
    AND tgrelid='kaname.operation_admissions'::regclass AND tgenabled='A'),
  EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
          WHERE p.oid=to_regprocedure('kaname.operation_standing_guard()') AND a.grantee=0 AND a.privilege_type='EXECUTE'),
  to_regprocedure('kaname.operation_standing_stamp(text,text,text,text,text,text,text,bytea,jsonb,timestamptz)') IS NOT NULL,
  EXISTS(SELECT FROM pg_attribute WHERE attrelid='kaname.operation_admissions'::regclass
         AND attname='execution_standing' AND atttypid='bytea'::regtype AND NOT attisdropped)`).Scan(&guards, &sessionGuards, &public, &stamp, &column))
		if installed {
			require.Equal(t, 4, guards)
		} else {
			require.Zero(t, guards)
		}
		require.Equal(t, 2, sessionGuards)
		require.False(t, public)
		require.Equal(t, installed, stamp)
		require.Equal(t, installed, column)
	}
	check(false)
	require.NoError(t, goose.UpTo(db, ".", current))
	check(true)
	require.NoError(t, goose.DownTo(db, ".", previous))
	check(false)
	require.NoError(t, goose.UpTo(db, ".", current))
	check(true)
}
