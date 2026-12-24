// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestOperationCreationLoginRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous, current = 20261224060000, 20261224060500
	db := serOpenAt(t, previous)
	check := func(expected int) {
		t.Helper()
		var guards int
		var public, original bool
		require.NoError(t, db.QueryRow(`SELECT
  (SELECT count(*) FROM pg_trigger
   WHERE tgrelid='kaname.operation_admissions'::regclass
    AND tgfoid=to_regprocedure('kaname.operation_creation_login()') AND tgenabled='A'
    AND ((tgname='operation_creation_hold' AND NOT tgdeferrable) OR
         (tgname='operation_creation_finish' AND tgdeferrable AND tginitdeferred))),
  EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
          WHERE p.oid=to_regprocedure('kaname.operation_creation_login()') AND a.grantee=0 AND a.privilege_type='EXECUTE'),
  EXISTS(SELECT FROM pg_trigger WHERE tgrelid='kaname.operation_live_instances'::regclass
         AND tgname='operation_creation_commit' AND tgenabled='A')`).Scan(&guards, &public, &original))
		require.Equal(t, expected, guards)
		require.False(t, public)
		require.True(t, original)
	}
	check(0)
	require.NoError(t, goose.UpTo(db, ".", current))
	check(2)
	require.NoError(t, goose.DownTo(db, ".", previous))
	check(0)
	require.NoError(t, goose.UpTo(db, ".", current))
	check(2)
}
