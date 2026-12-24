// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestOperationExecutionLoginRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous, current = 20261224044000, 20261224050000
	db := serOpenAt(t, previous)
	check := func(installed bool) {
		t.Helper()
		var column, stamp, membership, guard, public bool
		require.NoError(t, db.QueryRow(`SELECT
			EXISTS (SELECT FROM pg_attribute WHERE attrelid='kaname.operation_admissions'::regclass
			        AND attname='execution_login' AND atttypid='bytea'::regtype AND NOT attisdropped),
			to_regprocedure('kaname.operation_session_stamp(text,text,text,text,text)') IS NOT NULL,
			to_regprocedure('kaname.operation_membership_stamp(text,text)') IS NOT NULL,
			to_regprocedure('kaname.operation_hold_login(text,text,text,text,text)') IS NOT NULL,
			EXISTS (SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
			        WHERE p.oid=to_regprocedure('kaname.operation_hold_login(text,text,text,text,text)')
			          AND a.grantee=0 AND a.privilege_type='EXECUTE')`).Scan(&column, &stamp, &membership, &guard, &public))
		require.Equal(t, installed, column)
		require.Equal(t, installed, stamp)
		require.Equal(t, installed, membership)
		require.Equal(t, installed, guard)
		require.False(t, public)
	}
	check(false)
	require.NoError(t, goose.UpTo(db, ".", current))
	check(true)
	require.NoError(t, goose.DownTo(db, ".", previous))
	check(false)
	require.NoError(t, goose.UpTo(db, ".", current))
	check(true)
}
