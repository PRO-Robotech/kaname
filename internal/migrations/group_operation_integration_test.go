// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestGroupOperationPortsInstallAndRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	const previous, current = 20261224054000, 20261224055500
	const encode = "kaname_history.group_operation_result(kaname.groups)"
	const execute = "kaname.group_operation_execute(text,text,text,text,text,text,text,timestamptz,boolean)"
	db := serOpenAt(t, previous)
	check := func(installed bool) {
		t.Helper()
		var count, missing, published int
		require.NoError(t, db.QueryRow(`SELECT count(*), count(*) FILTER (WHERE fn IS NULL),
            count(*) FILTER (WHERE fn=to_regprocedure($1))
            FROM unnest(kaname_history.membership_writer_ports()) p(fn)`, execute).
			Scan(&count, &missing, &published))
		require.Zero(t, missing)
		require.Zero(t, published, "Group provisioning is independent of Membership")
		require.Equal(t, 7, count)
		for _, fn := range []string{encode, execute} {
			var exists, exported bool
			require.NoError(t, db.QueryRow(`SELECT to_regprocedure($1) IS NOT NULL,
                EXISTS (SELECT FROM pg_proc f CROSS JOIN LATERAL aclexplode(coalesce(f.proacl,acldefault('f',f.proowner))) a
                  WHERE f.oid=to_regprocedure($1) AND a.grantee<>f.proowner AND a.privilege_type='EXECUTE')`, fn).
				Scan(&exists, &exported))
			require.Equal(t, installed, exists)
			require.False(t, exported, fn)
		}
	}
	check(false)
	require.NoError(t, goose.UpTo(db, ".", current))
	check(true)
	require.NoError(t, goose.DownTo(db, ".", previous))
	check(false)
	require.NoError(t, goose.UpTo(db, ".", current))
	check(true)
}
