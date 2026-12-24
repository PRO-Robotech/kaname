// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestOperationServiceAccountStateRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous, epoch, current = 20261224062000, 20261224062500, 20261224063000
	db := serOpenAt(t, previous)
	check := func(wantEpoch, wantWindow bool) {
		t.Helper()
		var hasEpoch, hasWindow, public bool
		var holds, finishes int
		require.NoError(t, db.QueryRow(`SELECT
  EXISTS(SELECT FROM pg_attribute WHERE attrelid='kaname.operation_admissions'::regclass
         AND attname='expected_sa_epoch' AND atttypid='jsonb'::regtype AND NOT attisdropped),
  EXISTS(SELECT FROM pg_attribute WHERE attrelid='kaname.operation_admissions'::regclass
         AND attname='sa_window' AND atttypid='jsonb'::regtype AND NOT attisdropped),
  EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
          WHERE p.oid IN (to_regprocedure('kaname.operation_sa_hold()'),to_regprocedure('kaname.operation_sa_finish()'))
            AND a.grantee=0 AND a.privilege_type='EXECUTE'),
  (SELECT count(*) FROM pg_trigger WHERE tgfoid=to_regprocedure('kaname.operation_sa_hold()')
    AND tgrelid='kaname.operation_admissions'::regclass AND tgtype=23 AND tgenabled='A'),
  (SELECT count(*) FROM pg_trigger WHERE tgfoid=to_regprocedure('kaname.operation_sa_finish()')
    AND tgrelid IN ('kaname.operations'::regclass,'kaname.operation_admissions'::regclass)
    AND tgenabled='A' AND tgtype=17 AND tgdeferrable AND tginitdeferred)`).Scan(&hasEpoch, &hasWindow, &public, &holds, &finishes))
		require.False(t, public)
		require.Equal(t, wantEpoch, hasEpoch)
		require.Equal(t, wantWindow, hasWindow)
		if wantWindow {
			require.Equal(t, 1, holds)
			require.Equal(t, 3, finishes)
		} else {
			require.Zero(t, holds)
			require.Zero(t, finishes)
		}
	}
	check(false, false)
	require.NoError(t, goose.UpTo(db, ".", epoch))
	check(true, false)
	require.NoError(t, goose.UpTo(db, ".", current))
	check(true, true)
	require.NoError(t, goose.DownTo(db, ".", epoch))
	check(true, false)
	require.NoError(t, goose.DownTo(db, ".", previous))
	check(false, false)
	require.NoError(t, goose.UpTo(db, ".", current))
	check(true, true)
}
