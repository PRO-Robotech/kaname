// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package migrations_test

import (
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestMembershipAccessCommandsInstallAndRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous, current = 20261224052000, 20261224054000
	db := serOpenAt(t, previous)
	check := func(installed bool) {
		t.Helper()
		var commands, events, primitive bool
		require.NoError(t, db.QueryRow(`SELECT
            to_regclass('kaname_history.membership_commands') IS NOT NULL,
            to_regclass('kaname_history.membership_access_events') IS NOT NULL,
            to_regprocedure('kaname_history.record_membership_access(text,bytea,text,text,text,text,uuid,bigint,boolean,text)') IS NOT NULL`).
			Scan(&commands, &events, &primitive))
		require.Equal(t, installed, commands)
		require.Equal(t, installed, events)
		require.True(t, primitive)
		var deferred int
		require.NoError(t, db.QueryRow(`SELECT count(*) FROM pg_trigger
 WHERE tgfoid=to_regprocedure('kaname_history.membership_access_finish_guard()')
   AND tgname IN ('membership_access_event_finish','membership_access_receipt_finish')
   AND tgdeferrable AND tginitdeferred AND NOT tgisinternal AND tgenabled='A'`).Scan(&deferred))
		if installed {
			require.Equal(t, 2, deferred)
		} else {
			require.Zero(t, deferred)
		}
		for _, fn := range []string{
			"kaname_history.membership_writer_ready()",
			"kaname_history.require_membership_reader(boolean)",
			"kaname.membership_access_read_pair(text,text,text,bigint,boolean)",
			"kaname.membership_access_session_current(text,text,text,text,text,timestamptz)",
			"kaname.membership_access_fact_scopes(text[],text[])",
			"kaname.membership_access_known(text,bytea)",
			"kaname.membership_access_prepare(oid,text,text,text,text,bigint,text,jsonb,jsonb,bytea,text,text)",
			"kaname.membership_access_finish(timestamptz,text,timestamptz)",
			"kaname_history.membership_access_finish_guard()",
			"kaname.membership_access_ready(oid,text,text,text,text,bigint,text)",
			"kaname.membership_access_install(regrole,regrole,text,text,text,bigint,text)",
		} {
			var present, other bool
			require.NoError(t, db.QueryRow(`SELECT to_regprocedure($1) IS NOT NULL,
                EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                    WHERE p.oid=to_regprocedure($1) AND a.grantee<>p.proowner AND a.privilege_type='EXECUTE')`, fn).
				Scan(&present, &other))
			require.Equal(t, installed, present, fn)
			require.False(t, other, "no execution grant before explicit enrollment for %s", fn)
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
