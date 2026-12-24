// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestOperationInstances_HistoryGrantRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous = 20261220192500
	const current = 20261221015000
	db := serOpenAt(t, previous)
	person := serSeedPerson(t, db, "hg42")
	var account, generation string
	require.NoError(t, db.QueryRow(`SELECT a.id,g.generation::text FROM kaname.accounts a JOIN kaname.operation_live_instances g ON g.object_type='iam.account' AND a.id=g.object_id WHERE a.owner_user_id=$1`, person).Scan(&account, &generation))
	check := func() {
		t.Helper()
		var live string
		var access bool
		require.NoError(t, db.QueryRow(`SELECT generation::text,kaname.operation_history_allowed('iam.account',$1,$2) FROM kaname.operation_live_target('iam.account',$1)`, account, person).Scan(&live, &access))
		require.Equal(t, generation, live)
		require.False(t, access)
		var hasHold bool
		require.NoError(t, db.QueryRow(`SELECT EXISTS (SELECT FROM information_schema.columns
  WHERE table_schema='kaname' AND table_name='operation_admissions'
    AND column_name='deletion_hold' AND data_type='jsonb' AND is_nullable='YES')`).Scan(&hasHold))
		require.True(t, hasHold)
		var v3 bool
		require.NoError(t, db.QueryRow("SELECT to_regprocedure('kaname.authority_metadata_group_access_label_ready_v3()') IS NOT NULL").Scan(&v3))
		require.True(t, v3)
	}
	require.NoError(t, goose.UpTo(db, ".", current))
	check()
	require.NoError(t, goose.DownTo(db, ".", previous))
	var removed bool
	require.NoError(t, db.QueryRow(`SELECT to_regprocedure('kaname.authority_metadata_group_access_label_ready_v3()') IS NULL
 AND to_regnamespace('kaname_history') IS NULL AND to_regclass('kaname.operation_admissions') IS NULL AND to_regprocedure('kaname.operation_live_target(text,text)') IS NULL`).Scan(&removed))
	require.True(t, removed)
	require.NoError(t, goose.UpTo(db, ".", current))
	check()
}

func TestOperationVisibilityRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous = 20261221161000
	const current = 20261224042000
	db := serOpenAt(t, previous)
	subject := serSeedPerson(t, db, "hg47")
	member := serSeedPerson(t, db, "hg48")
	var account, generation string
	require.NoError(t, db.QueryRow(`SELECT a.id,g.generation::text FROM kaname.accounts a JOIN kaname.operation_live_instances g
	ON g.object_type='iam.account' AND a.id=g.object_id WHERE a.owner_user_id=$1`, subject).Scan(&account, &generation))
	_, err := db.Exec(`INSERT INTO kaname.memberships(id,user_id,account_id,state)
		VALUES(kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE')`, member, account)
	require.NoError(t, err)
	check := func() {
		t.Helper()
		var before, after, live string
		var absent bool
		require.NoError(t, db.QueryRow(`SELECT generation::text,kaname.account_page_visibility(ARRAY[$1::text]),
			kaname.operation_history_visibility('iam.account',$1,$2) IS NULL
			FROM kaname.operation_live_target('iam.account',$1)`, account, subject).Scan(&live, &before, &absent))
		require.True(t, absent)
		require.Equal(t, generation, live)
		require.NotEmpty(t, before)
		var memberGeneration string
		require.NoError(t, db.QueryRow(`SELECT generation::text FROM kaname_history.membership_instances
			WHERE account_id=$1 AND user_id=$2 AND membership_id=kaname.membership_mirror_id($2,$1)`, account, member).Scan(&memberGeneration))
		require.NotEmpty(t, memberGeneration)
		var matches bool
		require.NoError(t, db.QueryRow(`SELECT kaname.membership_generation_matches($1,$2,$3)`, account, member, memberGeneration).Scan(&matches))
		require.True(t, matches)
		for _, on := range []bool{true, false} {
			tag, err := db.Exec(`UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1
				WHERE account_id=$1 AND suspended<>$2`, account, on)
			require.NoError(t, err)
			n, err := tag.RowsAffected()
			require.NoError(t, err)
			require.EqualValues(t, 1, n)
			require.NoError(t, db.QueryRow(`SELECT kaname.account_page_visibility(ARRAY[$1::text])`, account).Scan(&after))
			require.Equal(t, on, before == after)
		}
	}
	require.NoError(t, goose.UpTo(db, ".", current))
	check()
	require.NoError(t, goose.DownTo(db, ".", previous))
	var removed bool
	require.NoError(t, db.QueryRow(`SELECT to_regprocedure('kaname.operation_history_visibility(text,text,text)') IS NULL
		AND to_regclass('kaname_history.membership_instances') IS NULL
		AND to_regprocedure('kaname.membership_generation_matches(text,text,uuid)') IS NULL
		AND NOT EXISTS(SELECT FROM information_schema.columns WHERE table_schema='kaname'
			AND table_name='human_sessions' AND column_name='operation_membership_generation')
		AND to_regprocedure('kaname.account_page_visibility(text[])') IS NULL
		AND to_regclass('kaname.authority_account_page_visibility') IS NULL
		AND to_regprocedure('kaname.operation_history_allowed(text,text,text)') IS NOT NULL`).Scan(&removed))
	require.True(t, removed)
	require.NoError(t, goose.UpTo(db, ".", current))
	check()
}

func TestMembershipGenerationsRollbackRequiresRetirement(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous int64 = 20261224040000
	const current int64 = 20261224042000
	db := serOpenAt(t, previous)
	owner := serSeedPerson(t, db, "hg49")
	member := serSeedPerson(t, db, "hg51")
	var account string
	require.NoError(t, db.QueryRow(`SELECT id FROM kaname.accounts WHERE owner_user_id=$1`, owner).Scan(&account))
	_, err := db.Exec(`INSERT INTO kaname.memberships(id,user_id,account_id,state)
		VALUES(kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE')`, member, account)
	require.NoError(t, err)

	checkVersion := func(t *testing.T, want int64) {
		t.Helper()
		version, err := goose.GetDBVersion(db)
		require.NoError(t, err)
		require.Equal(t, want, version)
		var sidecar, matcher, historyVisibility bool
		require.NoError(t, db.QueryRow(`SELECT
			to_regclass('kaname_history.membership_instances') IS NOT NULL,
			to_regprocedure('kaname.membership_generation_matches(text,text,uuid)') IS NOT NULL,
			to_regprocedure('kaname.operation_history_visibility(text,text,text)') IS NOT NULL`).
			Scan(&sidecar, &matcher, &historyVisibility))
		require.Equal(t, want == current, sidecar)
		require.Equal(t, want == current, matcher)
		require.True(t, historyVisibility, "rollback preserves the preceding migration")
	}
	checkRefusal := func(t *testing.T) {
		t.Helper()
		err := goose.DownTo(db, ".", previous)
		requirePgRefusal(t, err, "55000", "", "membership generation rollback guard")
		require.ErrorContains(t, err, "Retire scoped sessions and outstanding membership history grants before downgrade")
		checkVersion(t, current)
	}

	t.Run("live-account-session", func(t *testing.T) {
		require.NoError(t, goose.UpTo(db, ".", current))
		const session = "hss-00000000000000049"
		_, err := db.Exec(`INSERT INTO kaname.human_sessions
			(id,user_id,bearer_digest,authenticated_at,last_presented_at,expires_at,assurance_level,presented_methods,operation_scope,operation_account_id)
			VALUES ($1,$2,repeat('a',64),now(),now(),now()+interval '1 hour','1',ARRAY['password'],'account',$3)`,
			session, member, account)
		require.NoError(t, err)
		isLive := func() bool {
			t.Helper()
			var live bool
			require.NoError(t, db.QueryRow(`SELECT EXISTS (
				SELECT FROM kaname.operation_live_session($1,$2,NULL) WHERE scope_mode='account' AND account_id=$3)`,
				member, session, account).Scan(&live))
			return live
		}
		require.True(t, isLive())
		checkRefusal(t)
		require.True(t, isLive())
		require.NoError(t, serEnd(db, session, time.Now(), "logout"))
		require.False(t, isLive())
		require.NoError(t, goose.DownTo(db, ".", previous))
		checkVersion(t, previous)
	})

	t.Run("live-membership-history-grant", func(t *testing.T) {
		require.NoError(t, goose.UpTo(db, ".", current))
		var grant string
		require.NoError(t, db.QueryRow(`INSERT INTO kaname_history.grants(binding,expires_at)
			VALUES (kaname_history.binding('iam.account',$1,$2),now()+interval '1 hour')
			RETURNING grant_id::text`, account, member).Scan(&grant))
		isAllowed := func() bool {
			t.Helper()
			var allowed bool
			require.NoError(t, db.QueryRow(`SELECT kaname.operation_history_allowed('iam.account',$1,$2)`,
				account, member).Scan(&allowed))
			return allowed
		}
		require.True(t, isAllowed())
		checkRefusal(t)
		require.True(t, isAllowed())
		tag, err := db.Exec(`UPDATE ONLY kaname_history.grants SET revoked_at=now(),revoked_by=session_user
			WHERE grant_id=$1 AND revoked_at IS NULL`, grant)
		require.NoError(t, err)
		rows, err := tag.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, rows)
		require.False(t, isAllowed())
		require.NoError(t, goose.DownTo(db, ".", previous))
		checkVersion(t, previous)
	})
}
