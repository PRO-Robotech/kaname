// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

import (
	"database/sql"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

func TestPagePermissionRevisionsFollowCommittedMembershipChanges(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const previous int64 = 20261224042000
	const current int64 = 20261224044000
	db := serOpenAt(t, previous)
	ownerA := serSeedPerson(t, db, "pga51")
	ownerB := serSeedPerson(t, db, "pgb51")
	var accountA, accountB string
	require.NoError(t, db.QueryRow(`SELECT id FROM kaname.accounts WHERE owner_user_id=$1`, ownerA).Scan(&accountA))
	require.NoError(t, db.QueryRow(`SELECT id FROM kaname.accounts WHERE owner_user_id=$1`, ownerB).Scan(&accountB))
	_, err := db.Exec(`INSERT INTO kaname.memberships(id,user_id,account_id,state)
		VALUES (kaname.membership_mirror_id($1,$2),$1,$2,'PENDING')`, ownerB, accountA)
	require.NoError(t, err)

	type pageRevisions struct {
		accountA, accountB, unrestricted string
	}
	readRevisions := func(t *testing.T) pageRevisions {
		t.Helper()
		var result pageRevisions
		require.NoError(t, db.QueryRow(`SELECT
			kaname.read_page_visibility($1,ARRAY[$2::text]),
			kaname.read_page_visibility($1,ARRAY[$3::text]),
			kaname.read_page_visibility($1,NULL::text[])`, "user:"+ownerB, accountA, accountB).
			Scan(&result.accountA, &result.accountB, &result.unrestricted))
		require.NotEmpty(t, result.accountA)
		require.NotEmpty(t, result.accountB)
		require.NotEmpty(t, result.unrestricted)
		return result
	}
	changeMembership := func(state string) *sql.Tx {
		t.Helper()
		tx, err := db.Begin()
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback() })
		row, err := tx.Exec(`UPDATE ONLY kaname.memberships SET state=$3
			WHERE user_id=$1 AND account_id=$2 AND state<>$3`, ownerB, accountA, state)
		require.NoError(t, err)
		n, err := row.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, n)
		var queued bool
		require.NoError(t, tx.QueryRow(`SELECT EXISTS (SELECT FROM ONLY kaname_history.page_changes
			WHERE xid=pg_current_xact_id() AND scope='account:' || $1)`, accountA).Scan(&queued))
		require.True(t, queued)
		return tx
	}
	checkQueueEmpty := func(t *testing.T) {
		t.Helper()
		var empty bool
		require.NoError(t, db.QueryRow(`SELECT NOT EXISTS (SELECT FROM ONLY kaname_history.page_changes)`).Scan(&empty))
		require.True(t, empty)
	}
	checkTransition := func(state string) pageRevisions {
		t.Helper()
		before := readRevisions(t)
		require.NoError(t, changeMembership(state).Rollback())
		require.Equal(t, before, readRevisions(t), "an aborted change publishes no new revision")
		checkQueueEmpty(t)

		require.NoError(t, changeMembership(state).Commit())
		after := readRevisions(t)
		require.NotEqual(t, before.accountA, after.accountA)
		require.Equal(t, before.accountB, after.accountB)
		require.NotEqual(t, before.unrestricted, after.unrestricted)
		checkQueueEmpty(t)
		return after
	}
	require.NoError(t, goose.UpTo(db, ".", current))
	one := checkTransition("ACTIVE")

	require.NoError(t, goose.DownTo(db, ".", previous))
	version, err := goose.GetDBVersion(db)
	require.NoError(t, err)
	require.Equal(t, previous, version)
	var removed bool
	require.NoError(t, db.QueryRow(`SELECT to_regprocedure('kaname.read_page_visibility(text,text[])') IS NULL
		AND to_regclass('kaname_history.page_changes') IS NULL
		AND to_regclass('kaname_history.page_revisions') IS NULL
		AND to_regclass('kaname_history.membership_instances') IS NOT NULL`).Scan(&removed))
	require.True(t, removed)
	var state string
	require.NoError(t, db.QueryRow(`SELECT state FROM ONLY kaname.memberships WHERE user_id=$1 AND account_id=$2`,
		ownerB, accountA).Scan(&state))
	require.Equal(t, "ACTIVE", state)

	require.NoError(t, goose.UpTo(db, ".", current))
	reapplied := readRevisions(t)
	require.NotEqual(t, one.accountA, reapplied.accountA)
	require.NotEqual(t, one.accountB, reapplied.accountB)
	require.NotEqual(t, one.unrestricted, reapplied.unrestricted)
	checkTransition("PENDING")

	t.Run("native-delete-requires-each-page-trigger", func(t *testing.T) {
		for _, action := range []string{"insert", "update", "delete", "truncate"} {
			tx, err := db.Begin()
			require.NoError(t, err)
			func() {
				defer func() { _ = tx.Rollback() }()
				var ok bool
				const graph = "SELECT kaname._authority_native_delete_batch_graph_v4()"
				require.NoError(t, tx.QueryRow(graph).Scan(&ok))
				require.True(t, ok)
				_, err = tx.Exec("ALTER TABLE kaname.relation_fact DISABLE TRIGGER page_changes_" + action)
				require.NoError(t, err)
				require.NoError(t, tx.QueryRow(graph).Scan(&ok))
				require.False(t, ok, action)
			}()
		}
	})
	t.Run("local-fact-insert-and-revoke", func(t *testing.T) {
		before := readRevisions(t)
		_, err := db.Exec(`INSERT INTO kaname.relation_fact (object_type,object_id,relation,subject)
			VALUES ('account',$1,'viewer',$2)`, accountA, "user:"+ownerB)
		require.NoError(t, err)
		added := readRevisions(t)
		require.NotEqual(t, before.accountA, added.accountA)
		require.Equal(t, before.accountB, added.accountB)
		require.NotEqual(t, before.unrestricted, added.unrestricted)
		_, err = db.Exec(`DELETE FROM kaname.relation_fact WHERE object_type='account'
			AND object_id=$1 AND relation='viewer' AND subject=$2`, accountA, "user:"+ownerB)
		require.NoError(t, err)
		removed := readRevisions(t)
		require.NotEqual(t, added.accountA, removed.accountA)
		require.NotEqual(t, before.accountA, removed.accountA)
		require.Equal(t, before.accountB, removed.accountB)
		require.NotEqual(t, added.unrestricted, removed.unrestricted)
		checkQueueEmpty(t)
	})

	t.Run("local-role-delete-with-rule", func(t *testing.T) {
		const role = "rol0000000000000pc51"
		rules := domain.Rules{{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}}}
		ruleJSON, err := domain.EncodeRules(rules)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO kaname.roles (id,account_id,name,permissions,rules)
			VALUES ($1,$2,'page_revision_role','["iam.project.*.get"]'::jsonb,$3::jsonb)`, role, accountA, ruleJSON)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO kaname.role_rule_selectors
			(role_id,rule_fp,arm,object_types,match_labels,verbs_by_type)
			VALUES ($1,$2,'anchor',ARRAY['iam.project'],'{}'::jsonb,'{"iam.project":["get"]}'::jsonb)`,
			role, rules[0].Fingerprint())
		require.NoError(t, err)
		var rulesCount int
		require.NoError(t, db.QueryRow(`SELECT count(*) FROM ONLY kaname.role_rule_selectors WHERE role_id=$1`,
			role).Scan(&rulesCount))
		require.Equal(t, 1, rulesCount)

		before := readRevisions(t)
		deleted, err := db.Exec(`DELETE FROM ONLY kaname.roles WHERE id=$1 AND account_id=$2`, role, accountA)
		require.NoError(t, err)
		n, err := deleted.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, n)
		require.NoError(t, db.QueryRow(`SELECT count(*) FROM ONLY kaname.role_rule_selectors WHERE role_id=$1`,
			role).Scan(&rulesCount))
		require.Zero(t, rulesCount, "the parent deletion cascades to its rule")

		after := readRevisions(t)
		require.NotEqual(t, before.accountA, after.accountA)
		require.Equal(t, before.accountB, after.accountB)
		require.NotEqual(t, before.unrestricted, after.unrestricted)
		checkQueueEmpty(t)
	})

	t.Run("local-binding-delete-with-subject", func(t *testing.T) {
		binding := absBinding{id: "acb0000000000000pc51", person: ownerA}
		absWithSet(t, db, binding)
		require.Equal(t, 1, absSetRows(t, db, binding.id))

		before := readRevisions(t)
		deleted, err := db.Exec(`DELETE FROM ONLY kaname.access_bindings WHERE id=$1 AND resource_type='account' AND resource_id=$2`,
			binding.id, accountA)
		require.NoError(t, err)
		n, err := deleted.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, n)
		require.Zero(t, absSetRows(t, db, binding.id), "the parent deletion cascades to its subject")

		after := readRevisions(t)
		require.NotEqual(t, before.accountA, after.accountA)
		require.Equal(t, before.accountB, after.accountB)
		require.NotEqual(t, before.unrestricted, after.unrestricted)
		checkQueueEmpty(t)
	})
}
