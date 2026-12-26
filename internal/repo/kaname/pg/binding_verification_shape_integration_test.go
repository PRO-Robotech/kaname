// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

const bindingVerificationPrevious = int64(20261227050000)
const bindingVerificationVersion = int64(20261227060000)

type bindingVerificationRevisions struct{ shared, ordinary int64 }

type bindingVerificationReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func bindingVerificationRevisionPair(t *testing.T, ctx context.Context, db bindingVerificationReader) bindingVerificationRevisions {
	t.Helper()
	var v bindingVerificationRevisions
	require.NoError(t, db.QueryRow(ctx, `SELECT e.revision, o.revision
		FROM ONLY kaname.authority_binding_epoch e
		CROSS JOIN ONLY kaname_reconcile.binding_ordinary_root_epoch o
		WHERE e.scope='' AND o.singleton`).Scan(&v.shared, &v.ordinary))
	return v
}

type bindingVerificationHistory struct {
	count int
	image string
}

func bindingVerificationHistoryImage(t *testing.T, ctx context.Context, db bindingVerificationReader) bindingVerificationHistory {
	t.Helper()
	var h bindingVerificationHistory
	require.NoError(t, db.QueryRow(ctx, `SELECT count(*),
		coalesce(md5(jsonb_agg(jsonb_build_array(d.xmin::text,to_jsonb(d)) ORDER BY d.slot)::text),'')
		FROM ONLY kaname_reconcile.binding_verification_delta d`).Scan(&h.count, &h.image))
	return h
}

func TestBindingVerificationWitnessUpdateShape(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	r := writerProtocolRig(t)
	var serverVersion int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::int`).Scan(&serverVersion))
	require.Equal(t, 16, serverVersion/10000)

	one := seedMemberUser(t, r.ctx, r.admin, r.a, "verify-shape-one")
	two := seedMemberUser(t, r.ctx, r.admin, r.a, "verify-shape-two")
	three := seedMemberUser(t, r.ctx, r.admin, r.b, "verify-shape-three")
	var inviter string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM ONLY kaname.accounts WHERE id=$1`, r.a).Scan(&inviter))
	pending := seedInviteRenewalTarget(t, r, "verify-shape-pending@example.invalid", time.Now().Add(time.Hour), inviter, r.a)
	const confirm = `UPDATE ONLY kaname.users SET email_verified_at=statement_timestamp() WHERE id=$1`

	// Keep a committed row in the ring so rollback also demonstrates that
	// an existing witness keeps its complete image.
	before := bindingVerificationRevisionPair(t, r.ctx, r.admin)
	history := bindingVerificationHistoryImage(t, r.ctx, r.admin)
	tag, err := r.admin.Exec(r.ctx, confirm, one)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	marked := bindingVerificationRevisionPair(t, r.ctx, r.admin)
	require.Equal(t, bindingVerificationRevisions{before.shared + 1, before.ordinary + 1}, marked)
	markedHistory := bindingVerificationHistoryImage(t, r.ctx, r.admin)
	require.Equal(t, history.count+1, markedHistory.count)
	var exact int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname_reconcile.binding_verification_delta d
		JOIN ONLY kaname.authority_binding_epoch e ON e.scope='' AND e.generation=d.generation AND e.revision=d.revision
		JOIN ONLY kaname.users u ON u.id=d.user_id AND u.account_id=d.account_id
		WHERE u.id=$1 AND u.account_id=$2 AND isfinite(u.email_verified_at)
		  AND d.event_xid::text::xid=d.xmin AND d.xmin=u.xmin AND d.xmin=e.xmin`, one, r.a).Scan(&exact))
	require.Equal(t, 1, exact)

	for _, tc := range []struct {
		name, setup, query string
		args               []any
		rows, revision     int64
	}{
		{"no rows", "", `UPDATE ONLY kaname.users SET email_verified_at=statement_timestamp() WHERE false`, nil, 0, 0},
		{"no value change", "", `UPDATE ONLY kaname.users SET email_verified_at=email_verified_at WHERE id=$1`, []any{two}, 1, 1},
		{"positive infinity", "", `UPDATE ONLY kaname.users SET email_verified_at='infinity' WHERE id=$1`, []any{two}, 1, 1},
		{"negative infinity", "", `UPDATE ONLY kaname.users SET email_verified_at='-infinity' WHERE id=$1`, []any{two}, 1, 1},
		{"changed address", "", `UPDATE ONLY kaname.users SET email='verification-change@example.invalid',email_verified_at=statement_timestamp() WHERE id=$1`, []any{two}, 1, 1},
		{"reset", "", `UPDATE ONLY kaname.users SET email_verified_at=NULL WHERE id=$1`, []any{one}, 1, 1},
		{"repeated confirmation", "", `UPDATE ONLY kaname.users SET email_verified_at=email_verified_at+interval '1 second' WHERE id=$1`, []any{one}, 1, 1},
		{"extra changed field", "", `UPDATE ONLY kaname.users SET email_verified_at=statement_timestamp(),display_name='Changed' WHERE id=$1`, []any{two}, 1, 1},
		{"changed account", "", `UPDATE ONLY kaname.users SET email_verified_at=statement_timestamp(),account_id=$2 WHERE id=$1`, []any{two, r.b}, 1, 1},
		{"changed status", "", `UPDATE ONLY kaname.users SET email_verified_at=statement_timestamp(),invite_status='BLOCKED' WHERE id=$1`, []any{two}, 1, 1},
		{"old and new blocked", `UPDATE ONLY kaname.users SET invite_status='BLOCKED' WHERE id=$1`, confirm, []any{two}, 1, 1},
		{"invitation activation", "", `UPDATE ONLY kaname.users SET email_verified_at=statement_timestamp(),
			invite_status='ACTIVE',external_id='verify-shape-activated',invite_expires_at=NULL WHERE id=$1`, []any{pending}, 1, 1},
		{"blocked to active", `UPDATE ONLY kaname.users SET invite_status='BLOCKED' WHERE id=$1`, `UPDATE ONLY kaname.users SET email_verified_at=statement_timestamp(),invite_status='ACTIVE' WHERE id=$1`, []any{two}, 1, 1},
		{"two matching rows", "", `UPDATE ONLY kaname.users SET email_verified_at=statement_timestamp() WHERE id IN ($1,$2)`, []any{two, three}, 2, 1},
		{"only one of two rows changes", "", `UPDATE ONLY kaname.users SET email_verified_at=CASE WHEN id=$1 THEN statement_timestamp() ELSE email_verified_at END WHERE id IN ($1,$2)`, []any{two, three}, 2, 1},
		{"deleted row", "", `DELETE FROM ONLY kaname.users WHERE id=$1`, []any{three}, 1, 1},
		{"future column", `ALTER TABLE ONLY kaname.users ADD COLUMN binding_verification_probe text`, `UPDATE ONLY kaname.users SET email_verified_at=statement_timestamp(),binding_verification_probe='changed' WHERE id=$1`, []any{two}, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := r.admin.Begin(r.ctx)
			require.NoError(t, err)
			lifecycleRollback(t, tx)
			if tc.setup != "" {
				var args []any
				if tc.name != "future column" {
					args = tc.args
				}
				_, err = tx.Exec(r.ctx, tc.setup, args...)
				require.NoError(t, err)
			}
			start := bindingVerificationRevisionPair(t, r.ctx, tx)
			require.Equal(t, markedHistory, bindingVerificationHistoryImage(t, r.ctx, tx), "fixture setup")
			tag, err := tx.Exec(r.ctx, tc.query, tc.args...)
			require.NoError(t, err)
			require.Equal(t, tc.rows, tag.RowsAffected())
			actual := bindingVerificationRevisionPair(t, r.ctx, tx)
			require.Equal(t, bindingVerificationRevisions{start.shared + tc.revision, start.ordinary + tc.revision}, actual)
			require.Equal(t, markedHistory, bindingVerificationHistoryImage(t, r.ctx, tx))
			require.NoError(t, tx.Rollback(r.ctx))
			require.Equal(t, marked, bindingVerificationRevisionPair(t, r.ctx, r.admin))
			require.Equal(t, markedHistory, bindingVerificationHistoryImage(t, r.ctx, r.admin))
			t.Logf("touched rows=%d, shared increase=%d, ordinary increase=%d, witnesses added=0", tc.rows, actual.shared-start.shared, actual.ordinary-start.ordinary)
		})
	}

	t.Run("rollback exact confirmation", func(t *testing.T) {
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, tx)
		tag, err := tx.Exec(r.ctx, `UPDATE ONLY kaname.users SET email=email,email_verified_at=statement_timestamp() WHERE id=$1`, two)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		require.Equal(t, bindingVerificationRevisions{marked.shared + 1, marked.ordinary + 1}, bindingVerificationRevisionPair(t, r.ctx, tx))
		require.Equal(t, markedHistory.count+1, bindingVerificationHistoryImage(t, r.ctx, tx).count)
		require.Equal(t, marked, bindingVerificationRevisionPair(t, r.ctx, r.admin), "uncommitted revisions must not be visible")
		require.Equal(t, markedHistory, bindingVerificationHistoryImage(t, r.ctx, r.admin), "uncommitted evidence must not be visible")
		require.NoError(t, tx.Rollback(r.ctx))
		require.Equal(t, marked, bindingVerificationRevisionPair(t, r.ctx, r.admin))
		require.Equal(t, markedHistory, bindingVerificationHistoryImage(t, r.ctx, r.admin))
		var markAbsent bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT email_verified_at IS NULL FROM ONLY kaname.users WHERE id=$1`, two).Scan(&markAbsent))
		require.True(t, markAbsent)
		t.Log("uncommitted shared increase=1, ordinary increase=1, witnesses added=1; after rollback all increases=0")
	})

	t.Run("insert already verified", func(t *testing.T) {
		start := bindingVerificationRevisionPair(t, r.ctx, r.admin)
		history := bindingVerificationHistoryImage(t, r.ctx, r.admin)
		user, _ := kac127SeedUserAndAccount(t, r.ctx, r.admin, "vfins")
		var verified bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT isfinite(email_verified_at) FROM ONLY kaname.users WHERE id=$1`, user).Scan(&verified))
		require.True(t, verified)
		end := bindingVerificationRevisionPair(t, r.ctx, r.admin)
		require.Greater(t, end.shared, start.shared)
		require.Greater(t, end.ordinary, start.ordinary)
		require.Equal(t, history, bindingVerificationHistoryImage(t, r.ctx, r.admin))
		t.Logf("inserted verified rows=1, shared increase=%d, ordinary increase=%d, witnesses added=0", end.shared-start.shared, end.ordinary-start.ordinary)
	})
}
