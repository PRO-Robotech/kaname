// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"testing"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// Replacing the enrolled login must revoke access for the old one.
// The seat sees only the active IDs, never the state table or its revision.
func TestAccountSuspensionOperatorSeatPrivileges(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r := writerProtocolRig(t)
	first, old, _ := roleActorFiniteLogin(t, r)
	checkGrant := func(name string, want bool) {
		t.Helper()
		var projection, write, raw bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
  has_table_privilege($1::name,'kaname.active_account_ids','SELECT'),
  has_table_privilege($1::name,'kaname.active_account_ids','UPDATE,INSERT,DELETE,TRUNCATE,TRIGGER'),
  has_table_privilege($1::name,'kaname.authority_account_access_state','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')`, name).Scan(&projection, &write, &raw))
		require.Equal(t, want, projection)
		require.False(t, write)
		require.False(t, raw)
	}
	checkGrant(old, true)
	var n int
	require.NoError(t, first.QueryRow(r.ctx, "SELECT count(*) FROM kaname.active_account_ids WHERE account_id IN ($1,$2)", r.a, r.b).Scan(&n))
	require.Equal(t, 2, n)
	second, next, _ := roleActorFiniteLogin(t, r)
	checkGrant(old, false)
	checkGrant(next, true)
	require.ErrorContains(t, first.QueryRow(r.ctx, "SELECT count(*) FROM kaname.active_account_ids").Scan(&n), "42501")
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(r.ctx) }()
	in := r.intent(r.a)
	in.Kind = kaname.AuthorityResource
	r.enter(t, tx, in, "participant")
	tag, err := tx.Exec(r.ctx, "UPDATE kaname.authority_account_access_state SET suspended=true,revision=1 WHERE account_id=$1", r.a)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, tx.Commit(r.ctx))
	var seenA, seenB bool
	require.NoError(t, second.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM kaname.active_account_ids WHERE account_id=$1),
 EXISTS(SELECT FROM kaname.active_account_ids WHERE account_id=$2)`, r.a, r.b).Scan(&seenA, &seenB))
	require.False(t, seenA)
	require.True(t, seenB)
	require.ErrorContains(t, second.QueryRow(r.ctx, "SELECT count(*) FROM kaname.authority_account_access_state").Scan(&n), "42501")
	_, err = r.admin.Exec(r.ctx, "REVOKE SELECT ON TABLE kaname.active_account_ids FROM "+pgx.Identifier{next}.Sanitize())
	require.NoError(t, err)
	checkGrant(next, false)
}

func verifySuspensionReaderSetup(t *testing.T, r protocolRig, name string, open func() error) {
	t.Helper()
	role := pgx.Identifier{name}.Sanitize()
	// Run the same production checks after enrollment, loss and restoration.
	require.NoError(t, open())
	_, err := r.admin.Exec(r.ctx, "REVOKE SELECT ON TABLE kaname.active_account_ids FROM "+role)
	require.NoError(t, err)
	absent := open()
	_, err = r.admin.Exec(r.ctx, "GRANT SELECT ON TABLE kaname.active_account_ids TO "+role)
	require.NoError(t, err)
	require.ErrorIs(t, absent, kaname.ErrSemanticIdentityUnavailable)
	require.NoError(t, open())
}
