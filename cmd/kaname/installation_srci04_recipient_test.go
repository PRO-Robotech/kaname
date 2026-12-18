// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// seedSRCI04Recipient prepares the same confirmed human target for both public
// cases. The person is an ordinary member of K's tenant.
func seedSRCI04Recipient(t *testing.T, f *installationNativeWorld) string {
	t.Helper()
	require.NotEmpty(t, f.tenantID)
	require.NotEqual(t, f.baseline.SystemID, f.tenantID)
	person := &ceremonyWorld{
		t: t, id: "SRCI04-U3", ctx: f.given.ctx, pool: f.given.pool,
	}
	person.seedPersonWithAccount(f.tenantID)
	id := string(person.user)
	requireSRCI04Recipient(t, f, id)
	return id
}

func requireSRCI04Recipient(t *testing.T, f *installationNativeWorld, id string) {
	t.Helper()
	require.NotEmpty(t, id)
	require.NotEqual(t, string(f.given.user), id)
	requireNativeAuthority(t, f.given, "user", id, 0)
	var confirmed bool
	var bindings int
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT
		EXISTS (SELECT 1 FROM kaname.users u
			JOIN kaname.accounts a ON a.id=u.account_id
			JOIN kaname.memberships m ON m.account_id=a.id AND m.user_id=u.id
			WHERE u.id=$1 AND a.id=$2 AND a.owner_user_id=$3 AND m.state='ACTIVE'
			AND u.invite_status='ACTIVE' AND u.email_verified_at IS NOT NULL)
		AND NOT EXISTS (SELECT 1 FROM kaname.accounts WHERE owner_user_id=$1),
		(SELECT count(*) FROM kaname.access_bindings WHERE subject_type='user' AND subject_id=$1) +
		(SELECT count(*) FROM kaname.access_binding_subjects WHERE subject_type='user' AND subject_id=$1)`,
		id, f.tenantID, string(f.given.user)).Scan(&confirmed, &bindings))
	require.True(t, confirmed, "U3 must be a confirmed non-owner member of K's tenant")
	require.Zero(t, bindings, "U3 starts without access bindings")
}
