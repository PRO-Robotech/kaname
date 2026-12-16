// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// seedSRCI04Recipient prepares the same confirmed human target for both public
// cases. The person owns a separate account and needs no session or credentials.
func seedSRCI04Recipient(t *testing.T, f *installationNativeWorld) string {
	t.Helper()
	person := &ceremonyWorld{
		t: t, id: "SRCI04-U3", ctx: f.given.ctx, pool: f.given.pool,
	}
	person.seedPerson()
	person.markPerson()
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
		EXISTS (SELECT 1 FROM kaname.users
			WHERE id=$1 AND invite_status='ACTIVE' AND email_verified_at IS NOT NULL),
		(SELECT count(*) FROM kaname.access_bindings WHERE subject_type='user' AND subject_id=$1) +
		(SELECT count(*) FROM kaname.access_binding_subjects WHERE subject_type='user' AND subject_id=$1)`,
		id).Scan(&confirmed, &bindings))
	require.True(t, confirmed, "U3 must be an ordinary confirmed person")
	require.Zero(t, bindings, "U3 starts without access bindings")
}
