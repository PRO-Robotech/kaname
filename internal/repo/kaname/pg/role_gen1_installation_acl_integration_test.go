// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestRoleGen1InstallationProbeAcceptsPostgresDefaultACL(t *testing.T) {
	ctx, admin, repo := authorityTestDB(t)
	const probe = "kaname.authority_role_gen1_installation_required_v1()"

	_, err := admin.Exec(ctx, `INSERT INTO kaname.authority_role_gen1_installation(singleton) VALUES (true)`)
	require.NoError(t, err)
	required, err := repo.RoleGen1MutationRequired(ctx)
	require.NoError(t, err)
	require.True(t, required)

	// Recreate the exact function with the implicit default ACL a restore can leave.
	var definition string
	require.NoError(t, admin.QueryRow(ctx, `SELECT pg_catalog.pg_get_functiondef($1::text::regprocedure)`, probe).Scan(&definition))
	_, err = admin.Exec(ctx, "DROP FUNCTION "+probe+";\n"+definition)
	require.NoError(t, err)
	var implicitACL bool
	require.NoError(t, admin.QueryRow(ctx, `SELECT proacl IS NULL FROM pg_catalog.pg_proc
		WHERE oid=$1::text::regprocedure`, probe).Scan(&implicitACL))
	require.True(t, implicitACL)

	required, err = repo.RoleGen1MutationRequired(ctx)
	require.NoError(t, err)
	require.True(t, required)

	_, err = admin.Exec(ctx, "GRANT EXECUTE ON FUNCTION "+probe+" TO pg_read_all_data")
	require.NoError(t, err)
	required, err = repo.RoleGen1MutationRequired(ctx)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.False(t, required)

	_, err = admin.Exec(ctx, "REVOKE EXECUTE ON FUNCTION "+probe+" FROM pg_read_all_data, PUBLIC")
	require.NoError(t, err)
	required, err = repo.RoleGen1MutationRequired(ctx)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.False(t, required)
}
