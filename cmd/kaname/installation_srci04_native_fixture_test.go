// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

// This checks the native Given for SRCI-04. It does not execute the Newman case.
func TestSRCI04NativeRestoredOperatorFixture(t *testing.T) {
	if os.Getenv("KANAME_SRCI04_NATIVE_ACCEPTANCE") != "1" {
		t.Skip("NOT_EXECUTED: requires an isolated native acceptance job and frozen KANAME_RID_* artifacts")
	}
	t.Run("RestoredThroughFULL", func(t *testing.T) {
		newSRCI04RestoredFullFixture(t, false)
	})
}

func newSRCI04RestoredFullFixture(t *testing.T, seedRecipient bool) *installationNativeWorld {
	t.Helper()
	f := newInstallationNativeWorldConfigured(t, 7200, "", false, true, nativeWorldOptions{
		restoreOperator:     true,
		srci04SeedRecipient: seedRecipient,
	})
	require.NotNil(t, f.protectedAuthority)
	userID := string(f.given.user)
	restoredGrant := func() string {
		t.Helper()
		var id, grantedBy string
		require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT id, granted_by
			FROM kaname.cluster_admin_grants
			WHERE cluster_id=$1 AND subject_type='user' AND subject_id=$2`, domain.ClusterSingletonID, userID).Scan(&id, &grantedBy))
		require.NotEmpty(t, id)
		require.Equal(t, "restore", grantedBy)
		requireNativeAuthority(t, f.given, "user", userID, 1)
		return id
	}

	before := restoredGrant()
	// renewOperator uses the same server-side session and checks the signed
	// human identity and ACR 2 through the real TLS listeners in each phase.
	require.Equal(t, userID, f.operator.UserID())
	f.protectedAuthority.promoteStockFull(t, f)
	requireSRCI04RestorationRole(t, f.given)
	require.Equal(t, userID, f.operator.UserID())
	require.Equal(t, before, restoredGrant(), "FULL preserves the restored grant")
	if seedRecipient {
		t.Log("SRCI04_PUBLIC_PROGRESS full-restored")
	}
	return f
}

func requireSRCI04RestorationRole(t *testing.T, w *ceremonyWorld) {
	t.Helper()
	// Independently identify the migrated role; the recovery grant is a
	// separate cluster_admin_grants record without a role_id column.
	var id, name string
	var system, live bool
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT id, name, is_system, live
		FROM kaname.roles WHERE id=$1`, domain.ClusterAdminRoleID).Scan(&id, &name, &system, &live))
	require.Equal(t, domain.ClusterAdminRoleID, id)
	require.Equal(t, "admin", name)
	require.True(t, system)
	require.True(t, live)
}
