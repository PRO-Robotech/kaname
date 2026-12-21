// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package moduleroles_test

import (
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleroles"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/stretchr/testify/require"
)

func TestRoleExportOrdinaryOperationLists(t *testing.T) {
	reg, err := seed.LoadPermissionRegistry(t.Context(), nil)
	require.NoError(t, err)
	rows := reg.All()
	got, err := moduleroles.RoleCatalogEntries(rows)
	require.NoError(t, err)
	require.Len(t, got, len(rows))
	require.Equal(t, reg.All(), rows)
	expected := map[string]string{
		"Account": "account", "Project": "project", "AccessBinding": "iam_access_binding",
		"ServiceAccount": "iam_service_account", "Role": "iam_role", "User": "iam_user", "Group": "iam_group",
	}
	for i, row := range rows {
		name := strings.TrimSuffix(strings.TrimPrefix(row.FQN, "kaname.cloud.iam.v1."), "Service/ListOperations")
		require.Equal(t, row.FQN, got[i].FQN)
		typ, ok := expected[name]
		if !ok {
			require.Equal(t, row.RequiredRelation, got[i].RequiredRelation)
			require.Equal(t, row.ScopeExtractor.ObjectType, got[i].ScopeObjectType)
			continue
		}
		delete(expected, name)
		require.Equal(t, "v_list", got[i].RequiredRelation)
		require.Equal(t, typ, got[i].ScopeObjectType)
		require.True(t, row.ScopeFiltered)
		require.Empty(t, row.RequiredRelation)
		reject := func(broken []seed.PermissionEntry) {
			t.Helper()
			out, err := moduleroles.RoleCatalogEntries(broken)
			require.Error(t, err, row.FQN)
			require.Nil(t, out)
		}
		reject(append(reg.All(), row))
		reject(append(rows[:i:i], rows[i+1:]...))
		for _, change := range []func(*seed.PermissionEntry){
			func(r *seed.PermissionEntry) { r.ScopeFiltered = false },
			func(r *seed.PermissionEntry) { r.RequiredACRMin = "0" },
			func(r *seed.PermissionEntry) { r.RequiredRelation = "v_list" },
			func(r *seed.PermissionEntry) { r.ExemptReason = "HANDLER_DECIDES" },
			func(r *seed.PermissionEntry) { r.ScopeExtractor.FromRequestField = "different_id" },
			func(r *seed.PermissionEntry) { r.ScopeExtractor.ObjectType = "other" },
		} {
			altered := reg.All()
			change(&altered[i])
			reject(altered)
		}
	}
	require.Empty(t, expected)
}
