// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestOperationTarget_ResolveSevenSourcesAndParents(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	user := lmPeople(t, pool, "oh17p", 1)[0]
	var account string
	require.NoError(t, pool.QueryRow(ctx, "SELECT id FROM kaname.accounts WHERE owner_user_id=$1", string(user)).Scan(&account))
	const project = "prj00000000000000017"
	const sa = "sva00000000000000017"
	const group = "grp00000000000000017"
	const binding = "acb00000000000000017"
	insert := func(s string, args ...any) {
		t.Helper()
		_, err := pool.Exec(ctx, s, args...)
		require.NoError(t, err)
	}
	insert("INSERT INTO kaname.projects (id,account_id,name) VALUES ($1,$2,'test-oh17')", project, account)
	insert("INSERT INTO kaname.service_accounts (id,account_id,name) VALUES ($1,$2,'test-oh17')", sa, account)
	insert("INSERT INTO kaname.groups (id,account_id,name) VALUES ($1,$2,'test-oh17')", group, account)
	role := seedProjectRole(t, ctx, pool, domain.ProjectID(project), "history")
	localRole := seedAccountRole(t, ctx, pool, domain.AccountID(account), "history_local")
	insert(`WITH inserted AS (INSERT INTO kaname.access_bindings (id,subject_type,subject_id,role_id,resource_type,resource_id,scope)
     VALUES ($1,'user',$2,$3,'project',$4,3) RETURNING id,subject_type,subject_id)
     INSERT INTO kaname.access_binding_subjects(binding_id,subject_type,subject_id) SELECT * FROM inserted`, binding, string(user), string(role), project)
	var globalRole string
	require.NoError(t, pool.QueryRow(ctx, "SELECT id FROM kaname.roles WHERE cluster_id=$1 AND live ORDER BY id LIMIT 1", domain.ClusterSingletonID).Scan(&globalRole))
	const lookup = `SELECT generation::text,coalesce(account_id,''),coalesce(account_generation::text,''),
   coalesce(project_id,''),coalesce(project_generation::text,'')
   FROM kaname.operation_live_target($1,$2)`
	var ag, pg string
	generations := map[string]bool{}
	for _, tc := range []struct{ kind, id, account, project string }{
		{"iam.account", account, account, ""},
		{"iam.project", project, account, project},
		{"iam.serviceAccount", sa, account, ""},
		{"iam.group", group, account, ""},
		{"iam.user", string(user), "", ""},
		{"iam.role", string(role), account, project},
		{"iam.role", string(localRole), account, ""},
		{"iam.role", globalRole, "", ""},
		{"iam.accessBinding", binding, account, project},
	} {
		var gen, a, ga, p, gp string
		require.NoError(t, pool.QueryRow(ctx, lookup, tc.kind, tc.id).Scan(&gen, &a, &ga, &p, &gp), tc.kind)
		require.NotEmpty(t, gen)
		require.False(t, generations[gen])
		generations[gen] = true
		if tc.kind == "iam.account" {
			ag = gen
		}
		if tc.kind == "iam.project" {
			pg = gen
		}
		require.Equal(t, tc.account, a, tc.kind)
		require.Equal(t, tc.project, p, tc.kind)
		if tc.account == "" {
			require.Empty(t, ga)
		} else {
			require.Equal(t, ag, ga)
		}
		if tc.project == "" {
			require.Empty(t, gp)
		} else {
			require.Equal(t, pg, gp)
		}
	}
	missing := func(kind, id string) {
		t.Helper()
		var count int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM kaname.operation_live_target($1,$2)", kind, id).Scan(&count))
		require.Zero(t, count)
	}
	missing("iam.unknown", project)
	missing("iam.group", project)
	missing("iam.project", "unknown")
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	// A missing generation must not downgrade a project to an account or a
	// global scope. Simulate an incomplete restore in a rollback-only fixture.
	_, err = tx.Exec(ctx, "DELETE FROM kaname.operation_live_instances WHERE object_type='iam.project' AND object_id=$1", project)
	require.NoError(t, err)
	for _, tc := range []struct{ kind, id string }{{"iam.project", project}, {"iam.role", string(role)}, {"iam.accessBinding", binding}} {
		var count int
		require.NoError(t, tx.QueryRow(ctx, "SELECT count(*) FROM kaname.operation_live_target($1,$2)", tc.kind, tc.id).Scan(&count))
		require.Zero(t, count)
	}
}
