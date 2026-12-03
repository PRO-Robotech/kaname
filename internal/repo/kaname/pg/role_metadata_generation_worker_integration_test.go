// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestResourceObjectWorkerRetiresNativeRoleGeneration(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	project := string(seedMetadataActualProject(t, r, "role-generation-project").ID)

	seedRole := func(t *testing.T, name, account, project string) string {
		t.Helper()
		w, err := lifecycleOwner(r).Writer(r.ctx)
		require.NoError(t, err)
		defer policyFixtureRollback(w)
		role, err := w.RolesW().Insert(r.ctx, domain.Role{
			ID: domain.RoleID(ids.NewID(domain.PrefixRole)), Name: domain.RoleName("role_generation_" + name),
			AccountID: domain.AccountID(account), ProjectID: domain.ProjectID(project),
			Rules: domain.Rules{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}},
		})
		require.NoError(t, err)
		require.NoError(t, w.Commit(r.ctx))
		return string(role.ID)
	}
	seedDirtyRoot := func(t *testing.T, rootType, rootID, labels, model, outputID string) {
		t.Helper()
		_, err := r.admin.Exec(r.ctx, `WITH root AS (
			INSERT INTO kaname.authority_access_label_dirty_root(root_type,root_id,generation,new_labels)
			VALUES ($1,$2,gen_random_uuid(),$3::jsonb) RETURNING root_type,root_id,generation
		) INSERT INTO kaname.authority_access_label_dirty_fact(root_type,root_id,generation,object_type,object_id,relation,subject)
			SELECT root_type,root_id,generation,$4,$5,'viewer','user:role-generation-worker' FROM root`, rootType, rootID, labels, model, outputID)
		require.NoError(t, err)
	}
	seedGeneration := func(t *testing.T, roleID, labels, model, outputID string) {
		t.Helper()
		seedDirtyRoot(t, "iam.role", roleID, labels, model, outputID)
	}
	requirePending := func(t *testing.T, id string, want bool) {
		t.Helper()
		tx, err := r.runtime.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(r.ctx) }()
		var pending bool
		require.NoError(t, tx.QueryRow(r.ctx, `SELECT pending FROM kaname.authority_resource_reconcile_pending_v1('iam_role',$1,2,2)`, id).Scan(&pending))
		require.Equal(t, want, pending)
	}

	cases := []struct {
		name    string
		id      string
		deleted bool
	}{
		{name: "account", id: seedRole(t, "account", r.a, "")},
		{name: "project", id: seedRole(t, "project", "", project)},
		{name: "deleted", id: seedRole(t, "deleted", r.a, ""), deleted: true},
	}
	for _, tc := range cases {
		seedGeneration(t, tc.id, `{}`, "iam_role", tc.id)
		if tc.deleted {
			w, err := lifecycleOwner(r).Writer(r.ctx)
			require.NoError(t, err)
			defer policyFixtureRollback(w)
			require.NoError(t, w.RolesW().Delete(r.ctx, domain.RoleID(tc.id)))
			require.NoError(t, w.Commit(r.ctx))
		}
	}
	retired := seedRole(t, "secondary", r.b, "")
	groupID := ids.NewID(domain.PrefixGroup)
	seedGeneration(t, retired, `{}`, "iam_group", groupID)
	changed := seedRole(t, "changed", r.b, "")
	seedGeneration(t, changed, `{"team":"different"}`, "iam_role", changed)

	userOnly := seedMemberUser(t, r.ctx, r.admin, r.a, "generation-user-only")
	userWithMembership := seedMemberUser(t, r.ctx, r.admin, r.a, "generation-user-membership")
	userWithoutMembership := seedMemberUser(t, r.ctx, r.admin, r.a, "generation-user-no-membership")
	tag, err := r.admin.Exec(r.ctx, `DELETE FROM ONLY kaname.memberships WHERE user_id=$1`, userWithoutMembership)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	var memberships int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.memberships WHERE user_id=$1`,
		userWithMembership).Scan(&memberships))
	require.Equal(t, 1, memberships)
	userOverlap := []struct {
		name string
		id   string
		role string
	}{
		{"User with membership", userWithMembership, seedRole(t, "user_membership", r.b, "")},
		{"User without membership", userWithoutMembership, seedRole(t, "user_no_membership", r.b, "")},
	}
	seedDirtyRoot(t, "iam.user", userOnly, "{}", "iam_user", userOnly)
	for _, tc := range userOverlap {
		seedDirtyRoot(t, "iam.user", tc.id, "{}", "iam_user", tc.id)
		seedGeneration(t, tc.role, "{}", "iam_user", tc.id)
	}
	recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "generation-binding-recipient")
	bindingRule := domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}
	cleanBinding := scopedGroupLifecycleBinding(t, r, domain.ScopeAnchor{Type: "account", ID: r.a}, recipient,
		"generation_clean_binding", bindingRule)
	cleanClusterBinding := scopedGroupLifecycleBinding(t, r, domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID},
		recipient, "generation_clean_cluster_binding", bindingRule)
	dirtyBinding := scopedGroupLifecycleBinding(t, r, domain.ScopeAnchor{Type: "project", ID: project}, recipient,
		"generation_dirty_binding", bindingRule)
	seedDirtyRoot(t, "iam.accessBinding", string(dirtyBinding), "{}", "iam_access_binding", string(dirtyBinding))

	// Install the signed runner after preparing the physical Role fixtures.
	// Its transaction guards apply to every tested reconciliation.
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	runner, err := kanamepg.NewResourceDecisionRunner(r.ctx, r.repo, r.bundle, authzguard.NewRelationWriteGate(delegationNativeDoor{r}))
	require.NoError(t, err)
	engine, err := runner.NewObjectReconciler(slog.Default())
	require.NoError(t, err)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requirePending(t, tc.id, true)
			resourcePublicRequireNoError(t, engine.ReconcileObject(r.ctx, "iam.role", tc.id))
			requirePending(t, tc.id, false)
			resourcePublicRequireNoError(t, engine.ReconcileObject(r.ctx, "iam.role", tc.id))
		})
	}
	t.Run("changed map holds the generation", func(t *testing.T) {
		err := engine.ReconcileObject(r.ctx, "iam.role", changed)
		require.Error(t, err)
		require.Contains(t, resourcePublicErrorDetails(err), "role generation held row or labels differ")
		requirePending(t, changed, true)
	})
	t.Run("absent secondary group", func(t *testing.T) {
		requirePending(t, retired, true)
		resourcePublicRequireNoError(t, engine.ReconcileObject(r.ctx, "iam.group", groupID))
		requirePending(t, retired, false)
	})
	pendingRoot := func(t *testing.T, typ, id string, want bool) {
		t.Helper()
		var pending bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root
			WHERE root_type=$1 AND root_id=$2)`, typ, id).Scan(&pending))
		require.Equal(t, want, pending)
	}
	t.Run("User only preserves ordinary route", func(t *testing.T) {
		_, handled, err := runner.RunPendingRoleOrBindingGeneration(r.ctx, "iam.user", userOnly)
		resourcePublicRequireNoError(t, err)
		require.False(t, handled)
		pendingRoot(t, "iam.user", userOnly, true)
	})
	for _, tc := range userOverlap {
		t.Run(tc.name, func(t *testing.T) {
			pendingRoot(t, "iam.user", tc.id, true)
			pendingRoot(t, "iam.role", tc.role, true)
			_, handled, err := runner.RunPendingRoleOrBindingGeneration(r.ctx, "iam.user", tc.id)
			resourcePublicRequireNoError(t, err)
			require.True(t, handled)
			pendingRoot(t, "iam.user", tc.id, false)
			pendingRoot(t, "iam.role", tc.role, false)
		})
	}
	t.Run("clean cluster AccessBinding is global without carriers", func(t *testing.T) {
		resourcePublicRequireNoError(t, engine.ReconcileObject(r.ctx, "iam.accessBinding", string(cleanClusterBinding)))
	})
	t.Run("direct AccessBinding generation", func(t *testing.T) {
		_, handled, err := runner.RunPendingRoleOrBindingGeneration(r.ctx, "iam.accessBinding", string(cleanBinding))
		resourcePublicRequireNoError(t, err)
		require.False(t, handled)

		pendingRoot(t, "iam.accessBinding", string(dirtyBinding), true)
		_, handled, err = runner.RunPendingRoleOrBindingGeneration(r.ctx, "iam.accessBinding", string(dirtyBinding))
		resourcePublicRequireNoError(t, err)
		require.True(t, handled)
		pendingRoot(t, "iam.accessBinding", string(dirtyBinding), false)
	})
	authorityWaitReleased(t, r.runtime)
}
