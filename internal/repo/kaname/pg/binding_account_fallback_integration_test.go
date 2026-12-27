// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

func testBindingCertificateFallback(t *testing.T, r protocolRig, phase string, previous map[string]certificateCost) {
	t.Helper()
	base := context.WithoutCancel(r.ctx)
	for _, name := range []string{"retired", "empty", "retained_group"} {
		t.Run(name, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, r, base)
			if name == "retained_group" {
				// The preceding multi-coordinate probe seeded one group in B.
				r.a, r.b = r.b, r.a
			}
			user := seedMemberUser(t, r.ctx, r.admin, r.a, "cert-fallback-"+phase+"-"+name)
			_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, user)
			require.NoError(t, err)
			requireCertificateAccountAccess(t, r, user, false)

			var binding domain.AccessBindingID
			var role domain.RoleID
			var group, groupFP string
			switch name {
			case "retired":
				binding, role = seedRetiredBindingCertificateRole(t, r, phase, user)
			case "empty":
				role = seedAccountRulesRole(t, r.ctx, r.admin, lifecycleOwner(r), domain.AccountID(r.a), "cert_fallback_empty_"+phase, nil)
				binding = insertThinBindingScope(t, r.ctx, lifecycleOwner(r), domain.UserID(user), role, "account", r.a, domain.ScopeAccount)
			case "retained_group":
				binding, role, group, groupFP = seedRetainedBindingCertificateGroup(t, r, phase, user)
			}

			r = bindingFunctionalRequestRig(t, r, base)
			var live, active bool
			var rules, selectors int
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT r.live,b.status='ACTIVE',jsonb_array_length(r.rules),
				(SELECT count(*) FROM kaname.role_rule_selectors s WHERE s.role_id=r.id)
				FROM kaname.access_bindings b JOIN kaname.roles r ON r.id=b.role_id
				WHERE b.id=$1 AND r.id=$2`, binding, role).Scan(&live, &active, &rules, &selectors))
			require.True(t, active)
			require.Equal(t, name != "retired", live)
			require.Zero(t, selectors)
			if live {
				require.Zero(t, rules)
			} else {
				require.Equal(t, 1, rules, "retirement preserves the authored rules")
			}
			if group == "" {
				requireBindingCertificateFallbackEmpty(t, r, binding)
			}

			input, cost := sweepBindingCertificate(t, r, binding)
			if group == "" {
				require.Empty(t, input.Coordinates)
			} else {
				require.Len(t, input.Coordinates, 1)
				c := input.Coordinates[0]
				require.Equal(t, "iam.group", c.Type)
				require.Equal(t, group, c.ID)
				require.Empty(t, c.Desired)
				requireBindingCertificateGroupWithdrawal(t, binding, user, group, groupFP, c.Commands)
			}

			if group == "" {
				require.Zero(t, cost.calls)
			}
			if phase == "previous" {
				previous[name] = cost
			} else {
				baseline, ok := previous[name]
				require.True(t, ok, "the predecessor capture must succeed")
				require.Equal(t, baseline, cost)
			}
			requireBindingCertificateFallbackEmpty(t, r, binding)
			requireCertificateAccountAccess(t, r, user, false)
			if group != "" {
				allowed, err := (delegationNativeDoor{r: r}).Check(r.ctx, "user:"+user, "v_get", "iam_group:"+group)
				require.NoError(t, err)
				require.False(t, allowed)
			}
		})
	}
}

func seedRetiredBindingCertificateRole(t *testing.T, r protocolRig, phase, user string) (domain.AccessBindingID, domain.RoleID) {
	t.Helper()
	const module = "iam"
	name := domain.RoleName("iam.cert_fallback_" + phase)
	rules := domain.Rules{{Module: module, Resources: []string{"account"}, Verbs: []string{"get"}}}
	projection, err := rolePolicyCatalog(t, r).Facts().ProjectGrantRules(rules, domain.PolicyOfRole(true, module))
	require.NoError(t, err)
	owner := lifecycleOwner(r)
	w, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(context.WithoutCancel(r.ctx)) }()
	role, created, err := w.RolesW().UpsertSystemRole(r.ctx, domain.Role{
		ID: domain.SystemRoleID(name), Name: name, ClusterID: domain.ClusterSingletonID,
		OwnerModule: module, Rules: rules, Permissions: projection.Permissions,
	})
	require.NoError(t, err)
	require.True(t, created)
	require.NoError(t, w.RolesW().ReplaceRuleSelectors(r.ctx, role.ID, projection.Selectors))
	require.NoError(t, w.RolesW().ReplaceRoleVerbs(r.ctx, role.ID, projection.Verbs))
	require.NoError(t, w.Commit(r.ctx))

	binding := insertThinBindingScope(t, r.ctx, owner, domain.UserID(user), role.ID, "account", r.a, domain.ScopeAccount)
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, binding))
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, binding, "user:"+user, "v_get", "account:"+r.a))
	requireCertificateAccountAccess(t, r, user, true)

	// The retirement writer withdraws member tuples and deletes members before
	// flipping live. The live-role FK forbids carrying those members past it.
	retire, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = retire.Rollback(context.WithoutCancel(r.ctx)) }()
	removed, err := retire.RolesW().RetireRole(r.ctx, role.ID, module, "certificate fallback", user)
	require.NoError(t, err)
	require.True(t, removed.Marked)
	require.Positive(t, removed.RemovedTargetMembers)
	require.NoError(t, retire.Commit(r.ctx))
	requireBindingCertificateFallbackEmpty(t, r, binding)
	requireCertificateAccountAccess(t, r, user, false)
	return binding, role.ID
}

func seedRetainedBindingCertificateGroup(t *testing.T, r protocolRig, phase, user string) (domain.AccessBindingID, domain.RoleID, string, string) {
	t.Helper()
	var groups []string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT array_agg(id) FROM kaname.groups WHERE account_id=$1`, r.a).Scan(&groups))
	require.Len(t, groups, 1)
	group := groups[0]
	rule := domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}
	binding := groupLifecycleBinding(t, r, r.a, user, "cert_fallback_retained_"+phase, rule)
	var role domain.RoleID
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT role_id FROM kaname.access_bindings WHERE id=$1`, binding).Scan(&role))
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, binding))
	allowed, err := (delegationNativeDoor{r: r}).Check(r.ctx, "user:"+user, "v_get", "iam_group:"+group)
	require.NoError(t, err)
	require.True(t, allowed)

	// Commit the empty role and its projections. The next staged sweep owns
	// the removal of the previously materialized member and its ledger entries.
	w, err := lifecycleOwner(r).Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(context.WithoutCancel(r.ctx)) }()
	_, err = w.RolesW().Update(r.ctx, domain.Role{ID: role}, []string{"rules"})
	require.NoError(t, err)
	require.NoError(t, w.RolesW().ReplaceRuleSelectors(r.ctx, role, nil))
	require.NoError(t, w.RolesW().ReplaceRoleVerbs(r.ctx, role, nil))
	require.NoError(t, w.Commit(r.ctx))

	var memberCount, ledgerCount int
	var savedMembers, savedRelations []string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*),array_agg(rule_fp) FILTER
		(WHERE object_type='iam.group' AND object_id=$2 AND role_id=$3 AND verification_status='ACTIVE')
		FROM kaname.access_binding_target_members WHERE binding_id=$1`, binding, group, role).Scan(&memberCount, &savedMembers))
	require.Equal(t, 1, memberCount)
	require.Equal(t, []string{rule.Fingerprint()}, savedMembers)
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*),array_agg(relation) FILTER
		(WHERE member_object_type='iam.group' AND member_object_id=$2 AND fga_user=$3 AND object=$4)
		FROM kaname.access_binding_emitted_tuples WHERE binding_id=$1`, binding, group, "user:"+user, "iam_group:"+group).Scan(&ledgerCount, &savedRelations))
	require.Equal(t, 2, ledgerCount)
	require.ElementsMatch(t, []string{"v_get", "viewer"}, savedRelations)
	return binding, role, group, rule.Fingerprint()
}

func requireBindingCertificateGroupWithdrawal(t *testing.T, binding domain.AccessBindingID, user, group, fp string, commands []reconcile.BindingCommand) {
	t.Helper()
	member := reconcile.MemberCoord{ObjectType: "iam.group", ObjectID: group}
	tuples := []domain.MembershipTuple{
		{User: "user:" + user, Relation: "v_get", Object: "iam_group:" + group},
		{User: "user:" + user, Relation: "viewer", Object: "iam_group:" + group},
	}
	require.Len(t, commands, 3)
	require.Equal(t, []string{"forget", "member_delete", "delete"}, []string{commands[0].Kind, commands[1].Kind, commands[2].Kind})
	require.Equal(t, binding, commands[0].Binding)
	require.ElementsMatch(t, []reconcile.LedgerRow{{Member: member, Tuple: tuples[0]}, {Member: member, Tuple: tuples[1]}}, commands[0].Rows)
	require.Equal(t, binding, commands[1].Binding)
	require.Equal(t, member, commands[1].Member)
	require.Equal(t, fp, commands[1].RuleFP)
	require.ElementsMatch(t, tuples, commands[2].Tuples)
}

func requireBindingCertificateFallbackEmpty(t *testing.T, r protocolRig, binding domain.AccessBindingID) {
	t.Helper()
	var members, ledger int
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM kaname.access_binding_target_members WHERE binding_id=$1),
		(SELECT count(*) FROM kaname.access_binding_emitted_tuples WHERE binding_id=$1)`, binding).Scan(&members, &ledger))
	require.Zero(t, members)
	require.Zero(t, ledger)
}
