// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/stretchr/testify/require"
)

func TestMembershipProfileRoleDowngradeBeyondOldEvidenceLimit(t *testing.T) {
	w := delegationUCFixture(t)
	r := w.r
	const count = 258
	target := domain.UserID(seedMemberUser(t, r.ctx, r.admin, r.a, "profile-fanout-target"))
	other := domain.UserID(seedMemberUser(t, r.ctx, r.admin, r.a, "profile-fanout-other"))
	memberA := seedMembershipRow(t, r.ctx, r.admin, target, domain.AccountID(r.a), "ACTIVE", domain.UserID(w.owner), time.Now())
	otherA := seedMembershipRow(t, r.ctx, r.admin, other, domain.AccountID(r.a), "ACTIVE", domain.UserID(w.owner), time.Now())
	memberB := seedMembershipRow(t, r.ctx, r.admin, target, domain.AccountID(r.b), "ACTIVE", domain.UserID(w.owner), time.Now())
	objects := []string{string(memberA), string(memberB), string(otherA), string(memberA), string(memberB)}

	groups := make([]string, count)
	bindings := make([]domain.AccessBindingID, count)
	for i := range groups {
		groups[i] = fmt.Sprintf("grp%017d", i+1)
		bindings[i] = domain.AccessBindingID(ids.NewID("acb"))
	}
	seedStart := time.Now()
	tag, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.groups(id,account_id,name)
 SELECT id,$2,id FROM unnest($1::text[]) AS g(id)`, groups, r.a)
	require.NoError(t, err)
	require.EqualValues(t, count, tag.RowsAffected())
	tag, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.group_members(group_id,member_type,member_id)
 SELECT id,'user',$2 FROM unnest($1::text[]) AS g(id)`, groups, w.member)
	require.NoError(t, err)
	require.EqualValues(t, count, tag.RowsAffected())
	writer, err := lifecycleOwner(r).Writer(r.ctx)
	require.NoError(t, err)
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 5*time.Second)
		defer cancel()
		_ = writer.Rollback(ctx)
	}()
	for i, group := range groups {
		recipient := domain.Subject{Type: domain.SubjectTypeGroup, ID: domain.SubjectID(group)}
		binding := administrativeHolderBinding(w, bindings[i], recipient)
		if i == count-1 {
			binding.RoleID = domain.SystemAdminRoleID
		}
		_, err = bindingset.Insert(r.ctx, writer.AccessBindingsW(), binding)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Commit(r.ctx))
	reconcileStart := time.Now()
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, w.source), slog.Default(), w.source)
	require.NoError(t, engine.ReconcileObject(r.ctx, "iam.account", r.a))
	t.Logf("seeded %d distinct holders in %s, reconciled account once in %s", count, reconcileStart.Sub(seedStart), time.Since(reconcileStart))

	batch := relverdict.NewAsker(r.runtime)
	check := func(stage string, want []bool) {
		t.Helper()
		started := time.Now()
		point, err := w.door.Check(r.ctx, "user:"+w.member, "profile_reader", "membership:"+objects[0])
		require.NoError(t, err, "%s point verdict", stage)
		require.Equal(t, want[0], point, stage)
		pointDuration := time.Since(started)
		started = time.Now()
		got, err := batch.AllowedMany(r.ctx, "user:"+w.member, "membership", objects, "profile_reader", nil)
		require.NoError(t, err, "%s batch verdict", stage)
		require.Equal(t, want, got, stage)
		t.Logf("%s point=%s batch(%d positions)=%s", stage, pointDuration, len(objects), time.Since(started))
	}
	check("original account role", []bool{true, false, true, true, false})

	// Commit authored rules while keeping both stale native facts and their
	// bindings and producer ledger. Each old holder is still an active group
	// binding and is inspected against the changed role on the read path.
	rules, err := domain.EncodeRules(domain.Rules{{Module: "iam", Resources: []string{"account"}, Verbs: []string{"delete"}}})
	require.NoError(t, err)
	tag, err = r.admin.Exec(r.ctx, `UPDATE kaname.roles SET rules=$2,permissions='[]' WHERE id=$1 OR id=$3`,
		domain.ClusterAdminRoleID, rules, domain.SystemAdminRoleID)
	require.NoError(t, err)
	require.EqualValues(t, 2, tag.RowsAffected())
	var holders, facts int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(DISTINCT b.id),count(DISTINCT f.subject)
  FROM kaname.access_bindings b
  JOIN kaname.access_binding_emitted_tuples e ON e.binding_id=b.id
  JOIN kaname.relation_fact f ON f.object_type='account' AND f.object_id=$1 AND f.relation=e.relation AND f.subject=e.fga_user
 WHERE b.id=ANY($2::text[]) AND b.status='ACTIVE' AND b.revoked_at IS NULL AND (b.expires_at IS NULL OR b.expires_at>now())
   AND e.member_object_type='iam.account' AND e.member_object_id=$1 AND e.relation='admin' AND e.object='account:'||$1`, r.a, bindings).Scan(&holders, &facts))
	require.Equal(t, count, holders)
	require.Equal(t, count, facts)
	check("all projected holders stale after downgrade", []bool{false, false, false, false, false})

	// Only the last group's role regains the account permission. A projected
	// fact for another role must neither grant nor crowd out that live path.
	restored, err := domain.EncodeRules(domain.Rules{{Module: "iam", Resources: []string{"account"}, Verbs: []string{"*"}}})
	require.NoError(t, err)
	tag, err = r.admin.Exec(r.ctx, `UPDATE kaname.roles SET rules=$2 WHERE id=$1`, domain.SystemAdminRoleID, restored)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	check("one current holder alongside stale projections", []bool{true, false, true, true, false})

	// A fresh installation grant is independent of the downgraded role.
	// The unchanged group holder population must no longer affect the answer.
	w.grantClusterAdmin(t)
	check("independent installation grant", []bool{true, true, true, true, true})
}
