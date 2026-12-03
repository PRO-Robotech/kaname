// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/migrationsteps"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestBindingGen1MetadataRequiresGrantAfterHandoff(t *testing.T) {
	r, lifecycle := writerProtocolRigBeforePreparation(t)
	base := context.WithoutCancel(r.ctx)
	owner := bindingPublicOwner(t, r)
	focal := stageBinding(t, r, r.a, false)
	holder := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-holder")
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	carrier := scopedGroupLifecycleBinding(t, r, cluster, holder, "gen1_binding_reader", domain.Rule{
		Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
		MatchLabels: map[string]string{"sharing": "enabled"},
	})
	// A matching rule in another account provides no grant on this object.
	otherHolder := seedMemberUser(t, r.ctx, r.admin, r.b, "gen1-other-holder")
	groupLifecycleBinding(t, r, r.b, otherHolder,
		"other_binding_reader", domain.Rule{Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
			MatchLabels: map[string]string{"team": "local"}})
	update := func(labels domain.Labels, protection bool, want codes.Code) {
		t.Helper()
		r = bindingFunctionalRequestRig(t, r, base)
		ops := operations.NewRepo(r.runtime, "kaname")
		op, err := bindingapp.NewUpdateAccessBindingUseCase(r.repo, ops).Execute(declarerCtx(r.ctx, owner), focal,
			[]string{"deletion_protection", "labels"}, protection, labels)
		require.NoError(t, err)
		done := awaitOperation(t, r.ctx, ops, op.ID)
		if want == codes.OK {
			require.Nil(t, done.Error)
		} else {
			require.NotNil(t, done.Error)
			require.Equal(t, int32(want), done.Error.Code, done.Error.Message)
		}
	}
	seed := domain.Labels{"sharing": "enabled"}
	update(seed, true, codes.OK) // Existing uninitialized deployment.
	r = bindingFunctionalRequestRig(t, r, base)
	require.NoError(t, lifecycle.PrepareAuthorityBundle(r.ctx, r.bundle))
	update(domain.Labels{}, false, codes.OK)
	update(domain.Labels{"team": "local"}, false, codes.OK)

	snapshot := func() string {
		t.Helper()
		var state string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
			(SELECT to_jsonb(b) FROM kaname.access_bindings b WHERE id=$1),
			(SELECT count(*) FROM kaname.resource_journal),(SELECT count(*) FROM kaname.resource_reconcile_outbox),
			(SELECT count(*) FROM kaname.subject_change_outbox),(SELECT count(*) FROM kaname.fga_outbox))::text`, string(focal)).Scan(&state))
		return state
	}
	before := snapshot()
	update(seed, true, codes.PermissionDenied)
	require.Equal(t, before, snapshot())

	// The authored role still supplies the obligation if its projection is incomplete.
	role := bindingRow(t, r, carrier).RoleID
	w, err := lifecycle.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	require.NoError(t, w.RolesW().ReplaceRuleSelectors(r.ctx, role, nil))
	require.NoError(t, w.Commit(r.ctx))
	before = snapshot()
	update(seed, true, codes.PermissionDenied)
	require.Equal(t, before, snapshot())
	raw, err := r.runtime.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, raw)
	_, err = raw.Exec(r.ctx, `UPDATE kaname.access_bindings SET labels='{"sharing":"enabled"}'::jsonb WHERE id=$1`, string(focal))
	var rawRefusal *pgconn.PgError
	require.ErrorAs(t, err, &rawRefusal)
	require.Equal(t, "42501", rawRefusal.Code)
	require.Equal(t, "binding_gen1_metadata_grant", rawRefusal.ConstraintName)
	require.NoError(t, raw.Rollback(r.ctx))
	require.Equal(t, before, snapshot())

	// A signed generic participant still lacks an enrolled Grant decision.
	r = bindingFunctionalRequestRig(t, r, base)
	require.NoError(t, lifecycle.ActivateAuthorityBundle(r.ctx, r.bundle))
	tx, err := r.runtime.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	in := kaname.AuthorityWriteIntent{Plan: kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal},
		Owners: []kaname.AuthorityOwnerRef{{Kind: "binding", ID: string(focal)}}, Kind: kaname.AuthorityBinding, Bundle: r.bundle}
	r.enter(t, tx, in, "participant")
	_, err = tx.Exec(r.ctx, `UPDATE kaname.access_bindings SET labels='{"sharing":"enabled"}'::jsonb WHERE id=$1`, string(focal))
	var refused *pgconn.PgError
	require.ErrorAs(t, err, &refused)
	require.Equal(t, "42501", refused.Code)
	require.Equal(t, "binding_gen1_metadata_grant", refused.ConstraintName)
	require.NoError(t, tx.Rollback(r.ctx))
	require.Equal(t, before, snapshot())
}

func TestBindingGen1MetadataNestedTargetSelectsOnlyItsOwnProject(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	holder := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-nested-holder")
	makeFocal := func(name string) (domain.ProjectID, domain.AccessBindingID) {
		t.Helper()
		p := seedProject(t, r.ctx, owner, domain.AccountID(r.a), name)
		role := seedProjectRole(t, r.ctx, r.admin, p.ID, "project_reader")
		return p.ID, insertThinBindingScope(t, r.ctx, owner, domain.UserID(holder), role, "project", string(p.ID), domain.ScopeProject)
	}
	p1, selected := makeFocal("gen1-p1")
	_, other := makeFocal("gen1-p2")
	carrier := groupLifecycleBinding(t, r, r.a, holder, "gen1_nested_reader", domain.Rule{
		Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"},
		Children: []domain.Rule{{Resources: []string{"accessBinding"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"sharing": "enabled"}}},
	})
	target := domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.project", ID: string(p1)}}}
	targetJSON, err := relverdict.EncodeTarget(target)
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.access_bindings SET target=$2::jsonb,target_digest=$3 WHERE id=$1`, string(carrier), targetJSON, target.Digest())
	require.NoError(t, err)
	carrierRole := bindingRow(t, r, carrier).RoleID
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	check := func() {
		t.Helper()
		_, err := r.runtime.Exec(r.ctx, `UPDATE kaname.access_bindings SET labels='{"sharing":"enabled"}' WHERE id=$1`, string(other))
		require.NoError(t, err)
		_, err = r.runtime.Exec(r.ctx, `UPDATE kaname.access_bindings SET labels='{"sharing":"enabled"}' WHERE id=$1`, string(selected))
		var refused *pgconn.PgError
		require.ErrorAs(t, err, &refused)
		require.Equal(t, "42501", refused.Code)
		require.Equal(t, "binding_gen1_metadata_grant", refused.ConstraintName)
		_, err = r.runtime.Exec(r.ctx, `UPDATE kaname.access_bindings SET labels='{}' WHERE id=$1`, string(other))
		require.NoError(t, err)
	}
	check()
	w, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	require.NoError(t, w.RolesW().ReplaceRuleSelectors(r.ctx, carrierRole, nil))
	require.NoError(t, w.Commit(r.ctx))
	check()
}

func TestBindingGen1MetadataGuardMigrationRoundTripACL(t *testing.T) {
	source := migrationsteps.FS(t)
	r, _ := writerProtocolRigBeforePreparation(t, migrationStage{source: source})
	db := stdlib.OpenDB(*r.admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, source)
	latest, err := provider.GetDBVersion(t.Context())
	require.NoError(t, err)
	const version int64 = 20261130027000
	require.GreaterOrEqual(t, latest, version)
	t.Cleanup(func() {
		_, err := provider.UpTo(context.WithoutCancel(t.Context()), latest)
		require.NoError(t, err)
	})
	_, err = provider.DownTo(t.Context(), version)
	require.NoError(t, err)
	sigs := []string{"kaname._authority_binding_gen1_label_guard_v1()", "kaname._authority_binding_gen1_container_v1(text,text,text,jsonb,text,text,text,jsonb,jsonb,jsonb,jsonb)"}
	check := func(want int) {
		t.Helper()
		var count, grants, runtimeAccess int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*),
   count(*) FILTER(WHERE EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)),
   count(*) FILTER(WHERE has_function_privilege($2::name,p.oid,'EXECUTE'))
   FROM unnest($1::text[]) s JOIN pg_proc p ON p.oid=to_regprocedure(s)`, sigs, r.role).Scan(&count, &grants, &runtimeAccess))
		require.Equal(t, want, count)
		require.Zero(t, grants)
		require.Zero(t, runtimeAccess)
	}
	check(len(sigs))
	_, err = provider.Down(t.Context())
	require.NoError(t, err)
	check(0)
	quoted := pgx.Identifier{r.role}.Sanitize()
	_, err = r.admin.Exec(r.ctx, "ALTER DEFAULT PRIVILEGES IN SCHEMA kaname GRANT EXECUTE ON FUNCTIONS TO "+quoted)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, e := r.admin.Exec(context.WithoutCancel(r.ctx), "ALTER DEFAULT PRIVILEGES IN SCHEMA kaname REVOKE EXECUTE ON FUNCTIONS FROM "+quoted)
		require.NoError(t, e)
	})
	_, err = provider.UpTo(t.Context(), version)
	require.NoError(t, err)
	check(len(sigs))
}

func TestBindingGen1MetadataEpochUpgradeReturnsRetry(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	a := stageBinding(t, r, r.a, false)
	b := stageBinding(t, r, r.b, false)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	prepare := func(account string, id domain.AccessBindingID) pgx.Tx {
		t.Helper()
		tx, err := r.runtime.Begin(r.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, tx)
		_, err = tx.Exec(r.ctx, `SET LOCAL lock_timeout='2s'`)
		require.NoError(t, err)
		in := r.intent(account)
		in.Kind = kaname.AuthorityBinding
		in.Owners = []kaname.AuthorityOwnerRef{{Kind: "binding", ID: string(id)}}
		r.enter(t, tx, in, "participant")
		_, err = tx.Exec(r.ctx, `UPDATE kaname.access_bindings SET deletion_protection=true WHERE id=$1`, string(id))
		require.NoError(t, err)
		return tx
	}
	first := prepare(r.a, a)
	second := prepare(r.b, b)
	_, err := first.Exec(r.ctx, `UPDATE kaname.access_bindings SET labels='{"team":"one"}' WHERE id=$1`, string(a))
	var retry *pgconn.PgError
	require.ErrorAs(t, err, &retry)
	require.Equal(t, "40001", retry.Code)
	require.Equal(t, "binding metadata root is changing", retry.Message)
	require.NoError(t, first.Rollback(r.ctx))
	_, err = second.Exec(r.ctx, `UPDATE kaname.access_bindings SET labels='{"team":"two"}' WHERE id=$1`, string(b))
	require.NoError(t, err)
	require.NoError(t, second.Commit(r.ctx))
	require.False(t, bindingRow(t, r, a).DeletionProtection)
	require.True(t, bindingRow(t, r, b).DeletionProtection)
}
