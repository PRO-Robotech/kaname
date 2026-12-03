// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestFullBindingMetadataLabelGrant(t *testing.T) {
	r := writerProtocolRig(t)
	base := context.WithoutCancel(r.ctx)
	owner := bindingPublicOwner(t, r)
	admin := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-metadata-admin")
	holder := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-metadata-holder")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, []string{admin, owner, holder})
	require.NoError(t, err)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, _, err = kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(admin), admin)
	require.NoError(t, err)
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(r.ctx, tx, fgaTuplesGrantSystemAdmin(admin)))
	require.NoError(t, tx.Commit(r.ctx))

	focal := stageBinding(t, r, r.a, false)
	seed, err := lifecycleOwner(r).Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = seed.Rollback(base) }()
	roleless := domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding))
	_, err = bindingset.Insert(r.ctx, seed.AccessBindingsW(), domain.AccessBinding{
		ID: roleless, SubjectID: domain.SubjectID(holder), SubjectType: domain.SubjectTypeUser,
		ResourceType: "account", ResourceID: r.a, Scope: domain.ScopeAccount,
		GrantedRelation: "viewer", System: true, Status: domain.AccessBindingStatusActive,
		Target: domain.AccessTarget{AllInScope: true},
	})
	require.NoError(t, err)
	require.NoError(t, seed.Commit(r.ctx))
	seedBindingUpdateMethod(t, r, owner, focal, roleless)
	seedBindingUpdateMethod(t, r, admin, focal, roleless)
	carrier := scopedGroupLifecycleBinding(t, r, domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID},
		holder, "binding_metadata_reader", domain.Rule{
			Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
			MatchLabels: map[string]string{"sharing": "enabled"},
		})
	r = bindingFunctionalRequestRig(t, r, base)
	r.repo, _ = fullContractActivate(t, r)
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	ops := operations.NewRepo(r.runtime, "kaname")
	update := bindingapp.NewUpdateAccessBindingUseCase(r.repo, ops).WithBindingDecisions(writers)
	engine := bindingStageEngine(t, r, nil)
	set := func(actor string, mask []string, dp bool, labels domain.Labels, want codes.Code) {
		t.Helper()
		r = bindingFunctionalRequestRig(t, r, base)
		op, err := update.Execute(declarerCtx(r.ctx, actor), focal, mask, dp, labels)
		require.NoError(t, err)
		done := awaitOperation(t, r.ctx, ops, op.ID)
		if want != codes.OK {
			require.NotNil(t, done.Error)
			require.Equal(t, int32(want), done.Error.Code, done.Error.Message)
		} else {
			require.Nil(t, done.Error)
		}
	}
	state := func() string {
		t.Helper()
		var state string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
			(SELECT to_jsonb(b) FROM kaname.access_bindings b WHERE id=$1),
			(SELECT count(*) FROM kaname.resource_journal), (SELECT count(*) FROM kaname.resource_reconcile_outbox),
			(SELECT count(*) FROM kaname.fga_outbox), (SELECT count(*) FROM kaname.subject_change_outbox),
			(SELECT count(*) FROM kaname.audit_outbox))::text`, string(focal)).Scan(&state))
		return state
	}
	materialized := func(want bool) {
		t.Helper()
		r = bindingFunctionalRequestRig(t, r, base)
		require.NoError(t, engine.ReconcileBinding(r.ctx, carrier))
		require.Equal(t, want, ledgerHasTuple(t, r.ctx, r.runtime, carrier, "user:"+holder, "v_get", "iam_access_binding:"+string(focal)))
	}
	// An equal protection value needs no UPDATE and can finish while the
	// account epoch is held by a concurrent transaction.
	beforeNoOp := state()
	blocker, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer func() { _ = blocker.Rollback(base) }()
	var locked string
	require.NoError(t, blocker.QueryRow(r.ctx, `SELECT scope FROM kaname.authority_binding_epoch
	 WHERE scope=$1 FOR SHARE`, r.a).Scan(&locked))
	require.Equal(t, r.a, locked)
	set(owner, []string{"deletion_protection"}, false, nil, codes.OK)
	require.Equal(t, beforeNoOp, state())
	require.NoError(t, blocker.Rollback(r.ctx))

	set(owner, []string{"labels"}, false, domain.Labels{"purpose": "inventory"}, codes.OK)
	materialized(false)
	before := state()
	label := domain.Labels{"sharing": "enabled"}
	set(owner, []string{"deletion_protection", "labels"}, true, label, codes.PermissionDenied)
	require.Equal(t, before, state())
	set(admin, []string{"labels"}, false, label, codes.OK)
	materialized(true)
	set(owner, []string{"labels"}, false, domain.Labels{}, codes.OK)
	materialized(false)

	focal = roleless
	before = state()
	set(owner, []string{"labels"}, false, label, codes.PermissionDenied)
	require.Equal(t, before, state())
	set(admin, []string{"labels"}, false, label, codes.OK)
	materialized(true)
	set(owner, []string{"labels"}, false, domain.Labels{}, codes.OK)
	materialized(false)
}
