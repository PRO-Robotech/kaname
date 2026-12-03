// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestFullBindingProtectedUpdateRetainsThenRevokesOnCommit(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	base := context.WithoutCancel(r.ctx)
	actor := groupCreationOwner(t, r, owner)
	recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-protected-reader")
	_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, recipient)
	require.NoError(t, err)
	target := stageBinding(t, r, r.a, false)
	seedBindingUpdateMethod(t, r, actor, target)
	declare := func(key string) string {
		t.Helper()
		d, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
			Account: r.a, Module: "iam", Resource: "accessBinding", Key: key, Values: []string{"yes", "no"},
		})
		require.NoError(t, err)
		return d.ID
	}
	seedMetadataActualApplySource(t, r, actor, declare("managed"))
	declare("no_apply")
	anchor := domain.ScopeAnchor{Type: "account", ID: r.a}
	losing := scopedGroupLifecycleBinding(t, r, anchor, recipient, "binding_protected_viewer", domain.Rule{
		Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
		MatchAccessLabels: map[string]string{"managed": "yes"},
	})
	independent := scopedGroupLifecycleBinding(t, r, anchor, recipient, "binding_ordinary_viewer", domain.Rule{
		Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
		MatchLabels: map[string]string{"ordinary": "yes"},
	})
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	r = bindingFunctionalRequestRig(t, r, base)
	r.repo, _ = fullContractActivate(t, r)
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	ops := operations.NewRepo(r.runtime, "kaname")
	h := bindingapp.NewHandler(nil, nil, nil, nil, nil, nil, nil).
		WithUpdate(bindingapp.NewUpdateAccessBindingUseCase(r.repo, ops).WithBindingDecisions(writers))
	run := func(mask []string, labels, accessLabels map[string]string, want codes.Code) {
		t.Helper()
		r = bindingFunctionalRequestRig(t, r, base)
		op, err := h.Update(declarerCtx(r.ctx, actor), &iamv1.UpdateAccessBindingRequest{
			AccessBindingId: string(target), UpdateMask: &fieldmaskpb.FieldMask{Paths: mask},
			Labels: labels, AccessLabels: accessLabels,
		})
		require.NoError(t, err)
		done := awaitOperation(t, r.ctx, ops, op.GetId())
		if want == codes.OK {
			require.Nil(t, done.Error)
		} else {
			require.NotNil(t, done.Error)
			require.Equal(t, int32(want), done.Error.Code, done.Error.Message)
		}
	}
	mixed := []string{"labels", "accessLabels"}
	ordinary := map[string]string{"ordinary": "yes"}
	run(mixed, ordinary, map[string]string{"managed": "yes"}, codes.OK)
	engine := bindingStageEngine(t, r, nil)
	model, subject := "iam_access_binding", "user:"+recipient
	for _, carrier := range []domain.AccessBindingID{losing, independent} {
		require.NoError(t, engine.ReconcileBinding(r.ctx, carrier))
		for _, relation := range []string{"v_get", "viewer"} {
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, carrier, subject, relation, model+":"+string(target)))
		}
	}
	require.True(t, factExists(t, r.ctx, r.admin, model, string(target), "viewer", subject))

	requireManagedBindingRead(t, r, subject, target)

	run(mixed, map[string]string{"ordinary": "must-not-write"}, map[string]string{"no_apply": "yes"}, codes.PermissionDenied)
	require.Equal(t, domain.Labels{"ordinary": "yes"}, bindingRow(t, r, target).Labels)
	require.Equal(t, domain.Labels{"managed": "yes"}, bindingRow(t, r, target).AccessLabels)

	run([]string{"accessLabels"}, nil, nil, codes.OK)
	require.Equal(t, domain.Labels{"ordinary": "yes"}, bindingRow(t, r, target).Labels)
	require.Empty(t, bindingRow(t, r, target).AccessLabels)
	requireManagedBindingRead(t, r, subject, target)

	run(mixed, nil, map[string]string{"managed": "no"}, codes.OK)
	require.Empty(t, bindingRow(t, r, target).Labels)
	require.Equal(t, domain.Labels{"managed": "no"}, bindingRow(t, r, target).AccessLabels)
	requireBindingProjectionRead(t, r, subject, target, "v_get", relverdict.Deny, false)
	requireBindingProjectionRead(t, r, subject, target, "viewer", relverdict.Deny, true)
	var pending bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_fact
 WHERE root_type='iam.accessBinding' AND root_id=$1 AND object_type='iam_access_binding' AND object_id=$1 AND relation='viewer' AND subject=$2)`,
		string(target), subject).Scan(&pending))
	require.True(t, pending)
}

// Open fresh snapshots on two separate connections after each acknowledgement.
func requireManagedBindingRead(t *testing.T, r protocolRig, subject string, target domain.AccessBindingID) {
	t.Helper()
	requireBindingProjectionRead(t, r, subject, target, "v_get", relverdict.Allow, false)
}

func requireBindingProjectionRead(t *testing.T, r protocolRig, subject string, target domain.AccessBindingID,
	relation string, want relverdict.Verdict, pending bool) {
	const model = "iam_access_binding"
	t.Helper()
	first, err := r.runtime.Acquire(r.ctx)
	require.NoError(t, err)
	defer first.Release()
	second, err := r.runtime.Acquire(r.ctx)
	require.NoError(t, err)
	defer second.Release()
	require.NotEqual(t, first.Conn().PgConn().PID(), second.Conn().PgConn().PID())
	for _, conn := range []*pgxpool.Conn{first, second} {
		tx, err := conn.BeginTx(r.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		require.NoError(t, err)
		verdicts, _, err := relverdict.AskMany(r.ctx, tx, relverdict.QueryMany{
			Subject: subject, ObjectType: model, ObjectIDs: []string{string(target)}, Relation: relation,
		})
		if pending {
			require.ErrorIs(t, err, relverdict.ErrAccessLabelProjectionPending)
			require.Nil(t, verdicts)
		} else {
			require.NoError(t, err)
			require.Equal(t, []relverdict.Verdict{want}, verdicts)
		}
		ids, cursor, err := relverdict.List(r.ctx, tx, relverdict.ListQuery{
			Subject: subject, ObjectType: model, Relation: relation, Limit: 4,
		})
		switch {
		case pending:
			require.ErrorIs(t, err, relverdict.ErrAccessLabelProjectionPending)
			require.Nil(t, ids)
			require.Empty(t, cursor)
		case want == relverdict.Allow:
			require.NoError(t, err)
			require.Contains(t, ids, string(target))
		default:
			require.NoError(t, err)
			require.NotContains(t, ids, string(target))
		}
		require.NoError(t, tx.Rollback(r.ctx))
	}
}
