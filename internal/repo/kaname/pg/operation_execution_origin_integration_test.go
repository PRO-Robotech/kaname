// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	repo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/emptypb"
)

// A logical archive stores the definition and REFRESH of a materialized
// view, while the admission, approval and attempt are ordinary table data.
// Exercise that boundary before reactivation and each half of the identity
// separately. The external Kind profile also exercises the actual archive.
func TestOperationExecutionOrigin(t *testing.T) {
	ctx, owner, runtime := secretSweepDatabase(t)
	setOperationRecoveryGate(t, ctx, owner, false)
	ops := operationRecoveryRepo(t, runtime)
	const waiting, live, expired, committed = "dispatch", "worker", "recovery", "receipt"
	meta := secretSweepMessage(t, &iamv1.BlockUserMetadata{UserId: "synthetic"})
	reply := secretSweepMessage(t, &emptypb.Empty{})
	for _, id := range []string{waiting, live, expired, committed} {
		insertOperationRecovery(t, ctx, owner, id, meta)
	}
	expireOperationRecovery(t, ctx, owner, expired, "")
	unclaimed := ops.NewOperationExecution(waiting)
	worker := ops.NewOperationExecution(live)
	claimed, err := worker.ClaimForExecution(ctx, live)
	require.NoError(t, err)
	require.True(t, claimed)
	original := readOperationExecution(t, ctx, owner, live)
	call, stop, err := shared.StartOperation(ctx, ops, committed)
	require.NoError(t, err)
	defer stop()
	tx, err := runtime.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	require.NoError(t, shared.RecordOperationResult(call, tx, meta, reply))
	require.NoError(t, tx.Commit(ctx))
	require.NoError(t, shared.ConfirmOperationResult(call, meta, reply))
	verifyFenced := func(t *testing.T) {
		t.Helper()
		runtime.Reset()
		for _, check := range []struct {
			id string
			e  shared.OperationExecution
		}{{live, worker}, {waiting, unclaimed}, {waiting, ops.NewOperationExecution(waiting)}} {
			ok, err := check.e.ClaimForExecution(ctx, check.id)
			require.NoError(t, err)
			require.False(t, ok, "a copied admission cannot be claimed or reclaimed")
		}
		ok, err := worker.RenewExecution(ctx)
		require.NoError(t, err)
		require.False(t, ok)
		tx, err := runtime.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(ctx)
		require.ErrorIs(t, worker.RecordEffect(ctx, tx), repo.ErrSourceUnconfirmed)
		require.NoError(t, tx.Rollback(ctx))
		require.ErrorIs(t, worker.MarkError(ctx, live, &rpcstatus.Status{Code: int32(codes.Internal)}), repo.ErrSourceUnconfirmed)
		require.ErrorIs(t, ops.Cancel(ctx, waiting), operations.ErrAlreadyDone)
		require.ErrorIs(t, shared.ConfirmOperationResult(call, meta, reply), repo.ErrSourceUnconfirmed)
		checkOperationRecovery(t, ctx, ops, pg.OperationRecoveryResult{})
		require.Equal(t, original, readOperationExecution(t, ctx, owner, live))
		for _, id := range []string{waiting, expired} {
			checkOperationRecoveryRow(t, ctx, owner, id, false, "", codes.OK, "")
		}
	}
	_, err = owner.Exec(ctx, `REFRESH MATERIALIZED VIEW kaname_reconcile.operation_execution_origin`)
	require.NoError(t, err)
	verifyFenced(t)
	_, err = runtime.Exec(ctx, `INSERT INTO kaname.operations(id,description) VALUES ('must-not-open','synthetic')`)
	requireAccessDefinitionSQLState(t, err, "55000")
	_, err = runtime.Exec(ctx, `REFRESH MATERIALIZED VIEW kaname_reconcile.operation_execution_origin`)
	requireAccessDefinitionSQLState(t, err, "42501")
	_, err = owner.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol SET operation_instance=
		(SELECT instance_id FROM kaname.operation_execution_instance) WHERE singleton`)
	require.NoError(t, err)
	verifyFenced(t)
	_, err = owner.Exec(ctx, `UPDATE ONLY kaname.operations SET execution_instance=
		(SELECT instance_id FROM kaname.operation_execution_instance);
		WITH handoff AS MATERIALIZED (SELECT gen_random_uuid() AS epoch)
		UPDATE ONLY kaname.delivery_protocol SET operation_epoch=epoch,operation_approved_epoch=epoch
		FROM handoff WHERE singleton`)
	require.NoError(t, err)
	verifyFenced(t)
	// New admissions use the active pair. An old confirmation is still fenced.
	const current = "current"
	insertOperationRecovery(t, ctx, owner, current, meta)
	fresh := ops.NewOperationExecution(current)
	claimed, err = fresh.ClaimForExecution(ctx, current)
	require.NoError(t, err)
	require.True(t, claimed)
	require.NoError(t, fresh.MarkError(ctx, current, &rpcstatus.Status{Code: int32(codes.Unavailable)}))
	require.True(t, readOperationExecution(t, ctx, owner, current).done)
	require.ErrorIs(t, shared.ConfirmOperationResult(call, meta, reply), repo.ErrSourceUnconfirmed)
}
