// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
)

// Reproduce a copied attempt on an otherwise authoritative database. The
// owner changes exactly one coordinate and deliberately leaves the copied
// UUID in the row as a negative control.
func rebindOperationExecution(t *testing.T, ctx context.Context, owner *pgxpool.Pool, changeInstance bool, ids ...string) {
	t.Helper()
	tx, err := owner.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	var epoch pgtype.UUID
	if changeInstance {
		_, err = tx.Exec(ctx, `REFRESH MATERIALIZED VIEW kaname_reconcile.operation_execution_origin`)
		require.NoError(t, err)
		require.NoError(t, tx.QueryRow(ctx, `SELECT operation_epoch FROM ONLY kaname.delivery_protocol WHERE singleton`).Scan(&epoch))
	} else {
		require.NoError(t, tx.QueryRow(ctx, `SELECT gen_random_uuid()`).Scan(&epoch))
	}
	tag, err := tx.Exec(ctx, `UPDATE ONLY kaname.operations
		SET execution_instance=(SELECT instance_id FROM kaname.operation_execution_instance),execution_epoch=$2
		WHERE id=ANY($1::text[])`, ids, epoch)
	require.NoError(t, err)
	require.EqualValues(t, len(ids), tag.RowsAffected())
	tag, err = tx.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol
		SET operation_instance=(SELECT instance_id FROM kaname.operation_execution_instance),
			operation_epoch=$1,operation_approved_epoch=$1 WHERE singleton`, epoch)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, tx.Commit(ctx))
}

func TestOperationExecutionRetainsClaimAuthority(t *testing.T) {
	r := writerProtocolRig(t)
	setOperationRecoveryGate(t, r.ctx, r.admin, false)
	isolated, _, _ := roleActorFiniteLogin(t, r)
	ops := operationRecoveryRepo(t, r.runtime)
	meta := secretSweepMessage(t, &iamv1.IssueUserTokenMetadata{KeyId: "fixture-key", UserId: "fixture-user"})
	reply := secretSweepMessage(t, &iamv1.IssueUserTokenResponse{KeyId: "fixture-key", ClientId: "fixture-key"})
	cause := &rpcstatus.Status{Code: int32(codes.Unavailable), Message: "fixture partial result"}

	for _, tc := range []struct {
		name           string
		changeInstance bool
	}{{"epoch", false}, {"instance", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
			defer cancel()
			start := func(id string) context.Context {
				t.Helper()
				insertOperationRecovery(t, ctx, r.admin, id, meta)
				attempt, stop, err := shared.StartOperation(ctx, ops, id)
				require.NoError(t, err)
				// Keep using the original capability after the lease
				// heartbeat has stopped and the pool has reconnected.
				stop()
				deadline, _ := ctx.Deadline()
				bound, release := context.WithDeadline(context.WithoutCancel(attempt), deadline)
				t.Cleanup(release)
				return bound
			}
			pendingID, successID, failureID := tc.name+"-pending", tc.name+"-result", tc.name+"-failure"
			pending, success, failure := start(pendingID), start(successID), start(failureID)
			e, ok := shared.OperationExecutionFromContext(pending)
			require.True(t, ok)

			write := func(pool *pgxpool.Pool, apply func(pgx.Tx) error, commit bool, want error) {
				t.Helper()
				tx, err := pool.Begin(ctx)
				require.NoError(t, err)
				defer tx.Rollback(ctx)
				err = apply(tx)
				if want != nil {
					require.ErrorIs(t, err, want)
				} else {
					require.NoError(t, err)
				}
				if commit {
					require.NoError(t, tx.Commit(ctx))
				} else {
					require.NoError(t, tx.Rollback(ctx))
				}
			}
			issue := func(ctx context.Context) func(pgx.Tx) error {
				return func(tx pgx.Tx) error { return shared.RecordOperationResult(ctx, tx, meta, reply) }
			}
			effect := func(tx pgx.Tx) error { return shared.RecordOperationEffect(pending, tx) }
			write(isolated, effect, false, nil)
			write(isolated, issue(success), true, nil)
			write(r.runtime, func(tx pgx.Tx) error { return shared.RecordOperationFailure(failure, tx, cause) }, true, nil)
			require.NoError(t, shared.ConfirmOperationResult(success, meta, reply))
			require.NoError(t, shared.ConfirmOperationFailure(failure, cause))
			before := readOperationExecution(t, ctx, r.admin, pendingID)
			require.NotNil(t, before.token)

			rebindOperationExecution(t, ctx, r.admin, tc.changeInstance, pendingID, successID, failureID)
			r.runtime.Reset()
			isolated.Reset()
			ok, err := e.ClaimForExecution(ctx, pendingID)
			require.NoError(t, err)
			require.False(t, ok)
			ok, err = e.RenewExecution(ctx)
			require.NoError(t, err)
			require.False(t, ok)
			write(r.runtime, effect, false, kaname.ErrSourceUnconfirmed)
			write(isolated, effect, false, kaname.ErrSourceUnconfirmed)
			write(isolated, issue(pending), false, kaname.ErrSourceUnconfirmed)
			require.ErrorIs(t, e.MarkError(ctx, pendingID, cause), kaname.ErrSourceUnconfirmed)
			require.ErrorIs(t, ops.MarkDone(success, successID, reply), kaname.ErrSourceUnconfirmed)
			require.ErrorIs(t, ops.MarkError(failure, failureID, cause), kaname.ErrSourceUnconfirmed)
			require.ErrorIs(t, shared.ConfirmOperationResult(success, meta, reply), kaname.ErrSourceUnconfirmed)
			require.ErrorIs(t, shared.ConfirmOperationFailure(failure, cause), kaname.ErrSourceUnconfirmed)
			require.Equal(t, before, readOperationExecution(t, ctx, r.admin, pendingID))

			// The new pair is live using the same LOGIN, routines and pool.
			next := start(tc.name + "-fresh")
			write(isolated, issue(next), true, nil)
			require.NoError(t, shared.ConfirmOperationResult(next, meta, reply))
		})
	}
}
