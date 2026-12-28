// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestOperationCancelOwnedBusyProtocol(t *testing.T) {
	base, owner, runtime := secretSweepDatabase(t)
	ctx, stop := context.WithTimeout(base, time.Minute)
	defer stop()
	var version int
	require.NoError(t, owner.QueryRow(ctx, "SELECT current_setting('server_version_num')::integer").Scan(&version))
	require.Equal(t, 16, version/10000)

	role := pgx.Identifier{runtime.Config().ConnConfig.User}.Sanitize()
	_, err := owner.Exec(ctx, "GRANT EXECUTE ON FUNCTION kaname.operation_hold_active_account(text,uuid) TO "+role)
	require.NoError(t, err)
	logins := twoOperationLogins(t, owner)
	author, stopAuthor := context.WithTimeout(logins.presented(t, logins.first), time.Minute)
	defer stopAuthor()
	authorOwner := operations.OwnerFromPrincipal(operations.PrincipalFromContext(author))
	const project = "prj00000000000000019"
	_, err = owner.Exec(ctx, `INSERT INTO kaname.projects (id,account_id,name) VALUES ($1,$2,'test-cancel-busy-protocol')`, project, string(logins.a))
	require.NoError(t, err)

	first := operationRecoveryRepo(t, openSecretSweepReplica(t, runtime.Config()))
	second := operationRecoveryRepo(t, openSecretSweepReplica(t, runtime.Config()))
	firstOwned, ok := operations.AsOwned(first.PublicReads())
	require.True(t, ok)
	secondOwned, ok := operations.AsOwned(second.PublicReads())
	require.True(t, ok)
	conn, _ := operationWire(t, logins, second, nil)
	client := operationpb.NewOperationServiceClient(conn)
	admit := func() string {
		op := operationFor(t, author, &iamv1.UpdateProjectMetadata{ProjectId: project, AccountId: string(logins.a)})
		require.NoError(t, first.Create(author, op))
		return op.ID
	}
	live, stale, terminal := admit(), admit(), admit()
	t.Run("worker-canceled-is-not-an-owner-cancellation", func(t *testing.T) {
		id := admit()
		worker := first.NewOperationExecution(id)
		ok, err := worker.ClaimForExecution(ctx, id)
		require.NoError(t, err)
		require.True(t, ok)
		require.NoError(t, worker.MarkError(ctx, id, status.New(codes.Canceled, "fixture refusal").Proto()))
		before := readOperationExecution(t, ctx, owner, id)
		require.True(t, before.done)
		require.EqualValues(t, codes.Canceled, *before.errorCode)
		result, err := secondOwned.CancelOwned(author, id, authorOwner)
		require.ErrorIs(t, err, operations.ErrAlreadyDone)
		require.Nil(t, result)
		rpcCtx := metadata.NewOutgoingContext(author, metadata.Pairs("authorization", "Bearer "+logins.first.at.Token))
		reply, err := client.Cancel(rpcCtx, &operationpb.CancelOperationRequest{OperationId: id})
		require.Equal(t, codes.FailedPrecondition, status.Code(err))
		require.Nil(t, reply)
		require.Equal(t, before, readOperationExecution(t, ctx, owner, id))
	})
	attempt := first.NewOperationExecution(live)
	claimed, err := attempt.ClaimForExecution(ctx, live)
	require.NoError(t, err)
	require.True(t, claimed)
	_, err = owner.Exec(ctx, "UPDATE ONLY kaname.operations SET execution_epoch=gen_random_uuid() WHERE id=$1", stale)
	require.NoError(t, err)
	canceled, err := firstOwned.CancelOwned(author, terminal, authorOwner)
	require.NoError(t, err)
	require.True(t, canceled.Done)
	require.EqualValues(t, codes.Canceled, canceled.Error.GetCode())
	before := readOperationExecution(t, ctx, owner, live)
	require.False(t, before.done)
	require.NotNil(t, before.token)

	gate, err := owner.Begin(ctx)
	require.NoError(t, err)
	defer attestationLocksetRollback(gate)
	var held bool
	require.NoError(t, gate.QueryRow(ctx, `
		SELECT true FROM ONLY kaname.delivery_protocol
		WHERE singleton AND NOT response_review_pending FOR UPDATE`).Scan(&held))
	require.True(t, held)

	budget, stopBudget := context.WithTimeout(author, 5*time.Second)
	defer stopBudget()
	result, err := secondOwned.CancelOwned(budget, live, authorOwner)
	require.NoError(t, budget.Err(), "cancel must finish while the protocol row is locked")
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Nil(t, result)
	require.Equal(t, before, readOperationExecution(t, ctx, owner, live))

	rpcCtx := metadata.NewOutgoingContext(budget, metadata.Pairs("authorization", "Bearer "+logins.first.at.Token))
	reply, err := client.Cancel(rpcCtx, &operationpb.CancelOperationRequest{OperationId: live})
	require.NoError(t, budget.Err())
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Equal(t, "operation cancellation unavailable", status.Convert(err).Message())
	require.Nil(t, reply)

	result, err = secondOwned.CancelOwned(budget, stale, authorOwner)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Nil(t, result)
	reply, err = client.Cancel(rpcCtx, &operationpb.CancelOperationRequest{OperationId: stale})
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Nil(t, reply)
	require.False(t, readOperationExecution(t, ctx, owner, stale).done)
	replay, err := secondOwned.CancelOwned(budget, terminal, authorOwner)
	require.NoError(t, err)
	require.Equal(t, canceled, replay)
	require.NoError(t, budget.Err())

	require.NoError(t, gate.Rollback(ctx))
	// Once contention ends, the operation still belongs to an older epoch.
	// It is pending and must not be reported as a committed effect.
	result, err = secondOwned.CancelOwned(author, stale, authorOwner)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Nil(t, result)
	require.False(t, readOperationExecution(t, ctx, owner, stale).done)
	result, err = secondOwned.CancelOwned(author, live, authorOwner)
	require.NoError(t, err)
	require.Equal(t, live, result.ID)
	require.True(t, result.Done)
	require.EqualValues(t, codes.Canceled, result.Error.GetCode())
	replay, err = firstOwned.CancelOwned(author, live, authorOwner)
	require.NoError(t, err)
	require.Equal(t, result, replay)
	final := readOperationExecution(t, ctx, owner, live)
	require.True(t, final.done)
	require.EqualValues(t, codes.Canceled, *final.errorCode)
	require.Nil(t, final.effect)
}
