// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestOperationExecutionConfirmsExactCancellation(t *testing.T) {
	r := writerProtocolRig(t)
	setOperationRecoveryGate(t, r.ctx, r.admin, false)
	repo := operationRecoveryRepo(t, r.runtime)
	meta := secretSweepMessage(t, &iamv1.ForceLogoutMetadata{UserId: "fixture-user"})

	admit := func(id string) (context.Context, operations.Operation) {
		t.Helper()
		insertOperationRecovery(t, r.ctx, r.admin, id, meta)
		op, err := repo.Get(r.ctx, id)
		require.NoError(t, err)
		ctx, stop, err := shared.StartOperation(r.ctx, repo, id)
		require.NoError(t, err)
		t.Cleanup(stop)
		return ctx, *op
	}

	ctx, op := admit("cancel-result")
	require.ErrorIs(t, shared.ConfirmOperationCancellation(ctx, op), kaname.ErrSourceUnconfirmed)
	require.NoError(t, repo.Cancel(r.ctx, op.ID))
	require.NoError(t, shared.ConfirmOperationCancellation(ctx, op))

	wrong := op
	wrong.CreatedAt = wrong.CreatedAt.Add(time.Microsecond)
	require.ErrorIs(t, shared.ConfirmOperationCancellation(ctx, wrong), kaname.ErrSourceUnconfirmed)

	wrong = op
	wrong.Principal.ID = "other-fixture-principal"
	require.ErrorIs(t, shared.ConfirmOperationCancellation(ctx, wrong), kaname.ErrSourceUnconfirmed)

	wrong = op
	wrong.Metadata = secretSweepMessage(t, &iamv1.ForceLogoutMetadata{UserId: "other-fixture-user"})
	require.ErrorIs(t, shared.ConfirmOperationCancellation(ctx, wrong), kaname.ErrSourceUnconfirmed)

	// A different terminal error with the same status code is not Cancel.
	refused, refuseOp := admit("cancel-result-other-refusal")
	require.NoError(t, repo.MarkError(refused, refuseOp.ID, status.New(codes.Canceled, "fixture refusal").Proto()))
	require.ErrorIs(t, shared.ConfirmOperationCancellation(refused, refuseOp), kaname.ErrSourceUnconfirmed)

	// The copied terminal remains readable, but the original attempt does
	// not confirm it under the new epoch.
	rebindOperationExecution(t, r.ctx, r.admin, false, op.ID)
	require.ErrorIs(t, shared.ConfirmOperationCancellation(ctx, op), kaname.ErrSourceUnconfirmed)
}
