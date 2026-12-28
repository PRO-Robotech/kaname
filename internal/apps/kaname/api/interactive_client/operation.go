// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package interactiveclient

import (
	"context"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

type operationWriter interface {
	CommitClientOperation(context.Context, operations.Operation, func(ClientMutations) (*anypb.Any, error)) error
}

// The local provider prepares material in memory. Deleting the registry row
// removes its verifier and dependent credentials in the same transaction.
// An independent provider would need a durable, separately confirmed step.
type localProvider interface{ LocalClientRegistry() }

type clientChange func(ClientMutations) (domain.InteractiveClient, error)
type clientReply func(domain.InteractiveClient) (*anypb.Any, *anypb.Any, error)

func ordinaryReply(c domain.InteractiveClient) (*anypb.Any, *anypb.Any, error) {
	r, err := operationResponse(c)
	return r, r, err
}

func commitClient(ctx context.Context, repo clientRepo, ops operations.Repo, op *operations.Operation, change clientChange, project clientReply) (*operationpb.Operation, error) {
	fail := func(err error) (*operationpb.Operation, error) {
		gerr := shared.MapRepoErr(err)
		_ = ops.MarkError(ctx, op.ID, status.Convert(gerr).Proto())
		return nil, gerr
	}
	writer, ok := repo.(operationWriter)
	if !ok {
		return fail(iamerr.ErrUnavailable)
	}
	var stored, shown *anypb.Any
	err := writer.CommitClientOperation(ctx, *op, func(w ClientMutations) (*anypb.Any, error) {
		row, err := change(w)
		if err != nil {
			return nil, err
		}
		stored, shown, err = project(row)
		if err != nil || stored == nil || shown == nil {
			return nil, iamerr.ErrInternal
		}
		return stored, nil
	})
	// A transport failure at COMMIT is not authority to delete the client
	// or to clear a verifier by OAuth client_id. Prove this exact result on
	// primary before allowing the live original request to see its reply.
	if err != nil && (stored == nil || shared.ConfirmOperationResult(ctx, op.Metadata, stored) != nil) {
		return fail(err)
	}
	if shown == nil || stored == nil || shared.OperationRequestErr(ctx) != nil {
		return nil, shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	return shared.OperationToProto(&operations.Operation{ID: op.ID, Done: true, Response: shown}), nil
}
