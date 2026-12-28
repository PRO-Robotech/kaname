// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// atomicUserOperationRepo delegates claim and terminal errors to the operation
// repository. The command commits success together with the mutation.
type atomicUserOperationRepo struct {
	operations.Repo
	opID              string
	committedResponse *anypb.Any
}

func (r *atomicUserOperationRepo) OperationExecutionBackend() operations.Repo {
	return r.Repo
}

func (r *atomicUserOperationRepo) ClaimForExecution(ctx context.Context, id string) (bool, error) {
	if claimer, ok := r.Repo.(interface {
		ClaimForExecution(context.Context, string) (bool, error)
	}); ok {
		return claimer.ClaimForExecution(ctx, id)
	}
	return true, nil
}

func (r *atomicUserOperationRepo) MarkDone(_ context.Context, id string, response *anypb.Any) error {
	if r.opID == id && r.committedResponse != nil && proto.Equal(r.committedResponse, response) {
		return nil
	}
	return kaname.ErrSourceUnconfirmed
}
