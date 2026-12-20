// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"

	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/operations"
)

// RunResourceDeletion keeps the ordinary worker and terminal CAS. A primary
// repository can record which resource blocked this particular attempt.
// No request credential or transaction is transferred to the worker.
func RunResourceDeletion(ctx context.Context, repo operations.Repo, id string, work func(context.Context) (*anypb.Any, error)) {
	if recorder, ok := repo.(interface {
		ObserveDeletion(context.Context, string, func(context.Context) (*anypb.Any, error)) (*anypb.Any, error)
	}); ok {
		operations.Run(ctx, repo, id, func(worker context.Context) (*anypb.Any, error) {
			return recorder.ObserveDeletion(worker, id, work)
		})
		return
	}
	operations.Run(ctx, repo, id, work)
}
