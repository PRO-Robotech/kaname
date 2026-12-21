// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"

	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/operations"
)

// Only the synchronous public Delete handler can register this work. The
// interceptor dispatches it on the same goroutine before leaving the RPC.
type selfDeletionKey struct{}
type selfDeletion struct{ start func() }

func (d *selfDeletion) dispatch() {
	if start := d.start; start != nil {
		d.start = nil
		start()
	}
}

// RunResourceDeletion keeps the ordinary worker and terminal CAS. A primary
// repository can record which resource blocked this particular attempt.
// No request credential or transaction is transferred to the worker.
func RunResourceDeletion(ctx context.Context, repo operations.Repo, id string, work func(context.Context) (*anypb.Any, error)) {
	if recorder, ok := repo.(interface {
		ObserveDeletion(context.Context, string, func(context.Context) (*anypb.Any, error)) (*anypb.Any, error)
	}); ok {
		remove := work
		work = func(worker context.Context) (*anypb.Any, error) {
			return recorder.ObserveDeletion(worker, id, remove)
		}
	}
	if pending, ok := ctx.Value(selfDeletionKey{}).(*selfDeletion); ok && pending.start == nil {
		pending.start = func() { operations.Run(ctx, repo, id, work) }
		return
	}
	operations.Run(ctx, repo, id, work)
}
