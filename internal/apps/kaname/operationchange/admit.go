// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package operationchange connects asynchronous commands to their writer transaction.
package operationchange

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"google.golang.org/protobuf/types/known/anypb"
)

type claimingRepo interface {
	operations.Repo
	ClaimForExecution(context.Context, string) (bool, error)
}

type operationRepo interface {
	claimingRepo
	AdmitResourceChange(context.Context, operations.Operation) (kaname.ResourceChange, error)
}

type resourceWorkerKey struct{}

// ResourceWorker restores the principal before opening a detached writer.
// Only a public admission has a transactional completion receipt. This
// marker selects the snapshot mode and carries no login data or rights.
func ResourceWorker(ctx context.Context, worker operations.Repo, actor operations.Principal) context.Context {
	ctx = operations.WithPrincipal(ctx, actor)
	if _, admitted := worker.(*completionReceipt); admitted {
		return context.WithValue(ctx, resourceWorkerKey{}, true)
	}
	return ctx
}

// IsResourceWorker reports if the writer needs a fresh snapshot after locking
// the target and before committing the operation result.
func IsResourceWorker(ctx context.Context) bool {
	return ctx.Value(resourceWorkerKey{}) == true
}

// The writer commits the typed result in the same transaction. The worker
// still claims the operation and owns every failure path. Only acknowledge
// the exact success already written by this worker after Commit returned.
type completionReceipt struct {
	claimingRepo
	id    string
	saved *anypb.Any
}

func (c *completionReceipt) MarkDone(_ context.Context, id string, reply *anypb.Any) error {
	if id != c.id || reply == nil || reply != c.saved {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

// AdmitResourceChange requires an atomic completion port for public operations.
func AdmitResourceChange(ctx context.Context, repo operations.Repo, op operations.Operation) (operations.Repo, kaname.ResourceChange, error) {
	if _, verified := authzguard.VerifiedPublicPrincipal(ctx); !verified {
		return repo, func(context.Context, kaname.Writer, domain.ResourceRef, domain.AccountID) (kaname.FinishResourceChange, error) {
			return func(context.Context, *anypb.Any) error { return nil }, nil
		}, repo.Create(ctx, op)
	}
	r, ok := repo.(operationRepo)
	if !ok {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	change, err := r.AdmitResourceChange(ctx, op)
	if err != nil {
		return nil, nil, err
	}
	if change == nil {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	completion := &completionReceipt{claimingRepo: r, id: op.ID}
	return completion, func(ctx context.Context, w kaname.Writer, target domain.ResourceRef, aid domain.AccountID) (kaname.FinishResourceChange, error) {
		completion.saved = nil
		finish, err := change(ctx, w, target, aid)
		return completion.record(finish, err)
	}, nil
}

func (c *completionReceipt) record(finish kaname.FinishResourceChange, err error) (kaname.FinishResourceChange, error) {
	if err != nil {
		return nil, err
	}
	if finish == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return func(work context.Context, reply *anypb.Any) error {
		if err := finish(work, reply); err != nil {
			return err
		}
		c.saved = reply
		return nil
	}, nil
}
