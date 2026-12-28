// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package project

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"google.golang.org/protobuf/types/known/anypb"
)

type projectOperationRepo interface {
	operations.Repo
	ClaimForExecution(context.Context, string) (bool, error)
	AdmitProjectChange(context.Context, operations.Operation) (kaname.ProjectChange, error)
}

// The writer commits the typed result in the same transaction. The worker
// still claims the operation and owns every failure path. Only acknowledge
// the exact success already written by this worker after Commit returned.
type projectCompletion struct {
	projectOperationRepo
	id    string
	saved *anypb.Any
}

func (c *projectCompletion) OperationExecutionBackend() operations.Repo {
	return c.projectOperationRepo
}

func (c *projectCompletion) MarkDone(_ context.Context, id string, reply *anypb.Any) error {
	if id != c.id || reply == nil || reply != c.saved {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

func admitProjectChange(ctx context.Context, repo operations.Repo, op operations.Operation) (operations.Repo, kaname.ProjectChange, error) {
	if _, verified := authzguard.VerifiedPublicPrincipal(ctx); !verified {
		return repo, func(context.Context, Writer, domain.ProjectID, domain.AccountID) (kaname.FinishProjectChange, error) {
			return func(context.Context, *anypb.Any) error { return nil }, nil
		}, repo.Create(ctx, op)
	}
	r, ok := repo.(projectOperationRepo)
	if !ok {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	change, err := r.AdmitProjectChange(ctx, op)
	if err != nil {
		return nil, nil, err
	}
	if change == nil {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	completion := &projectCompletion{projectOperationRepo: r, id: op.ID}
	return completion, func(ctx context.Context, w Writer, pid domain.ProjectID, aid domain.AccountID) (kaname.FinishProjectChange, error) {
		completion.saved = nil
		finish, err := change(ctx, w, pid, aid)
		if err != nil {
			return nil, err
		}
		return func(work context.Context, reply *anypb.Any) error {
			if err := finish(work, reply); err != nil {
				return err
			}
			completion.saved = reply
			return nil
		}, nil
	}, nil
}
