// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package scopedpage

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
)

// Visibility binds a public page to the current primary snapshot and
// the account restoration stamp. A selector narrows even an administrator.
func Visibility(ctx context.Context, view shared.ResourceRead, account domain.AccountID, scope visibility.Scope, kind string) (string, error) {
	snapshot, pinned := view.Queries.(kanamerepo.ResourceSnapshot)
	if !pinned {
		snapshot, pinned = view.Relations.(kanamerepo.ResourceSnapshot)
	}
	if !pinned {
		return "", nil
	}
	source, ok := snapshot.(interface {
		ResourceVisibility(context.Context, domain.AccountID, string, []string, []string, bool) (string, error)
	})
	if !ok {
		return "", shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	stamp, err := source.ResourceVisibility(ctx, account, kind, scope.ScopedAccounts, scope.GrantedObjects[kind], scope.Unrestricted)
	if err != nil || stamp == "" {
		return "", shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	return stamp, nil
}
