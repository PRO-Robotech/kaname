// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package scopedpage

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
)

// Visibility binds a public page to the current primary snapshot and
// the account restoration stamp. A selector narrows even an administrator.
func Visibility(ctx context.Context, view shared.ResourceRead, account domain.AccountID, scope visibility.Scope, kind string) (string, error) {
	accounts, objects := scope.RevisionCandidates(kind)
	return view.PageVisibility(ctx, account, kind, accounts, objects, scope.Unrestricted || scope.RevisionUnrestricted)
}
