// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package project

import (
	"context"

	"github.com/PRO-Robotech/corelib/pagetoken"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
)

const projectPagePrefix = "pv2."

func invalidProjectPage() error {
	return shared.InvalidArg("page_token", "Illegal argument page_token")
}

func parseProjectPage(raw string, size int64) (*pagetoken.Cursor, error) {
	return scopedpage.Parse(projectPagePrefix, raw, size)
}

func projectPage(login authzguard.ReadLogin, f project.ListFilter) scopedpage.View {
	return scopedpage.View{Prefix: projectPagePrefix, Login: login, Account: f.AccountID, Filter: f.Filter}
}

// On the public read path only the current primary snapshot may supply
// the account restoration stamp. A selector narrows even an administrator.
func projectVisibility(ctx context.Context, view shared.ResourceRead, account domain.AccountID, scope visibility.Scope) (string, error) {
	snapshot, pinned := view.Queries.(kanamerepo.ResourceSnapshot)
	if !pinned {
		return "", nil
	}
	source, ok := snapshot.(interface {
		ProjectVisibility(context.Context, domain.AccountID, []string, []string, bool) (string, error)
	})
	if !ok {
		return "", shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	stamp, err := source.ProjectVisibility(ctx, account, scope.ScopedAccounts, scope.GrantedObjects[fgaProjectType], scope.Unrestricted)
	if err != nil || stamp == "" {
		return "", shared.MapRepoErr(iamerr.ErrUnavailable)
	}
	return stamp, nil
}
