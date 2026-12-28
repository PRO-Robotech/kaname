// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package project

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
)

func resolveProjectRead(ctx context.Context, view shared.ResourceRead) (authzguard.ReadLogin, bool, error) {
	login, ok, err := authzguard.ResolveReadLogin(ctx, view.OperationSessions())
	if err != nil {
		return authzguard.ReadLogin{}, false, shared.MapRepoErr(err)
	}
	return login, ok, nil
}
