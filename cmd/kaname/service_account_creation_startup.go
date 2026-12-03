// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"

	serviceaccountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func prepareFullServiceAccountCreation(ctx context.Context, primary *kanamepg.Repository, role *kanamepg.RolePolicyWriters) (serviceaccountapp.ServiceAccountCreateCommand, error) {
	active, err := primary.ServiceAccountCreationActive(ctx)
	if err != nil {
		return nil, fmt.Errorf("service account creation enrollment: %w", err)
	}
	if !active {
		return nil, nil
	}
	if role == nil {
		return nil, fmt.Errorf("service account creation requires the enrolled executor: %w", kaname.ErrSemanticIdentityUnavailable)
	}
	command, err := role.InstalledServiceAccountCreation(ctx)
	if err != nil {
		return nil, fmt.Errorf("service account creation executor: %w", err)
	}
	return command, nil
}
