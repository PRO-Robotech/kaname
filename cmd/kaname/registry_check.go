// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	internaliamapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
)

func registryCheck(repo *kanamepg.Repository, registry *metrics.Registry) internaliamapp.RegistryCheck {
	return func(ctx context.Context, target authzguard.RegistryTarget, req service.CheckRelationRequest) (*service.CheckResult, error) {
		var result *service.CheckResult
		err := repo.WithRegistryScope(ctx, target.RegistryID, target.RepositoryID, func(tx pgx.Tx, at time.Time) error {
			var err error
			result, err = checkOnSnapshot(ctx, req, tx, at, registry)
			return err
		})
		if err != nil {
			return nil, err
		}
		return result, nil
	}
}
